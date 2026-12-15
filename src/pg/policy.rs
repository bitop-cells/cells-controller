//! A policy can only restrict a linked runner's configured privileges.
//! The latest record is authoritative. A reset is a new, auditable decision.
use super::{COUNT_ACTIVE_ACTORS, Writer, tasks::Error};
use cells_core::member::policy::{Claim, Command, Event, Runner, Snapshot};
use postgres::{GenericClient, Transaction};
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::test_policies;

type Result<T> = std::result::Result<T, Error>;

use super::Admission;

fn integer(row: &postgres::Row, key: &str) -> Result<u16> {
    let n = row.try_get::<_, i16>(key)?;
    n.try_into().map_err(|_| Error::Unavailable)
}

fn timestamp(row: &postgres::Row, key: &str) -> Result<u64> {
    row.try_get::<_, i64>(key)?
        .try_into()
        .map_err(|_| Error::Unavailable)
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs())
}

/// A single statement prevents an advisory preview from pairing an old
/// reservation count with a new cap. Admission repeats it after taking the
/// transaction lock shared with every policy confirmation.
pub(super) fn admission(
    db: &mut impl GenericClient,
    actor: &str,
    maximum: u16,
) -> Result<Admission> {
    let row = db.query_one(
        "SELECT NOT pg_is_in_recovery() AS primary_ok,
                (SELECT count(*) FROM ownership WHERE actor=$1 AND released_at IS NULL) AS used,
                quota, maximum, paused
         FROM (SELECT 1) x LEFT JOIN LATERAL (
             SELECT quota,maximum,paused FROM runner_policy_events
             WHERE runner=$1 ORDER BY revision DESC LIMIT 1
         ) p ON true",
        &[&actor],
    )?;
    if !row.try_get::<_, bool>("primary_ok")? {
        return Err(Error::Unavailable);
    }
    let used = row.try_get("used")?;
    let (quota, paused) = match row.try_get::<_, Option<bool>>("paused")? {
        None => (maximum, false),
        Some(paused) => {
            let quota = integer(&row, "quota")?;
            let prior = integer(&row, "maximum")?;
            if quota == prior && !paused {
                (maximum, false)
            } else if prior == maximum {
                (quota, paused)
            } else {
                return Err(Error::Conflict);
            }
        }
    };
    Ok(Admission {
        quota,
        used,
        paused,
    })
}

// Workspace inventory and current limits must share the same snapshot.
pub(super) fn workspace_limits(
    tx: &mut Transaction<'_>,
    names: &[&str],
    limits: &mut BTreeMap<&str, u16>,
) -> Result<()> {
    for row in tx.query(
        "SELECT DISTINCT ON (runner) runner,quota,maximum,paused
         FROM runner_policy_events WHERE runner=ANY($1::text[])
         ORDER BY runner,revision DESC",
        &[&names],
    )? {
        let name: &str = row.try_get("runner")?;
        let maximum = integer(&row, "maximum")?;
        let quota = integer(&row, "quota")?;
        if quota != maximum || row.try_get::<_, bool>("paused")? {
            let current = limits.get_mut(name).ok_or(Error::Unavailable)?;
            if *current != maximum {
                return Err(Error::Conflict);
            }
            *current = quota;
        }
    }
    Ok(())
}

fn latest(tx: &mut Transaction<'_>, base: &[Runner]) -> Result<Vec<Runner>> {
    let mut runners = base.to_vec();
    let names: Vec<_> = base.iter().map(|r| r.name.as_str()).collect();
    let mut used = BTreeMap::new();
    for row in tx.query(COUNT_ACTIVE_ACTORS, &[&names])? {
        used.insert(
            row.try_get::<_, String>(0)?,
            u16::try_from(row.try_get::<_, i64>(1)?).map_err(|_| Error::Unavailable)?,
        );
    }
    for r in &mut runners {
        r.used = used.remove(&r.name).unwrap_or_default();
    }
    for row in tx.query(
        "SELECT DISTINCT ON (runner) runner,revision,quota,maximum,paused,member_name,network
         FROM runner_policy_events ORDER BY runner,revision DESC",
        &[],
    )? {
        let name: &str = row.try_get("runner")?;
        let maximum = integer(&row, "maximum")?;
        let quota = integer(&row, "quota")?;
        let paused: bool = row.try_get("paused")?;
        let current = runners.iter_mut().find(|r| r.name == name);
        if !paused && quota == maximum {
            if let Some(r) = current {
                r.revision = timestamp(&row, "revision")?;
            }
            continue;
        }
        // Active restrictions must never transfer silently to another
        // role or owner. Reset them before replacing a roster entry.
        let r = current.ok_or(Error::Conflict)?;
        if r.maximum != maximum
            || r.owner != row.try_get::<_, &str>("member_name")?
            || r.network != row.try_get::<_, &str>("network")?
        {
            return Err(Error::Conflict);
        }
        r.revision = timestamp(&row, "revision")?;
        r.quota = quota;
        r.paused = paused;
    }
    Ok(runners)
}

fn snapshot(tx: &mut Transaction<'_>, runners: Vec<Runner>, observed_at: u64) -> Result<Snapshot> {
    let mut history = Vec::new();
    for row in tx.query(
        "SELECT runner,revision,floor(extract(epoch FROM recorded_at))::bigint AS at,
                    actor,previous_quota,quota,previous_paused,paused,used,maximum
                    FROM runner_policy_events ORDER BY revision DESC LIMIT 20",
        &[],
    )? {
        history.push(Event {
            runner: row.try_get("runner")?,
            revision: timestamp(&row, "revision")?,
            at: timestamp(&row, "at")?,
            by: row.try_get("actor")?,
            previous_quota: integer(&row, "previous_quota")?,
            quota: integer(&row, "quota")?,
            previous_paused: row.try_get("previous_paused")?,
            paused: row.try_get("paused")?,
            used: integer(&row, "used")?,
            maximum: integer(&row, "maximum")?,
        });
    }
    let snapshot = Snapshot {
        observed_at,
        runners,
        history,
    };
    if !snapshot.valid(observed_at) {
        return Err(Error::Unavailable);
    }
    Ok(snapshot)
}

impl Writer {
    pub fn runner_policies(&self, roster: &[Runner]) -> Result<Snapshot> {
        self.1.snapshot(|tx| {
            let runners = latest(tx, roster)?;
            snapshot(tx, runners, now()?)
        })
    }

    pub fn change_policy(&self, roster: &[Runner], claim: &Claim) -> Result<Snapshot> {
        let Command::Apply { change } = &claim.command else {
            return Err(Error::Invalid);
        };
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::ReadCommitted)
            .start()?;
        // READ COMMITTED is intentional. Take a new snapshot after every
        // prior claim, release and administrator decision has committed.
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])?;
        let mut runners = latest(&mut tx, roster)?;
        let r = runners
            .iter_mut()
            .find(|r| r.name == change.runner.name)
            .ok_or(Error::Conflict)?;
        let t = now()?;
        if r != &change.runner || !change.valid(t) || !claim.timely(t) {
            return Err(Error::Conflict);
        }
        let row=tx.query_opt(
            "INSERT INTO runner_policy_events
            (request_id,actor,runner,member_name,network,maximum,previous_quota,quota,used,previous_paused,paused,recorded_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,to_timestamp($12::bigint)) ON CONFLICT (request_id) DO NOTHING
            RETURNING revision",
            &[&claim.request_id,&claim.principal,&r.name,&r.owner,&r.network,&(r.maximum as i16),
              &(r.quota as i16),&(change.quota as i16),&(r.used as i16),&r.paused,&change.paused,&(t as i64)]
        )?.ok_or(Error::Conflict)?;
        r.revision = timestamp(&row, "revision")?;
        r.quota = change.quota;
        r.paused = change.paused;
        let result = snapshot(&mut tx, runners, t)?;
        if !claim.timely(now()?) {
            return Err(Error::Conflict);
        }
        tx.commit()?;
        Ok(result)
    }
}
