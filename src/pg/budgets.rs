//! Resource reservations for operator-defined teams of dedicated runners.
//! Membership affects admission only. Ownership and the lifetime of a charge
//! are always determined by the original runner's ownership record.
use super::{Admission, Writer, admission, db_error};
use cells_core::{
    Resources,
    compute::{Launch, label},
};
use postgres::{GenericClient, IsolationLevel, Transaction};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, io};

#[cfg(test)]
mod races;
#[cfg(test)]
pub(super) use races::test_races;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::test_budgets;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub runner: String,
    pub owner: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Team {
    pub team: String,
    pub cells: u32,
    pub vcpu: u32,
    pub memory_mib: u32,
    pub scratch_gib: u32,
    pub runners: Vec<Binding>,
}

pub fn valid(teams: &[Team]) -> bool {
    let name = |s: &str| label(s) && s != "operator";
    let mut actors = BTreeSet::new();
    teams.len() <= 16
        && teams.windows(2).all(|pair| pair[0].team < pair[1].team)
        && teams.iter().all(|t| {
            name(&t.team)
                && (1..=128).contains(&t.cells)
                && (1..=128).contains(&t.vcpu)
                && (768..=163_840).contains(&t.memory_mib)
                && t.memory_mib.is_multiple_of(128)
                && (1..=512).contains(&t.scratch_gib)
                && (1..=16).contains(&t.runners.len())
                && t.runners
                    .windows(2)
                    .all(|pair| pair[0].runner < pair[1].runner)
                && t.runners.iter().all(|m| {
                    name(&m.runner)
                        && name(&m.owner)
                        && m.runner != m.owner
                        && actors.insert(&m.runner)
                })
        })
        && actors.len() <= 64
}

fn unavailable() -> io::Error {
    io::Error::other("team accounting unavailable")
}

fn current(db: &mut impl GenericClient) -> io::Result<(i64, Vec<Team>)> {
    let Some(row) = db
        .query_opt(
            "SELECT revision,policy FROM team_budget_versions ORDER BY revision DESC LIMIT 1",
            &[],
        )
        .map_err(db_error)?
    else {
        return Ok((0, Vec::new()));
    };
    let text: &str = row.try_get(1).map_err(db_error)?;
    let teams: Vec<Team> = serde_json::from_str(text).map_err(|_| unavailable())?;
    if !valid(&teams) || serde_json::to_string(&teams)? != text {
        return Err(unavailable());
    }
    Ok((row.try_get(0).map_err(db_error)?, teams))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Used {
    cells: i64,
    vcpu: i64,
    memory_mib: i64,
    scratch_gib: i64,
}

impl Team {
    fn contains(&self, actor: &str) -> bool {
        self.runners.iter().any(|m| m.runner == actor)
    }

    // Start from ownership. A pending allocation has neither an assigned
    // host nor a Cell ID. Omitting it would reopen capacity after timeouts.
    fn used(&self, db: &mut impl GenericClient) -> io::Result<Used> {
        let names: Vec<_> = self.runners.iter().map(|m| m.runner.as_str()).collect();
        let row = db
            .query_one(
                "SELECT count(*),coalesce(sum(c.vcpu),0),coalesce(sum(c.memory_mib),0),
                    coalesce(sum(c.scratch_gib),0),
                    count(*) FILTER (WHERE c.request_id IS NULL OR c.team <> $2
                                     OR NOT (o.actor=ANY($1::text[])))
               FROM ownership o LEFT JOIN team_charges c USING(request_id)
              WHERE o.released_at IS NULL AND (o.actor=ANY($1::text[]) OR c.team=$2)",
                &[&names, &self.team],
            )
            .map_err(db_error)?;
        if row.try_get::<_, i64>(4).map_err(db_error)? != 0 {
            return Err(unavailable());
        }
        Ok(Used {
            cells: row.try_get(0).map_err(db_error)?,
            vcpu: row.try_get(1).map_err(db_error)?,
            memory_mib: row.try_get(2).map_err(db_error)?,
            scratch_gib: row.try_get(3).map_err(db_error)?,
        })
    }

    fn fits(&self, used: Used, cost: Resources) -> bool {
        used.cells < i64::from(self.cells)
            && used.vcpu <= i64::from(self.vcpu) - i64::from(cost.vcpu)
            && used.memory_mib <= i64::from(self.memory_mib) - i64::from(cost.memory_mib)
            && used.scratch_gib <= i64::from(self.scratch_gib) - i64::from(cost.scratch_gib)
    }
}

// After a restore, every outstanding charge must still belong to the exact
// team definition under which it was admitted. Another team can independently
// advance the global configuration revision.
fn check_history(tx: &mut Transaction<'_>, active: &[Team]) -> io::Result<()> {
    let mismatch: bool = tx
        .query_one(
            "SELECT EXISTS (
            SELECT FROM team_charges c JOIN ownership o USING(request_id)
            JOIN operations p USING(request_id)
            JOIN team_budget_versions v ON v.revision=c.revision
            WHERE o.released_at IS NULL AND (
                o.actor<>p.actor OR p.verb NOT IN ('create','run') OR NOT EXISTS (
                    SELECT FROM jsonb_array_elements(v.policy::jsonb) original,
                                jsonb_array_elements($1::text::jsonb) current_team,
                                jsonb_array_elements(original->'runners') binding
                    WHERE original=current_team AND original->>'team'=c.team
                      AND binding->>'runner'=o.actor
                )
            )
        )",
            &[&serde_json::to_string(active)?],
        )
        .map_err(db_error)?
        .try_get(0)
        .map_err(db_error)?;
    if mismatch {
        return Err(unavailable());
    }
    Ok(())
}

impl Writer {
    pub fn budget_ledger(&self) -> io::Result<String> {
        self.0
            .lock()
            .map_err(|_| unavailable())?
            .query_one("SELECT ledger_id FROM team_budget_ledger", &[])
            .map_err(db_error)?
            .try_get(0)
            .map_err(db_error)
    }

    /// A missing file is never an implicit reset. Changes to a team require
    /// its old and new members to be drained. Unchanged teams can keep working.
    pub fn configure_budgets(&self, requested: Option<&[Team]>) -> io::Result<()> {
        let mut db = self.0.lock().map_err(|_| unavailable())?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(db_error)?;
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
            .map_err(db_error)?;
        let (_, active) = current(&mut tx)?;
        check_history(&mut tx, &active)?;
        if requested.is_none() && !active.is_empty() {
            return Err(io::Error::other("restore the active team budget file"));
        }
        let next = requested.unwrap_or_default();
        if !valid(next) {
            return Err(io::Error::other("invalid team budget"));
        }
        for team in &active {
            let used = team.used(&mut tx)?;
            if used.cells != 0 && !next.contains(team) {
                return Err(io::Error::other(
                    "drain team allocations before changing budgets",
                ));
            }
        }
        if active != next {
            for team in next.iter().filter(|team| !active.contains(team)) {
                let names: Vec<_> = team.runners.iter().map(|m| m.runner.as_str()).collect();
                let row = tx.query_one(
                    "SELECT EXISTS(SELECT FROM ownership WHERE actor=ANY($1::text[]) AND released_at IS NULL)",
                    &[&names]
                ).map_err(db_error)?;
                if row.try_get::<_, bool>(0).map_err(db_error)? {
                    return Err(io::Error::other("drain existing runner allocations first"));
                }
            }
            tx.execute(
                "INSERT INTO team_budget_versions(policy) VALUES ($1)",
                &[&serde_json::to_string(next)?],
            )
            .map_err(db_error)?;
        }
        tx.commit().map_err(db_error)
    }

    /// Read both limits from the same primary snapshot. No accounting lock,
    /// reservation or policy detail leaves this read-only preview.
    pub fn preview_admission(
        &self,
        actor: &str,
        quota: u16,
        spec: &Launch,
    ) -> io::Result<(Admission, bool)> {
        let mut db = self.0.try_lock().map_err(|_| unavailable())?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .map_err(db_error)?;
        let cap = admission(&mut tx, actor, quota).map_err(|_| unavailable())?;
        let fits = assess(&mut tx, actor, Ok(spec.cost()))?.refusal().is_none();
        tx.commit().map_err(db_error)?;
        Ok((cap, fits))
    }
}

pub(super) enum Decision {
    Independent,
    Refused(&'static str),
    Reserved {
        team: String,
        revision: i64,
        cost: Resources,
    },
}

impl Decision {
    pub(super) fn refusal(&self) -> Option<&'static str> {
        match self {
            Self::Refused(reason) => Some(reason),
            _ => None,
        }
    }

    pub(super) fn reserve(
        self,
        db: &mut Transaction<'_>,
        token: &str,
    ) -> Result<(), postgres::Error> {
        if let Self::Reserved {
            team,
            revision,
            cost,
        } = self
        {
            db.execute(
                "INSERT INTO team_charges(request_id,revision,team,vcpu,memory_mib,scratch_gib)
                 VALUES ($1,$2,$3,$4,$5,$6)",
                &[
                    &token,
                    &revision,
                    &team,
                    &(cost.vcpu as i32),
                    &(cost.memory_mib as i32),
                    &(cost.scratch_gib as i32),
                ],
            )?;
        }
        Ok(())
    }
}

// A launch holds the audit lock for both this read and reserve(). A preview
// uses the same calculation, but immediately discards the proposed charge.
pub(super) fn assess(
    db: &mut Transaction<'_>,
    actor: &str,
    cost: Result<Resources, &'static str>,
) -> io::Result<Decision> {
    let (revision, teams) = current(db)?;
    let Some(t) = teams.into_iter().find(|team| team.contains(actor)) else {
        return Ok(Decision::Independent);
    };
    // Invalid requests cannot reserve resources. Retain the spent key.
    let cost = match cost {
        Err(reason) => return Ok(Decision::Refused(reason)),
        Ok(cost) => cost,
    };
    if !t.fits(t.used(db)?, cost) {
        return Ok(Decision::Refused("quota exceeded"));
    }
    Ok(Decision::Reserved {
        team: t.team,
        revision,
        cost,
    })
}
