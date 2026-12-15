//! Enrollment is a startup decision under the same lock as cells_audit.
//! Subscribers advance only their own local checkpoints. A read never
//! reserves a slot, touches a worker or changes the operation history.
use super::{Writer, db_error, tasks::Error};
use cells_core::{
    compute::label,
    events::{Event, LIMIT, MAX, Page, key},
};
use postgres::{IsolationLevel, Row};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io};

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::test_events;

#[derive(Clone, Debug)]
pub struct Enrollment {
    pub feed_id: String,
    pub runner: String,
    pub owner: String,
    pub binding: [u8; 32],
}

fn unique(feeds: &[Enrollment]) -> bool {
    let mut ids = BTreeSet::new();
    let mut runners = BTreeSet::new();
    feeds.len() <= 16
        && feeds.iter().all(|f| {
            key(&f.feed_id)
                && label(&f.runner)
                && label(&f.owner)
                && f.runner != "operator"
                && f.owner != "operator"
                && f.owner != f.runner
                && ids.insert(&f.feed_id)
                && runners.insert(&f.runner)
        })
}

impl Writer {
    pub fn event_ledger(&self) -> io::Result<String> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("ledger unavailable"))?
            .query_one("SELECT ledger_id FROM runner_event_ledger", &[])
            .map_err(db_error)?
            .try_get(0)
            .map_err(db_error)
    }

    /// Removing an ID permanently retires it. No row can be adopted by a
    /// namesake, replacement key or a later return to the original owner.
    pub fn configure_event_feeds(&self, requested: Option<&[Enrollment]>) -> io::Result<()> {
        let mut db = self
            .0
            .lock()
            .map_err(|_| io::Error::other("ledger unavailable"))?;
        let Some(feeds) = requested else {
            return super::refuse_active_feeds(&mut db);
        };
        if !unique(feeds) {
            return Err(io::Error::other("invalid or duplicate feed enrollment"));
        }
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(db_error)?;
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
            .map_err(db_error)?;
        let active: Vec<&str> = feeds.iter().map(|e| e.feed_id.as_str()).collect();
        tx.execute(
            "UPDATE runner_event_feeds SET retired_at=clock_timestamp()
              WHERE retired_at IS NULL AND NOT (feed_id=ANY($1::text[]))",
            &[&active],
        )
        .map_err(db_error)?;
        for f in feeds {
            let args: &[&(dyn postgres::types::ToSql + Sync)] =
                &[&f.feed_id, &f.runner, &f.owner, &&f.binding[..]];
            // Existing allocations are linked to the original runner by
            // name. Do not adopt them into a new owner's event history.
            let enrolled = tx
                .execute(
                    "INSERT INTO runner_event_feeds(feed_id,runner,owner_id,binding)
                 VALUES ($1,$2,$3,$4) ON CONFLICT(feed_id) DO NOTHING",
                    args,
                )
                .map_err(db_error)?;
            if enrolled == 1
                && tx
                    .query_opt(
                        "SELECT 1 FROM ownership WHERE actor=$1 AND released_at IS NULL LIMIT 1",
                        &[&f.runner],
                    )
                    .map_err(db_error)?
                    .is_some()
            {
                return Err(io::Error::other(
                    "drain runner allocations before enrolling a feed",
                ));
            }
            if tx
                .query_opt(
                    "SELECT 1 FROM runner_event_feeds WHERE feed_id=$1 AND runner=$2
                 AND owner_id=$3 AND binding=$4 AND retired_at IS NULL",
                    args,
                )
                .map_err(db_error)?
                .is_none()
            {
                return Err(io::Error::other("retired or changed feed identity"));
            }
        }
        tx.commit().map_err(db_error)
    }

    /// Read both the tail and original activity records in one primary
    /// snapshot. A hole or malformed event fails the whole page.
    pub fn read_events(
        &self,
        runner: &str,
        owner: &str,
        feed: &str,
        after: u64,
        limit: usize,
    ) -> Result<Option<Page>, Error> {
        if !key(feed) || after > MAX || !(1..=LIMIT).contains(&limit) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let Some(row) = tx.query_opt(
                "SELECT tail FROM runner_event_feeds
                  WHERE feed_id=$1 AND runner=$2 AND owner_id=$3 AND retired_at IS NULL",
                &[&feed, &runner, &owner],
            )?
            else {
                return Ok(None);
            };
            let tail = u64::try_from(row.try_get::<_, i64>(0)?).map_err(|_| Error::Unavailable)?;
            if tail > MAX {
                return Err(Error::Unavailable);
            }
            if after > tail {
                return Ok(None);
            }
            let end = tail.min(after + limit as u64);
            // Include the saved checkpoint. A missing anchor must fail even
            // when the subscriber is already at the tail.
            let anchor = usize::from(after != 0);
            let rows = tx.query(
                "SELECT i.ordinal, floor(extract(epoch FROM a.recorded_at))::bigint,
                        a.request_id,a.verb,a.state,a.cell_id
                 FROM runner_event_items i JOIN activity a
                   ON a.cursor=i.source_cursor AND a.request_id=i.request_id AND a.state=i.phase
                 WHERE i.feed_id=$1 AND a.actor=$2 AND i.ordinal>=$3 AND i.ordinal<=$4
                 ORDER BY i.ordinal LIMIT 33",
                &[&feed, &runner, &(after as i64), &(end as i64)],
            )?;
            if rows.len() != (end - after) as usize + anchor {
                return Err(Error::Unavailable);
            }
            let page = Page {
                cursor: format!("{feed}.{end}"),
                events: rows[anchor..]
                    .iter()
                    .map(|row| project(row, feed))
                    .collect::<Result<_, _>>()?,
                more: end < tail,
            };
            page.valid(feed, after, limit)
                .then_some(Some(page))
                .ok_or(Error::Unavailable)
        })
    }
}

fn project(row: &Row, feed: &str) -> Result<Event, Error> {
    let ordinal: i64 = row.try_get(0)?;
    let at = u64::try_from(row.try_get::<_, i64>(1)?).map_err(|_| Error::Unavailable)?;
    let request: &str = row.try_get(2)?;
    if !key(request) {
        return Err(Error::Unavailable);
    }
    let verb: &str = row.try_get(3)?;
    let phase: &str = row.try_get(4)?;
    let (action, state) = match (verb, phase) {
        (
            "create-refused" | "run-refused" | "delete-refused" | "stop-unsent" | "start-unsent",
            "unconfirmed",
        ) => (verb.split_once('-').ok_or(Error::Unavailable)?.0, "refused"),
        (_, "dispatched") => (verb, "pending"),
        (_, "ok" | "unconfirmed") => (verb, phase),
        _ => return Err(Error::Unavailable),
    };
    // This reference pairs observations within one enrollment. It cannot
    // be used as the runner's original launch key or an audit lookup token.
    let hash = Sha256::digest(format!("cells/runner-events/v1/{feed}/{request}"));
    let mut short = [0u8; 16];
    short.copy_from_slice(&hash[..16]);
    Ok(Event {
        cursor: format!("{feed}.{ordinal}"),
        at,
        operation_id: format!("{:032x}", u128::from_be_bytes(short)),
        action: action.into(),
        state: state.into(),
        cell_id: row.try_get(5)?,
    })
}
