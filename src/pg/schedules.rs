//! A schedule belongs to an existing allocation. The recurring controller
//! never creates, renews, starts or deletes a Cell.
use super::{Approval, Writer, live, tasks::Error};
use cells_core::{
    compute::label,
    schedule::{Plan, Run, RunState, State, Status, key},
};
use postgres::{IsolationLevel, Transaction};
use std::io;

mod changes;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::test_schedules;
type Result<T> = std::result::Result<T, Error>;

// The operator supplies a trusted fixed command. Only its digest belongs
// in the database and in runner receipts.
#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    pub plan: Plan,
    pub runner: String,
    pub owner: String,
    pub host: String,
    pub pins: [u8; 32],
}

impl Binding {
    fn valid(&self) -> bool {
        self.plan.valid()
            && self.runner != self.owner
            && [&self.runner, &self.owner, &self.host]
                .into_iter()
                .all(|v| label(v) && v != "operator")
    }

    fn approved(&self) -> Status {
        Status {
            plan: self.plan.clone(),
            state: State::Approved,
            start_request_id: None,
            cancel_request_id: None,
            started_at: None,
            runs: vec![],
        }
    }
}

fn clock(tx: &mut Transaction<'_>) -> Result<u64> {
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )?
        .try_get(0)?;
    u64::try_from(now).map_err(|_| Error::Unavailable)
}

fn check(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Conflict)
}

fn encode(s: &Status) -> Result<Vec<u8>> {
    if !s.valid() {
        return Err(Error::Unavailable);
    }
    serde_json::to_vec(s).map_err(|_| Error::Unavailable)
}

fn save(tx: &mut Transaction<'_>, s: &Status) -> Result<()> {
    check(
        tx.execute(
            "UPDATE runner_schedules SET receipt=$2
         WHERE schedule_id=$1 AND retired_at IS NULL",
            &[&s.plan.schedule_id, &encode(s)?],
        )? == 1,
    )
}

fn load(tx: &mut Transaction<'_>, b: &Binding) -> Result<(Status, String)> {
    let row = tx.query_opt(
        "SELECT receipt, launch_key FROM runner_schedules
         WHERE schedule_id=$1 AND retired_at IS NULL AND actor=$2 AND owner_id=$3 AND host=$4 AND pins=$5",
        &[&b.plan.schedule_id, &b.runner, &b.owner, &b.host, &&b.pins[..]],
    )?.ok_or(Error::Denied)?;
    let status = Status::parse(row.try_get(0)?).ok_or(Error::Unavailable)?;
    if status.plan != b.plan {
        return Err(Error::Denied);
    }
    Ok((status, row.try_get(1)?))
}

fn target(tx: &mut Transaction<'_>, b: &Binding) -> Result<live::Target> {
    let p = &b.plan;
    let t = live::resolve_in(
        tx,
        &b.runner,
        &p.cell_id,
        p.generation,
        Approval::NONE,
        true,
    )
    .map_err(|_| Error::Unavailable)?
    .ok_or(Error::Denied)?;
    if t.host != b.host || t.network != "none" || !key(&t.launch_key) {
        return Err(Error::Denied);
    }
    tx.query_opt(
        "SELECT 1 FROM ownership o JOIN assignments a ON a.id=o.cell_id AND a.host=o.host
         WHERE o.request_id=$1 AND o.actor=$2 AND o.cell_id=$3 AND o.host=$4
           AND o.released_at IS NULL AND a.name=$5 FOR SHARE OF o,a",
        &[&t.launch_key, &b.runner, &p.cell_id, &b.host, &t.name],
    )?
    .ok_or(Error::Denied)?;
    Ok(t)
}

impl Writer {
    fn schedule_tx<T>(&self, f: impl FnOnce(&mut Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])?;
        let value = f(&mut tx)?;
        tx.commit()?;
        Ok(value)
    }

    pub fn require_no_schedule(&self) -> io::Result<()> {
        let mut db = self
            .0
            .lock()
            .map_err(|_| io::Error::other("ledger unavailable"))?;
        super::refuse_active_schedule(&mut db)
    }

    /// Only startup may recover an interrupted dispatch. The lifetime
    /// writer lock rules out a still-active controller on this ledger.
    pub fn enroll_schedule(&self, ledger: &str, proposed: Option<&Binding>) -> Result<()> {
        self.schedule_tx(|tx| {
            if !key(ledger) || tx.query_opt(
                "SELECT 1 FROM schedule_ledger WHERE ledger_id=$1", &[&ledger],
            )?.is_none() {
                return Err(Error::Denied);
            }
            if let Some(row) = tx.query_opt(
                "SELECT receipt, schedule_id FROM runner_schedules WHERE retired_at IS NULL FOR UPDATE", &[],
            )? {
                let mut current = Status::parse(row.try_get(0)?).ok_or(Error::Unavailable)?;
                let id: &str = row.try_get(1)?;
                check(current.plan.schedule_id == id)?;
                // A missing worker result can never make a slot available again.
                if let Some(run) = current.runs.iter().find(|r| r.state == RunState::Running) {
                    let request = run.operation_id.clone().ok_or(Error::Unavailable)?;
                    changes::settle(tx, &mut current, &request, None)?;
                }
                if proposed.is_some_and(|b| b.plan.schedule_id == id) {
                    load(tx, proposed.ok_or(Error::Invalid)?)?;
                    return Ok(());
                }
                if current.state == State::Active {
                    // Explicit withdrawal can always fence future slots. Require
                    // cancellation or withdrawal before offering a different one.
                    check(proposed.is_none())?;
                    changes::block_pending(&mut current)?;
                    save(tx, &current)?;
                }
                check(tx.execute(
                    "UPDATE runner_schedules SET retired_at=clock_timestamp()
                     WHERE schedule_id=$1 AND retired_at IS NULL", &[&id],
                )? == 1)?;
            }
            if let Some(b) = proposed {
                if !b.valid() || !b.approved().can_start(clock(tx)?) {
                    return Err(Error::Invalid);
                }
                let t = target(tx,b)?;
                check(tx.execute(
                    "INSERT INTO runner_schedules(schedule_id,actor,owner_id,host,launch_key,pins,receipt)
                     VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING",
                    &[&b.plan.schedule_id,&b.runner,&b.owner,&b.host,&t.launch_key,&&b.pins[..],&encode(&b.approved())?],
                )? == 1)?;
            }
            Ok(())
        })
    }

    pub fn schedule_status(&self, b: &Binding) -> Result<Status> {
        self.1.snapshot(|tx| Ok(load(tx, b)?.0))
    }

    pub fn schedule_target(&self, b: &Binding) -> Result<String> {
        // Preflight is read-only. Dispatch repeats both checks together
        // under the admission lock after validating the worker response.
        let launch = self.1.snapshot(|tx| Ok(load(tx, b)?.1))?;
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let p = &b.plan;
        let target = live::power(
            &mut db,
            &b.runner,
            &p.cell_id,
            p.generation,
            Approval::NONE,
            true,
        )
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)?;
        check(target.host == b.host && target.network == "none" && launch == target.launch_key)?;
        Ok(target.name)
    }
}
