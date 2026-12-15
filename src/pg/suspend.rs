//! Durable suspend and wake ledger backed by PostgreSQL.
//!
//! Every transition takes the controller's lifecycle advisory lock
//! (`438496305003`) before touching `operations`, `suspended_cells`, or
//! `suspend_transitions`, and commits before any worker I/O. Suspended Cells
//! release compute only on confirmed stop while keeping storage charged via a
//! database trigger on `ownership`. Ambiguous or lost replies are reconciled
//! against observed worker state without replaying commands or double-charging.

use super::{Writer, tasks::Error};
use cells_core::{
    Resources,
    suspend::{Error as SuspendError, Identity, IdlePolicy, Record, State, Trigger, cell_id, key},
};
use postgres::{IsolationLevel, Transaction};
use std::io;

type Result<T> = std::result::Result<T, Error>;

fn map_err(err: SuspendError) -> Error {
    match err {
        SuspendError::InvalidInput | SuspendError::InvalidPolicy => Error::Invalid,
        SuspendError::IdentityMismatch | SuspendError::Revoked => Error::Denied,
        SuspendError::InsufficientCapacity => Error::Full,
        SuspendError::InvalidState
        | SuspendError::StaleGeneration
        | SuspendError::LeaseExpired
        | SuspendError::Deleted
        | SuspendError::NotIdle
        | SuspendError::DuplicateRequest
        | SuspendError::UncertainTransition => Error::Conflict,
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

fn encode_record(record: &Record) -> Result<Vec<u8>> {
    if !record.valid() {
        return Err(Error::Unavailable);
    }
    serde_json::to_vec(record).map_err(|_| Error::Unavailable)
}

fn encode_receipt<T: serde::Serialize>(receipt: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(receipt).map_err(|_| Error::Unavailable)
}

fn has_delete_intent(tx: &mut Transaction<'_>, cid: &str) -> Result<bool> {
    Ok(tx
        .query_one(
            "SELECT EXISTS(
                 SELECT 1 FROM operations
                 WHERE cell_id = $1 AND verb IN ('delete', 'member-delete')
             )",
            &[&cid],
        )?
        .try_get(0)?)
}

fn verify_active_ownership(
    tx: &mut Transaction<'_>,
    launch_key: &str,
    actor: &str,
    cid: &str,
    host: &str,
) -> Result<()> {
    tx.query_opt(
        "SELECT 1
         FROM ownership o
         JOIN assignments a ON a.id = o.cell_id AND a.host = o.host
         WHERE o.request_id = $1
           AND o.actor = $2
           AND o.cell_id = $3
           AND o.host = $4
           AND o.released_at IS NULL
         FOR SHARE OF o, a",
        &[&launch_key, &actor, &cid, &host],
    )?
    .ok_or(Error::Denied)?;
    Ok(())
}

/// Non-clone capability returned by `begin_suspend`. Must be settled once via
/// `finish_suspend` after the worker exchange.
#[derive(Debug, PartialEq, Eq)]
pub struct SuspendTicket {
    cell_id: String,
    host: String,
    runner: String,
    owner: String,
    generation: u64,
    expires_at: u64,
    request_id: String,
    trigger: Trigger,
}

impl SuspendTicket {
    pub fn cell_id(&self) -> &str {
        &self.cell_id
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn runner(&self) -> &str {
        &self.runner
    }
    pub fn owner(&self) -> &str {
        &self.owner
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
    pub fn trigger(&self) -> Trigger {
        self.trigger
    }
}

/// Non-clone capability returned by `begin_wake`. Must be settled once via
/// `finish_wake` after the worker exchange.
#[derive(Debug, PartialEq, Eq)]
pub struct WakeTicket {
    cell_id: String,
    host: String,
    runner: String,
    owner: String,
    prior_generation: u64,
    expires_at: u64,
    request_id: String,
}

impl WakeTicket {
    pub fn cell_id(&self) -> &str {
        &self.cell_id
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn runner(&self) -> &str {
        &self.runner
    }
    pub fn owner(&self) -> &str {
        &self.owner
    }
    pub fn prior_generation(&self) -> u64 {
        self.prior_generation
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspendOutcome {
    /// Worker confirmed the guest stopped cleanly at the exact generation and lease.
    Confirmed,
    /// Transport proved the stop command never reached the worker.
    Unsent,
    /// Reply lost, timed out, or malformed. Keep reservations until reconciled.
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WakeOutcome {
    /// Worker confirmed boot with the next generation and original hard lease expiry.
    Confirmed {
        observed_generation: u64,
        observed_expires_at: u64,
    },
    /// Transport proved the start command was never sent or was refused pre-boot.
    Unsent,
    /// Reply lost, timed out, or malformed. Keep reservations until reconciled.
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservedWorkerState {
    Running { generation: u64, expires_at: u64 },
    Stopped { generation: u64, expires_at: u64 },
    Deleted,
}

fn load_for_update(tx: &mut Transaction<'_>, cid: &str) -> Result<(Record, String)> {
    let row = tx
        .query_opt(
            "SELECT record, launch_key FROM suspended_cells WHERE cell_id = $1 FOR UPDATE",
            &[&cid],
        )?
        .ok_or(Error::Unknown)?;
    let bytes: &[u8] = row.try_get(0)?;
    let record = Record::parse(bytes).ok_or(Error::Unavailable)?;
    let launch_key: String = row.try_get(1)?;
    Ok((record, launch_key))
}

fn persist_record(tx: &mut Transaction<'_>, record: &Record) -> Result<()> {
    let bytes = encode_record(record)?;
    let generation = i64::try_from(record.generation).map_err(|_| Error::Unavailable)?;
    let changed = tx.execute(
        "UPDATE suspended_cells
         SET state = $2,
             generation = $3,
             revoked = $4,
             pending_request_id = $5,
             record = $6
         WHERE cell_id = $1",
        &[
            &record.cell_id,
            &record.state.as_str(),
            &generation,
            &record.revoked,
            &record.pending_request_id,
            &bytes,
        ],
    )?;
    if changed != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

impl Writer {
    fn suspend_tx<T>(&self, f: impl FnOnce(&mut Transaction<'_>) -> Result<T>) -> Result<T> {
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

    pub fn require_no_suspend(&self) -> io::Result<()> {
        let mut db = self
            .0
            .lock()
            .map_err(|_| io::Error::other("ledger unavailable"))?;
        super::refuse_active_suspend(&mut db)
    }

    /// Register an active, owned Cell in the suspend ledger with its idle policy
    /// and configured resource reservation.
    #[allow(clippy::too_many_arguments)]
    pub fn register_suspend_cell(
        &self,
        launch_key: &str,
        cid: &str,
        generation: u64,
        host: &str,
        runner: &str,
        owner: &str,
        expires_at: u64,
        configured: Resources,
        idle_policy: Option<IdlePolicy>,
    ) -> Result<Record> {
        if !key(launch_key) || !cell_id(cid) {
            return Err(Error::Invalid);
        }
        self.suspend_tx(|tx| {
            verify_active_ownership(tx, launch_key, runner, cid, host)?;
            if has_delete_intent(tx, cid)? {
                return Err(Error::Conflict);
            }
            let now = clock(tx)?;
            let record = Record::active(
                cid,
                generation,
                host,
                runner,
                owner,
                expires_at,
                configured,
                idle_policy,
                now,
            )
            .map_err(map_err)?;
            let bytes = encode_record(&record)?;
            let gen_i64 = i64::try_from(record.generation).map_err(|_| Error::Invalid)?;
            let exp_i64 = i64::try_from(record.expires_at).map_err(|_| Error::Invalid)?;
            let scratch_i32 =
                i32::try_from(record.configured.scratch_gib).map_err(|_| Error::Invalid)?;
            let inserted = tx.execute(
                "INSERT INTO suspended_cells (
                     cell_id, launch_key, actor, owner_id, host, state,
                     generation, expires_at, scratch_gib, revoked,
                     pending_request_id, record
                 )
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, false, NULL, $10)
                 ON CONFLICT DO NOTHING",
                &[
                    &record.cell_id,
                    &launch_key,
                    &record.runner,
                    &record.owner,
                    &record.host,
                    &record.state.as_str(),
                    &gen_i64,
                    &exp_i64,
                    &scratch_i32,
                    &bytes,
                ],
            )?;
            if inserted != 1 {
                return Err(Error::Conflict);
            }
            Ok(record)
        })
    }

    /// Read-only status lookup restricted to the owning runner.
    pub fn suspend_status(&self, cid: &str, actor: &str) -> Result<Record> {
        if !cell_id(cid) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let row = tx
                .query_opt(
                    "SELECT actor, record FROM suspended_cells WHERE cell_id = $1",
                    &[&cid],
                )?
                .ok_or(Error::Unknown)?;
            let owner_actor: String = row.try_get(0)?;
            if owner_actor != actor {
                return Err(Error::Denied);
            }
            let bytes: &[u8] = row.try_get(1)?;
            let record = Record::parse(bytes).ok_or(Error::Unavailable)?;
            if record.runner != actor || record.cell_id != cid {
                return Err(Error::Denied);
            }
            Ok(record)
        })
    }

    /// Transactionally record a suspend intent (`Active -> Suspending`) before
    /// sending `stop` to the worker. Compute remains charged until confirmation.
    pub fn begin_suspend(
        &self,
        id: Identity<'_>,
        request_id: &str,
        trigger: Trigger,
    ) -> Result<SuspendTicket> {
        if !id.valid() || !key(request_id) {
            return Err(Error::Invalid);
        }
        self.suspend_tx(|tx| {
            let (mut record, launch_key) = load_for_update(tx, id.cell_id)?;
            if record.runner != id.runner || record.owner != id.owner || record.host != id.host {
                return Err(Error::Denied);
            }
            if record.state == State::Deleted {
                return Err(Error::Conflict);
            }
            if record.revoked {
                return Err(Error::Denied);
            }
            verify_active_ownership(
                tx,
                &launch_key,
                &record.runner,
                &record.cell_id,
                &record.host,
            )?;
            if has_delete_intent(tx, &record.cell_id)? {
                return Err(Error::Conflict);
            }
            let now = clock(tx)?;
            record
                .begin_suspend(id, request_id, trigger, now)
                .map_err(map_err)?;
            let inserted = tx.execute(
                "INSERT INTO operations (request_id, verb, actor, host, cell_id, state)
                 VALUES ($1, 'suspend', $2, $3, $4, 'dispatched')
                 ON CONFLICT DO NOTHING",
                &[&request_id, &record.runner, &record.host, &record.cell_id],
            )?;
            if inserted != 1 {
                return Err(Error::Conflict);
            }
            let from_gen = i64::try_from(record.generation).map_err(|_| Error::Unavailable)?;
            let logged = tx.execute(
                "INSERT INTO suspend_transitions (
                     request_id, cell_id, action, from_generation, outcome
                 )
                 VALUES ($1, $2, 'suspend', $3, 'pending')
                 ON CONFLICT DO NOTHING",
                &[&request_id, &record.cell_id, &from_gen],
            )?;
            if logged != 1 {
                return Err(Error::Conflict);
            }
            persist_record(tx, &record)?;
            Ok(SuspendTicket {
                cell_id: record.cell_id,
                host: record.host,
                runner: record.runner,
                owner: record.owner,
                generation: record.generation,
                expires_at: record.expires_at,
                request_id: request_id.to_owned(),
                trigger,
            })
        })
    }

    /// Settle a previously claimed suspend ticket after the worker exchange.
    pub fn finish_suspend(&self, ticket: SuspendTicket, outcome: SuspendOutcome) -> Result<Record> {
        self.suspend_tx(|tx| {
            let (mut record, _) = load_for_update(tx, &ticket.cell_id)?;
            if record.state != State::Suspending
                || record.pending_request_id.as_deref() != Some(ticket.request_id.as_str())
            {
                return Err(Error::Conflict);
            }
            let now = clock(tx)?;
            match outcome {
                SuspendOutcome::Confirmed => {
                    let receipt = record
                        .confirm_suspend(&ticket.request_id, ticket.trigger, now)
                        .map_err(map_err)?;
                    let receipt_bytes = encode_receipt(&receipt)?;
                    let op_updated = tx.execute(
                        "UPDATE operations
                         SET state = 'ok', finished_at = clock_timestamp()
                         WHERE request_id = $1 AND verb = 'suspend' AND state = 'dispatched'",
                        &[&ticket.request_id],
                    )?;
                    let tr_updated = tx.execute(
                        "UPDATE suspend_transitions
                         SET outcome = 'confirmed', receipt = $2, settled_at = clock_timestamp()
                         WHERE request_id = $1 AND outcome = 'pending'",
                        &[&ticket.request_id, &receipt_bytes],
                    )?;
                    if op_updated != 1 || tr_updated != 1 {
                        return Err(Error::Conflict);
                    }
                    persist_record(tx, &record)?;
                }
                SuspendOutcome::Unsent => {
                    record.abort_suspend(&ticket.request_id).map_err(map_err)?;
                    let op_updated = tx.execute(
                        "UPDATE operations
                         SET verb = 'suspend-unsent', state = 'unconfirmed',
                             finished_at = clock_timestamp()
                         WHERE request_id = $1 AND verb = 'suspend' AND state = 'dispatched'",
                        &[&ticket.request_id],
                    )?;
                    let tr_updated = tx.execute(
                        "UPDATE suspend_transitions
                         SET outcome = 'aborted', settled_at = clock_timestamp()
                         WHERE request_id = $1 AND outcome = 'pending'",
                        &[&ticket.request_id],
                    )?;
                    if op_updated != 1 || tr_updated != 1 {
                        return Err(Error::Conflict);
                    }
                    persist_record(tx, &record)?;
                }
                SuspendOutcome::Uncertain => {
                    // Leave state as `suspending` with compute & storage reserved.
                    let op_updated = tx.execute(
                        "UPDATE operations
                         SET state = 'unconfirmed', finished_at = clock_timestamp()
                         WHERE request_id = $1 AND verb = 'suspend' AND state = 'dispatched'",
                        &[&ticket.request_id],
                    )?;
                    let tr_updated = tx.execute(
                        "UPDATE suspend_transitions
                         SET outcome = 'unconfirmed', settled_at = clock_timestamp()
                         WHERE request_id = $1 AND outcome = 'pending'",
                        &[&ticket.request_id],
                    )?;
                    if op_updated != 1 || tr_updated != 1 {
                        return Err(Error::Conflict);
                    }
                }
            }
            Ok(record)
        })
    }

    /// Transactionally record a wake intent (`Suspended -> Waking`) before
    /// sending `start` to the worker. Requires unexpired lease, available host
    /// compute headroom, no revocation/deletion, and exact identity + generation.
    pub fn begin_wake(
        &self,
        id: Identity<'_>,
        request_id: &str,
        available_capacity: Resources,
    ) -> Result<WakeTicket> {
        if !id.valid() || !key(request_id) {
            return Err(Error::Invalid);
        }
        self.suspend_tx(|tx| {
            let (mut record, launch_key) = load_for_update(tx, id.cell_id)?;
            if record.runner != id.runner || record.owner != id.owner || record.host != id.host {
                return Err(Error::Denied);
            }
            if record.state == State::Deleted {
                return Err(Error::Conflict);
            }
            if record.revoked {
                return Err(Error::Denied);
            }
            verify_active_ownership(
                tx,
                &launch_key,
                &record.runner,
                &record.cell_id,
                &record.host,
            )?;
            if has_delete_intent(tx, &record.cell_id)? {
                return Err(Error::Conflict);
            }
            let now = clock(tx)?;
            record
                .begin_wake(id, request_id, available_capacity, now)
                .map_err(map_err)?;
            let inserted = tx.execute(
                "INSERT INTO operations (request_id, verb, actor, host, cell_id, state)
                 VALUES ($1, 'wake', $2, $3, $4, 'dispatched')
                 ON CONFLICT DO NOTHING",
                &[&request_id, &record.runner, &record.host, &record.cell_id],
            )?;
            if inserted != 1 {
                return Err(Error::Conflict);
            }
            let from_gen = i64::try_from(record.generation).map_err(|_| Error::Unavailable)?;
            let logged = tx.execute(
                "INSERT INTO suspend_transitions (
                     request_id, cell_id, action, from_generation, outcome
                 )
                 VALUES ($1, $2, 'wake', $3, 'pending')
                 ON CONFLICT DO NOTHING",
                &[&request_id, &record.cell_id, &from_gen],
            )?;
            if logged != 1 {
                return Err(Error::Conflict);
            }
            persist_record(tx, &record)?;
            Ok(WakeTicket {
                cell_id: record.cell_id,
                host: record.host,
                runner: record.runner,
                owner: record.owner,
                prior_generation: record.generation,
                expires_at: record.expires_at,
                request_id: request_id.to_owned(),
            })
        })
    }

    /// Settle a previously claimed wake ticket after the worker exchange.
    pub fn finish_wake(&self, ticket: WakeTicket, outcome: WakeOutcome) -> Result<Record> {
        self.suspend_tx(|tx| {
            let (mut record, _) = load_for_update(tx, &ticket.cell_id)?;
            if record.state != State::Waking
                || record.pending_request_id.as_deref() != Some(ticket.request_id.as_str())
            {
                return Err(Error::Conflict);
            }
            let now = clock(tx)?;
            let effective = match outcome {
                WakeOutcome::Confirmed {
                    observed_generation,
                    observed_expires_at,
                } if record.generation.checked_add(1) == Some(observed_generation)
                    && observed_expires_at == record.expires_at =>
                {
                    WakeOutcome::Confirmed {
                        observed_generation,
                        observed_expires_at,
                    }
                }
                WakeOutcome::Confirmed { .. } => WakeOutcome::Uncertain,
                other => other,
            };
            match effective {
                WakeOutcome::Confirmed { .. } => {
                    let receipt = record
                        .confirm_wake(&ticket.request_id, now)
                        .map_err(map_err)?;
                    let receipt_bytes = encode_receipt(&receipt)?;
                    let to_gen =
                        i64::try_from(record.generation).map_err(|_| Error::Unavailable)?;
                    let op_updated = tx.execute(
                        "UPDATE operations
                         SET state = 'ok', finished_at = clock_timestamp()
                         WHERE request_id = $1 AND verb = 'wake' AND state = 'dispatched'",
                        &[&ticket.request_id],
                    )?;
                    let tr_updated = tx.execute(
                        "UPDATE suspend_transitions
                         SET outcome = 'confirmed',
                             to_generation = $2,
                             receipt = $3,
                             settled_at = clock_timestamp()
                         WHERE request_id = $1 AND outcome = 'pending'",
                        &[&ticket.request_id, &to_gen, &receipt_bytes],
                    )?;
                    if op_updated != 1 || tr_updated != 1 {
                        return Err(Error::Conflict);
                    }
                    persist_record(tx, &record)?;
                }
                WakeOutcome::Unsent => {
                    record.abort_wake(&ticket.request_id).map_err(map_err)?;
                    let op_updated = tx.execute(
                        "UPDATE operations
                         SET verb = 'wake-unsent', state = 'unconfirmed',
                             finished_at = clock_timestamp()
                         WHERE request_id = $1 AND verb = 'wake' AND state = 'dispatched'",
                        &[&ticket.request_id],
                    )?;
                    let tr_updated = tx.execute(
                        "UPDATE suspend_transitions
                         SET outcome = 'aborted', settled_at = clock_timestamp()
                         WHERE request_id = $1 AND outcome = 'pending'",
                        &[&ticket.request_id],
                    )?;
                    if op_updated != 1 || tr_updated != 1 {
                        return Err(Error::Conflict);
                    }
                    persist_record(tx, &record)?;
                }
                WakeOutcome::Uncertain => {
                    // Leave state as `waking` with compute & storage reserved.
                    let op_updated = tx.execute(
                        "UPDATE operations
                         SET state = 'unconfirmed', finished_at = clock_timestamp()
                         WHERE request_id = $1 AND verb = 'wake' AND state = 'dispatched'",
                        &[&ticket.request_id],
                    )?;
                    let tr_updated = tx.execute(
                        "UPDATE suspend_transitions
                         SET outcome = 'unconfirmed', settled_at = clock_timestamp()
                         WHERE request_id = $1 AND outcome = 'pending'",
                        &[&ticket.request_id],
                    )?;
                    if op_updated != 1 || tr_updated != 1 {
                        return Err(Error::Conflict);
                    }
                }
            }
            Ok(record)
        })
    }

    /// Reconcile an ambiguous / lost-reply `Suspending` or `Waking` transition
    /// using an authenticated worker observation without replaying commands or
    /// double-charging resources.
    pub fn reconcile_suspend(
        &self,
        id: Identity<'_>,
        observed: ObservedWorkerState,
        trigger_hint: Trigger,
    ) -> Result<Record> {
        if !id.valid() {
            return Err(Error::Invalid);
        }
        self.suspend_tx(|tx| {
            let (mut record, _) = load_for_update(tx, id.cell_id)?;
            if record.runner != id.runner || record.owner != id.owner || record.host != id.host {
                return Err(Error::Denied);
            }
            let now = clock(tx)?;
            match record.state {
                State::Active | State::Suspended | State::Deleted => Ok(record),
                State::Suspending => {
                    let req = record
                        .pending_request_id
                        .clone()
                        .ok_or(Error::Unavailable)?;
                    let outcome: String = tx
                        .query_opt(
                            "SELECT outcome FROM suspend_transitions
                             WHERE request_id = $1 AND cell_id = $2 AND action = 'suspend'",
                            &[&req, &record.cell_id],
                        )?
                        .ok_or(Error::Unavailable)?
                        .try_get(0)?;
                    if outcome != "unconfirmed" {
                        return Err(Error::Conflict);
                    }
                    match observed {
                        ObservedWorkerState::Stopped {
                            generation,
                            expires_at,
                        } if generation == record.generation && expires_at == record.expires_at => {
                            let receipt = record
                                .confirm_suspend(&req, trigger_hint, now)
                                .map_err(map_err)?;
                            let receipt_bytes = encode_receipt(&receipt)?;
                            let updated = tx.execute(
                                "UPDATE suspend_transitions
                                 SET outcome = 'confirmed',
                                     receipt = $2,
                                     settled_at = clock_timestamp()
                                 WHERE request_id = $1 AND outcome = 'unconfirmed'",
                                &[&req, &receipt_bytes],
                            )?;
                            if updated != 1 {
                                return Err(Error::Conflict);
                            }
                            persist_record(tx, &record)?;
                            Ok(record)
                        }
                        ObservedWorkerState::Running {
                            generation,
                            expires_at,
                        } if generation == record.generation && expires_at == record.expires_at => {
                            record.abort_suspend(&req).map_err(map_err)?;
                            let updated = tx.execute(
                                "UPDATE suspend_transitions
                                 SET outcome = 'aborted', settled_at = clock_timestamp()
                                 WHERE request_id = $1 AND outcome = 'unconfirmed'",
                                &[&req],
                            )?;
                            if updated != 1 {
                                return Err(Error::Conflict);
                            }
                            persist_record(tx, &record)?;
                            Ok(record)
                        }
                        _ => Err(Error::Conflict),
                    }
                }
                State::Waking => {
                    let req = record
                        .pending_request_id
                        .clone()
                        .ok_or(Error::Unavailable)?;
                    let outcome: String = tx
                        .query_opt(
                            "SELECT outcome FROM suspend_transitions
                             WHERE request_id = $1 AND cell_id = $2 AND action = 'wake'",
                            &[&req, &record.cell_id],
                        )?
                        .ok_or(Error::Unavailable)?
                        .try_get(0)?;
                    if outcome != "unconfirmed" {
                        return Err(Error::Conflict);
                    }
                    match observed {
                        ObservedWorkerState::Running {
                            generation,
                            expires_at,
                        } if record.generation.checked_add(1) == Some(generation)
                            && expires_at == record.expires_at =>
                        {
                            let receipt = record.confirm_wake(&req, now).map_err(map_err)?;
                            let receipt_bytes = encode_receipt(&receipt)?;
                            let to_gen =
                                i64::try_from(record.generation).map_err(|_| Error::Unavailable)?;
                            let updated = tx.execute(
                                "UPDATE suspend_transitions
                                 SET outcome = 'confirmed',
                                     to_generation = $2,
                                     receipt = $3,
                                     settled_at = clock_timestamp()
                                 WHERE request_id = $1 AND outcome = 'unconfirmed'",
                                &[&req, &to_gen, &receipt_bytes],
                            )?;
                            if updated != 1 {
                                return Err(Error::Conflict);
                            }
                            persist_record(tx, &record)?;
                            Ok(record)
                        }
                        ObservedWorkerState::Stopped {
                            generation,
                            expires_at,
                        } if generation == record.generation && expires_at == record.expires_at => {
                            record.abort_wake(&req).map_err(map_err)?;
                            let updated = tx.execute(
                                "UPDATE suspend_transitions
                                 SET outcome = 'aborted', settled_at = clock_timestamp()
                                 WHERE request_id = $1 AND outcome = 'unconfirmed'",
                                &[&req],
                            )?;
                            if updated != 1 {
                                return Err(Error::Conflict);
                            }
                            persist_record(tx, &record)?;
                            Ok(record)
                        }
                        _ => Err(Error::Conflict),
                    }
                }
            }
        })
    }

    /// Irreversibly revoke suspend/wake authority for a Cell.
    pub fn revoke_suspend(&self, cid: &str, actor: &str, owner: &str) -> Result<Record> {
        if !cell_id(cid) {
            return Err(Error::Invalid);
        }
        self.suspend_tx(|tx| {
            let (mut record, _) = load_for_update(tx, cid)?;
            if record.runner != actor || record.owner != owner {
                return Err(Error::Denied);
            }
            record.revoke();
            persist_record(tx, &record)?;
            Ok(record)
        })
    }

    /// Verified deletion of a tracked Cell. Fences concurrent suspend/wake,
    /// transitions `suspended_cells` to terminal `deleted` (releasing storage
    /// reservation), removes the assignment, and records the confirmed `delete`
    /// operation so `cells_audit` releases `ownership.released_at` atomically.
    pub fn delete_suspended(
        &self,
        cid: &str,
        actor: &str,
        host: &str,
        delete_request_id: &str,
    ) -> Result<Record> {
        if !cell_id(cid) || !key(delete_request_id) {
            return Err(Error::Invalid);
        }
        self.suspend_tx(|tx| {
            let (mut record, launch_key) = load_for_update(tx, cid)?;
            if record.runner != actor || record.host != host {
                return Err(Error::Denied);
            }
            verify_active_ownership(tx, &launch_key, actor, cid, host)?;
            // Reject deletion if an active suspend/wake is still mid-flight.
            if let Some(pending) = record.pending_request_id.as_deref() {
                let outcome: Option<String> = tx
                    .query_opt(
                        "SELECT outcome FROM suspend_transitions WHERE request_id = $1",
                        &[&pending],
                    )?
                    .map(|r| r.try_get(0))
                    .transpose()?;
                if outcome.as_deref() == Some("pending") {
                    return Err(Error::Conflict);
                }
            }
            record.mark_deleted().map_err(map_err)?;
            persist_record(tx, &record)?;
            let deleted_assign = tx.execute(
                "DELETE FROM assignments WHERE id = $1 AND host = $2",
                &[&cid, &host],
            )?;
            if deleted_assign != 1 {
                return Err(Error::Conflict);
            }
            let inserted = tx.execute(
                "INSERT INTO operations (
                     request_id, verb, actor, host, cell_id, state, finished_at
                 )
                 VALUES ($1, 'delete', $2, $3, $4, 'ok', clock_timestamp())
                 ON CONFLICT DO NOTHING",
                &[&delete_request_id, &actor, &host, &cid],
            )?;
            if inserted != 1 {
                return Err(Error::Conflict);
            }
            Ok(record)
        })
    }
}

#[cfg(test)]
pub(super) fn test_suspend(writer: &Writer, ledger: &mut super::Ledger) {
    use super::{Launch, claim, finish};
    use std::sync::Barrier;
    use std::thread;

    const RUNNER: &str = "r57-runner";
    const OTHER_RUNNER: &str = "r57-other";
    const OWNER: &str = "r57-owner";
    const HOST: &str = "r57-host";
    const CELL: &str = "c-57575757575757575757575757575757";
    const CELL2: &str = "c-57575757575757575757575757575758";

    let req = |n: u16| format!("5757ce110001{n:020x}");
    let res = Resources {
        vcpu: 1,
        memory_mib: 1024,
        scratch_gib: 4,
    };
    let make_cell = |launch_key: &str, cid: &str| {
        let name = format!("sandbox-{}", &launch_key[..12]);
        let mut db = writer.0.lock().unwrap();
        let spec = Launch {
            name: &name,
            network: "none",
        };
        claim(
            &mut db,
            launch_key,
            RUNNER,
            4,
            "run",
            None,
            None,
            Some(spec),
        )
        .unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &HOST, &cid],
        )
        .unwrap();
        finish(
            &mut db,
            launch_key,
            Some(HOST),
            Some(cid),
            "ok",
            false,
            None,
        )
        .unwrap();
        name
    };

    let launch1 = req(1);
    let name1 = make_cell(&launch1, CELL);
    let now = writer.suspend_tx(clock).unwrap();
    let expires_at = now + 3600;

    // 1. Register active Cell and verify startup check passes while active.
    let reg = writer
        .register_suspend_cell(
            &launch1,
            CELL,
            1,
            HOST,
            RUNNER,
            OWNER,
            expires_at,
            res,
            Some(IdlePolicy::new(30).unwrap()),
        )
        .unwrap();
    assert_eq!(reg.state, State::Active);
    writer.require_no_suspend().unwrap();

    // Cross-runner status lookup is denied.
    assert_eq!(
        writer.suspend_status(CELL, OTHER_RUNNER),
        Err(Error::Denied)
    );
    assert_eq!(writer.suspend_status(CELL, RUNNER).unwrap(), reg);

    // 2. Idle suspend before timeout elapses is rejected; explicit suspend works.
    let id1 = Identity {
        cell_id: CELL,
        generation: 1,
        host: HOST,
        runner: RUNNER,
        owner: OWNER,
    };
    assert_eq!(
        writer.begin_suspend(id1, &req(2), Trigger::Idle),
        Err(Error::Conflict)
    );
    let ticket = writer
        .begin_suspend(id1, &req(3), Trigger::Explicit)
        .unwrap();
    // Startup check refuses disabling suspend while suspending.
    assert!(writer.require_no_suspend().is_err());

    // 3. PG trigger blocks early release of ownership while suspending/suspended!
    {
        let mut db = writer.0.lock().unwrap();
        assert!(
            db.execute(
                "UPDATE ownership SET released_at = clock_timestamp() WHERE request_id = $1",
                &[&launch1],
            )
            .is_err()
        );
    }

    let suspended = writer
        .finish_suspend(ticket, SuspendOutcome::Confirmed)
        .unwrap();
    assert_eq!(suspended.state, State::Suspended);
    assert_eq!(suspended.expires_at, expires_at);
    assert_eq!(suspended.reserved.vcpu, 0);
    assert_eq!(suspended.reserved.memory_mib, 0);
    assert_eq!(suspended.reserved.scratch_gib, 4);
    assert_eq!(writer.runner_admission(RUNNER, 4).unwrap().used, 1);
    assert!(writer.require_no_suspend().is_err());

    // Even if inventory reconciliation observes an empty host, the PG trigger
    // blocks releasing ownership of the suspended Cell!
    assert!(ledger.observe(HOST, &[]).is_err());
    // Restore assignment if needed (transaction rolled back, so assignment is intact).
    assert_eq!(writer.runner_admission(RUNNER, 4).unwrap().used, 1);
    // Verify direct ownership release is still blocked.
    {
        let mut db = writer.0.lock().unwrap();
        assert!(
            db.execute(
                "UPDATE ownership SET released_at = clock_timestamp() WHERE cell_id = $1",
                &[&CELL],
            )
            .is_err()
        );
    }

    // 4. Cross-runner / cross-host / stale-generation / insufficient-capacity wake refused.
    assert_eq!(
        writer.begin_wake(
            Identity {
                runner: OTHER_RUNNER,
                ..id1
            },
            &req(4),
            res,
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.begin_wake(
            Identity {
                host: "other-host",
                ..id1
            },
            &req(4),
            res,
        ),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.begin_wake(
            Identity {
                generation: 2,
                ..id1
            },
            &req(4),
            res
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        writer.begin_wake(
            id1,
            &req(4),
            Resources {
                vcpu: 0,
                memory_mib: 1024,
                scratch_gib: 0,
            },
        ),
        Err(Error::Full)
    );

    // 5. Lost-reply wake recovery without replay or double-charging.
    let wake_key = req(5);
    let wake_ticket = writer
        .begin_wake(
            id1,
            &wake_key,
            Resources {
                vcpu: 1,
                memory_mib: 1024,
                scratch_gib: 0,
            },
        )
        .unwrap();
    // Concurrent duplicate wake is fenced while Waking.
    assert_eq!(writer.begin_wake(id1, &req(6), res), Err(Error::Conflict));
    // Worker reply lost -> Uncertain leaves state Waking.
    let waking = writer
        .finish_wake(wake_ticket, WakeOutcome::Uncertain)
        .unwrap();
    assert_eq!(waking.state, State::Waking);
    assert_eq!(
        waking.pending_request_id.as_deref(),
        Some(wake_key.as_str())
    );
    // Replaying wake with same or fresh key is refused.
    assert_eq!(writer.begin_wake(id1, &wake_key, res), Err(Error::Conflict));
    assert_eq!(writer.begin_wake(id1, &req(6), res), Err(Error::Conflict));

    // Reconcile against worker observation showing boot succeeded at gen 2.
    let active = writer
        .reconcile_suspend(
            id1,
            ObservedWorkerState::Running {
                generation: 2,
                expires_at,
            },
            Trigger::Explicit,
        )
        .unwrap();
    assert_eq!(active.state, State::Active);
    assert_eq!(active.generation, 2);
    assert_eq!(active.expires_at, expires_at);
    assert_eq!(active.last_wake.as_ref().unwrap().request_id, wake_key);
    assert_eq!(active.last_wake.as_ref().unwrap().prior_generation, 1);
    assert_eq!(active.last_wake.as_ref().unwrap().generation, 2);
    // Quota count remained exactly 1 (no double charge!).
    assert_eq!(writer.runner_admission(RUNNER, 4).unwrap().used, 1);
    // Now that the Cell is Active again, disabling suspend is permitted!
    writer.require_no_suspend().unwrap();

    // 6. Concurrent suspend vs suspend fencing (only one wins).
    let id2 = Identity {
        generation: 2,
        ..id1
    };
    let gate = Barrier::new(2);
    let (r_a, r_b) = thread::scope(|s| {
        let a = s.spawn(|| {
            gate.wait();
            writer.begin_suspend(id2, &req(7), Trigger::Explicit)
        });
        let b = s.spawn(|| {
            gate.wait();
            writer.begin_suspend(id2, &req(8), Trigger::Explicit)
        });
        (a.join().unwrap(), b.join().unwrap())
    });
    let won_ticket = match (r_a, r_b) {
        (Ok(t), Err(Error::Conflict)) | (Err(Error::Conflict), Ok(t)) => t,
        other => panic!("expected exactly one suspend winner, got {other:?}"),
    };
    // Lost-reply suspend recovery where worker confirms stop happened.
    let suspending = writer
        .finish_suspend(won_ticket, SuspendOutcome::Uncertain)
        .unwrap();
    assert_eq!(suspending.state, State::Suspending);
    let reconciled_sus = writer
        .reconcile_suspend(
            id2,
            ObservedWorkerState::Stopped {
                generation: 2,
                expires_at,
            },
            Trigger::Explicit,
        )
        .unwrap();
    assert_eq!(reconciled_sus.state, State::Suspended);
    assert_eq!(reconciled_sus.reserved.vcpu, 0);
    assert_eq!(reconciled_sus.reserved.scratch_gib, 4);

    // 7. Revocation blocks wake; verified deletion releases storage cleanly.
    let revoked = writer.revoke_suspend(CELL, RUNNER, OWNER).unwrap();
    assert!(revoked.revoked);
    assert_eq!(writer.begin_wake(id2, &req(9), res), Err(Error::Denied));

    let deleted = writer
        .delete_suspended(CELL, RUNNER, HOST, &req(10))
        .unwrap();
    assert_eq!(deleted.state, State::Deleted);
    assert_eq!(deleted.reserved, Resources::default());
    assert_eq!(writer.runner_admission(RUNNER, 4).unwrap().used, 0);
    writer.require_no_suspend().unwrap();
    // Wake after deletion is refused.
    assert_eq!(writer.begin_wake(id2, &req(11), res), Err(Error::Conflict));

    // 8. Concurrent delete fences suspend on a second Cell.
    let launch2 = req(20);
    let _name2 = make_cell(&launch2, CELL2);
    writer
        .register_suspend_cell(
            &launch2, CELL2, 1, HOST, RUNNER, OWNER, expires_at, res, None,
        )
        .unwrap();
    writer
        .delete_suspended(CELL2, RUNNER, HOST, &req(21))
        .unwrap();
    assert_eq!(
        writer.begin_suspend(
            Identity {
                cell_id: CELL2,
                generation: 1,
                host: HOST,
                runner: RUNNER,
                owner: OWNER,
            },
            &req(22),
            Trigger::Explicit,
        ),
        Err(Error::Conflict)
    );
    let _ = name1;
}
