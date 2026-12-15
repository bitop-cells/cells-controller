//! Durable lease renewal policy and attempt ledger for one existing Cell.
//! Renewal never creates or restarts a guest. Stop, delete and revocation
//! take strict precedence over renewal, and ambiguous worker replies leave
//! the policy blocked for reconciliation rather than replaying.

use super::{Approval, Writer, admission, live, tasks::Error};
use cells_core::renewal::{
    Grant, Policy, ReceiptState, Refusal, RenewalRequest, State, Status, key,
};
use postgres::{IsolationLevel, Transaction};
use std::io;

type Result<T> = std::result::Result<T, Error>;

/// Pinned enrollment binding an operator-approved renewal policy and grant
/// to exact runner, owner, host and credential pins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub policy: Policy,
    pub grant: Grant,
    pub pins: [u8; 32],
}

impl Binding {
    pub fn valid(&self) -> bool {
        self.policy.valid() && self.grant.valid_for(&self.policy)
    }

    pub fn initial_status(&self) -> Option<Status> {
        Status::initial(self.policy.clone(), self.grant.clone())
    }
}

/// A durably claimed renewal attempt awaiting a single worker exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claimed {
    pub sequence: u64,
    pub request_id: String,
    pub previous_expires_at: u64,
    pub requested_expires_at: u64,
    pub name: String,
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

fn refusal_error(refusal: Refusal) -> Error {
    match refusal {
        Refusal::InvalidRequest | Refusal::DuplicateRequestId => Error::Invalid,
        Refusal::PolicyMismatch
        | Refusal::GrantMismatch
        | Refusal::GrantInactive
        | Refusal::CellMismatch
        | Refusal::Revoked => Error::Denied,
        Refusal::StaleGeneration
        | Refusal::StaleExpiry
        | Refusal::Expired
        | Refusal::Stopped
        | Refusal::Deleted
        | Refusal::PendingReconciliation
        | Refusal::Blocked
        | Refusal::MaxRenewalsReached
        | Refusal::ExceedsStepLimit
        | Refusal::ExceedsCeiling => Error::Conflict,
    }
}

fn encode(s: &Status) -> Result<Vec<u8>> {
    if !s.valid() {
        return Err(Error::Unavailable);
    }
    serde_json::to_vec(s).map_err(|_| Error::Unavailable)
}

fn save(tx: &mut Transaction<'_>, s: &Status) -> Result<()> {
    let current = i64::try_from(s.current_expires_at).map_err(|_| Error::Unavailable)?;
    check(
        tx.execute(
            "UPDATE lease_renewals SET current_expires_at=$2, state=$3, receipt=$4
             WHERE policy_id=$1 AND retired_at IS NULL",
            &[
                &s.policy.policy_id,
                &current,
                &s.state.as_str(),
                &encode(s)?,
            ],
        )? == 1,
    )
}

fn load(tx: &mut Transaction<'_>, b: &Binding) -> Result<(Status, String)> {
    let generation = i64::try_from(b.policy.generation).map_err(|_| Error::Invalid)?;
    let row = tx
        .query_opt(
            "SELECT receipt, launch_key FROM lease_renewals
             WHERE policy_id=$1 AND grant_id=$2 AND retired_at IS NULL
               AND actor=$3 AND owner_id=$4 AND host=$5
               AND cell_id=$6 AND generation=$7 AND pins=$8",
            &[
                &b.policy.policy_id,
                &b.grant.grant_id,
                &b.policy.runner,
                &b.policy.owner,
                &b.policy.host,
                &b.policy.cell_id,
                &generation,
                &&b.pins[..],
            ],
        )?
        .ok_or(Error::Denied)?;
    let status = Status::parse(row.try_get(0)?).ok_or(Error::Unavailable)?;
    if status.policy != b.policy || status.grant.grant_id != b.grant.grant_id {
        return Err(Error::Denied);
    }
    Ok((status, row.try_get(1)?))
}

fn target(tx: &mut Transaction<'_>, b: &Binding) -> Result<live::Target> {
    let p = &b.policy;
    let t = live::resolve_in(
        tx,
        &p.runner,
        &p.cell_id,
        p.generation,
        Approval::NONE,
        true,
    )
    .map_err(|_| Error::Unavailable)?
    .ok_or(Error::Denied)?;
    if t.host != p.host || t.network != "none" || !key(&t.launch_key) {
        return Err(Error::Denied);
    }
    tx.query_opt(
        "SELECT 1 FROM ownership o JOIN assignments a ON a.id=o.cell_id AND a.host=o.host
         WHERE o.request_id=$1 AND o.actor=$2 AND o.cell_id=$3 AND o.host=$4
           AND o.released_at IS NULL AND a.name=$5 FOR SHARE OF o,a",
        &[&t.launch_key, &p.runner, &p.cell_id, &p.host, &t.name],
    )?
    .ok_or(Error::Denied)?;
    Ok(t)
}

fn observed_cell_termination(tx: &mut Transaction<'_>, cell_id: &str) -> Result<Option<State>> {
    let deleted: bool = tx
        .query_one(
            "SELECT EXISTS(
                 SELECT 1 FROM operations
                 WHERE cell_id=$1 AND verb IN ('delete', 'member-delete')
             )",
            &[&cell_id],
        )?
        .try_get(0)?;
    if deleted {
        return Ok(Some(State::Deleted));
    }
    let stopped = tx
        .query_opt(
            "SELECT verb FROM operations
             WHERE cell_id=$1 AND verb IN ('stop', 'start')
             ORDER BY seq DESC LIMIT 1",
            &[&cell_id],
        )?
        .and_then(|row| row.try_get::<_, String>(0).ok())
        .is_some_and(|verb| verb == "stop");
    if stopped {
        return Ok(Some(State::Stopped));
    }
    Ok(None)
}

fn audit(tx: &mut Transaction<'_>, b: &Binding, request: &str, verb: &str) -> Result<()> {
    if !key(request) || request == b.policy.policy_id || request == b.grant.grant_id {
        return Err(Error::Invalid);
    }
    let state = if verb == "lease-renew" {
        "dispatched"
    } else {
        "ok"
    };
    check(
        tx.execute(
            "INSERT INTO operations(request_id,actor,verb,host,cell_id,state,finished_at)
             VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $6='ok' THEN clock_timestamp() END)
             ON CONFLICT DO NOTHING",
            &[
                &request,
                &b.policy.runner,
                &verb,
                &b.policy.host,
                &b.policy.cell_id,
                &state,
            ],
        )? == 1,
    )
}

fn settle_attempt_rows(
    tx: &mut Transaction<'_>,
    policy_id: &str,
    cell_id: &str,
    sequence: u64,
    request_id: &str,
    confirmed_expires_at: Option<u64>,
) -> Result<()> {
    let op_state = if confirmed_expires_at.is_some() {
        "ok"
    } else {
        "unconfirmed"
    };
    let attempt_state = if confirmed_expires_at.is_some() {
        "confirmed"
    } else {
        "unconfirmed"
    };
    let committed = confirmed_expires_at
        .map(i64::try_from)
        .transpose()
        .map_err(|_| Error::Unavailable)?;
    let seq = i16::try_from(sequence).map_err(|_| Error::Unavailable)?;

    check(
        tx.execute(
            "UPDATE operations o SET state=$4, finished_at=clock_timestamp()
             FROM lease_renewal_attempts a JOIN lease_renewals r USING(policy_id)
             WHERE a.policy_id=$1 AND a.sequence=$2 AND a.request_id=$3
               AND a.state='pending'
               AND o.request_id=a.request_id AND o.state='dispatched'
               AND o.verb='lease-renew' AND o.actor=r.actor
               AND o.host=r.host AND o.cell_id=$5 AND r.retired_at IS NULL",
            &[&policy_id, &seq, &request_id, &op_state, &cell_id],
        )? == 1,
    )?;
    check(
        tx.execute(
            "UPDATE lease_renewal_attempts
             SET state=$4, committed_expires_at=$5
             WHERE policy_id=$1 AND sequence=$2 AND request_id=$3 AND state='pending'",
            &[&policy_id, &seq, &request_id, &attempt_state, &committed],
        )? == 1,
    )
}

fn settle_in_tx(
    tx: &mut Transaction<'_>,
    status: &mut Status,
    request_id: &str,
    confirmed_expires_at: Option<u64>,
) -> Result<()> {
    let pending = status
        .receipts
        .last()
        .filter(|r| r.state == ReceiptState::Pending && r.request_id == request_id)
        .cloned()
        .ok_or(Error::Conflict)?;
    let now = clock(tx)?;
    let validated = confirmed_expires_at
        .filter(|&exp| exp == pending.requested_expires_at && now < exp && !status.grant.revoked);
    settle_attempt_rows(
        tx,
        &status.policy.policy_id,
        &status.policy.cell_id,
        pending.sequence,
        request_id,
        validated,
    )?;
    status
        .settle_renewal(request_id, validated, now)
        .map_err(refusal_error)?;
    save(tx, status)
}

impl Writer {
    fn renewal_tx<T>(&self, f: impl FnOnce(&mut Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        // Share the operations/lifecycle advisory lock so stop, delete,
        // revocation and inventory reconciliation serialize strictly with renewal.
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])?;
        let value = f(&mut tx)?;
        tx.commit()?;
        Ok(value)
    }

    pub fn require_no_renewal(&self) -> io::Result<()> {
        let mut db = self
            .0
            .lock()
            .map_err(|_| io::Error::other("ledger unavailable"))?;
        super::refuse_active_renewal(&mut db)
    }

    /// Startup enrollment and recovery. An interrupted pending renewal is
    /// always settled unconfirmed -> blocked and never replayed.
    pub fn enroll_renewal(&self, ledger: &str, proposed: Option<&Binding>) -> Result<()> {
        self.renewal_tx(|tx| {
            if !key(ledger)
                || tx
                    .query_opt(
                        "SELECT 1 FROM renewal_ledger WHERE ledger_id=$1",
                        &[&ledger],
                    )?
                    .is_none()
            {
                return Err(Error::Denied);
            }
            if let Some(row) = tx.query_opt(
                "SELECT receipt, policy_id FROM lease_renewals WHERE retired_at IS NULL FOR UPDATE",
                &[],
            )? {
                let mut current = Status::parse(row.try_get(0)?).ok_or(Error::Unavailable)?;
                let id: &str = row.try_get(1)?;
                check(current.policy.policy_id == id)?;
                if let Some(pending) = current
                    .receipts
                    .last()
                    .filter(|r| r.state == ReceiptState::Pending)
                    .cloned()
                {
                    // Never assume a worker acknowledged across a crash or restart.
                    settle_in_tx(tx, &mut current, &pending.request_id, None)?;
                }
                if let Some(b) = proposed
                    && b.policy.policy_id == id
                {
                    load(tx, b)?;
                    if b.grant.revoked && current.can_revoke() {
                        let now = clock(tx)?;
                        current.revoke(None, now).map_err(refusal_error)?;
                        save(tx, &current)?;
                    }
                    return Ok(());
                }
                if matches!(current.state, State::Active | State::Pending) {
                    // Explicit withdrawal can revoke an active policy. Require
                    // withdrawal or revocation before enrolling a different one.
                    check(proposed.is_none())?;
                    let now = clock(tx)?;
                    current.revoke(None, now).map_err(refusal_error)?;
                    save(tx, &current)?;
                }
                check(
                    tx.execute(
                        "UPDATE lease_renewals SET retired_at=clock_timestamp()
                         WHERE policy_id=$1 AND retired_at IS NULL",
                        &[&id],
                    )? == 1,
                )?;
            }
            if let Some(b) = proposed {
                if !b.valid() {
                    return Err(Error::Invalid);
                }
                let now = clock(tx)?;
                if b.grant.revoked
                    || now >= b.policy.initial_expires_at
                    || !b.grant.is_active(&b.policy, now)
                {
                    return Err(Error::Invalid);
                }
                let t = target(tx, b)?;
                let initial = b.initial_status().ok_or(Error::Invalid)?;
                let generation = i64::try_from(b.policy.generation).map_err(|_| Error::Invalid)?;
                let current_exp =
                    i64::try_from(initial.current_expires_at).map_err(|_| Error::Invalid)?;
                let max_end = i64::try_from(b.policy.max_end_at).map_err(|_| Error::Invalid)?;
                check(
                    tx.execute(
                        "INSERT INTO lease_renewals(
                             policy_id, grant_id, actor, owner_id, host, cell_id, generation,
                             launch_key, pins, current_expires_at, max_end_at, state, receipt
                         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
                         ON CONFLICT DO NOTHING",
                        &[
                            &b.policy.policy_id,
                            &b.grant.grant_id,
                            &b.policy.runner,
                            &b.policy.owner,
                            &b.policy.host,
                            &b.policy.cell_id,
                            &generation,
                            &t.launch_key,
                            &&b.pins[..],
                            &current_exp,
                            &max_end,
                            &initial.state.as_str(),
                            &encode(&initial)?,
                        ],
                    )? == 1,
                )?;
            }
            Ok(())
        })
    }

    pub fn renewal_status(&self, b: &Binding) -> Result<Status> {
        self.1.snapshot(|tx| Ok(load(tx, b)?.0))
    }

    pub fn renewal_target(&self, b: &Binding) -> Result<String> {
        let launch = self.1.snapshot(|tx| Ok(load(tx, b)?.1))?;
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let p = &b.policy;
        let resolved = live::power(
            &mut db,
            &p.runner,
            &p.cell_id,
            p.generation,
            Approval::NONE,
            true,
        )
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)?;
        check(
            resolved.host == p.host && resolved.network == "none" && launch == resolved.launch_key,
        )?;
        Ok(resolved.name)
    }

    /// Transactional renewal claim under the shared advisory lock. Commits
    /// `pending` before worker I/O without advancing `current_expires_at`.
    pub fn claim_renewal(
        &self,
        b: &Binding,
        req: &RenewalRequest,
        quota: u16,
        fresh: impl FnOnce() -> bool,
    ) -> Result<Claimed> {
        self.renewal_tx(|tx| {
            let (mut status, launch) = load(tx, b)?;
            let live_target = target(tx, b)?;
            if live_target.launch_key != launch {
                return Err(Error::Denied);
            }
            let cap = admission(tx, &b.policy.runner, quota)?;
            if cap.paused || cap.used == 0 || cap.used > i64::from(cap.quota) {
                return Err(Error::Denied);
            }
            let now = clock(tx)?;
            let receipt = status.begin_renewal(req, now).map_err(refusal_error)?;
            audit(tx, b, &req.request_id, "lease-renew")?;
            let seq = i16::try_from(receipt.sequence).map_err(|_| Error::Unavailable)?;
            let prev =
                i64::try_from(receipt.previous_expires_at).map_err(|_| Error::Unavailable)?;
            let requested =
                i64::try_from(receipt.requested_expires_at).map_err(|_| Error::Unavailable)?;
            check(
                tx.execute(
                    "INSERT INTO lease_renewal_attempts(
                         policy_id, sequence, request_id,
                         previous_expires_at, requested_expires_at, committed_expires_at, state
                     ) VALUES ($1,$2,$3,$4,$5,NULL,'pending')
                     ON CONFLICT DO NOTHING",
                    &[
                        &b.policy.policy_id,
                        &seq,
                        &req.request_id,
                        &prev,
                        &requested,
                    ],
                )? == 1,
            )?;
            save(tx, &status)?;
            check(clock(tx)? < status.current_expires_at && fresh())?;
            Ok(Claimed {
                sequence: receipt.sequence,
                request_id: receipt.request_id,
                previous_expires_at: receipt.previous_expires_at,
                requested_expires_at: receipt.requested_expires_at,
                name: live_target.name,
            })
        })
    }

    /// Settle a claimed renewal after the worker exchange. Extended expiry is
    /// committed only on a verified worker acknowledgement while the live Cell
    /// remains running on the exact generation and unrevoked.
    pub fn settle_renewal(
        &self,
        b: &Binding,
        request_id: &str,
        confirmed_expires_at: Option<u64>,
    ) -> Result<Status> {
        self.renewal_tx(|tx| {
            let (mut status, launch) = load(tx, b)?;
            let cell_still_live = target(tx, b).ok().is_some_and(|t| t.launch_key == launch);
            let effective = confirmed_expires_at.filter(|_| cell_still_live);
            settle_in_tx(tx, &mut status, request_id, effective)?;
            if !cell_still_live
                && let Some(terminal) = observed_cell_termination(tx, &b.policy.cell_id)?
                && status.state == State::Blocked
            {
                let now = clock(tx)?;
                status.mark_terminal(terminal, now).map_err(refusal_error)?;
                save(tx, &status)?;
            }
            Ok(status)
        })
    }

    /// Explicit revocation takes strict precedence over renewal, including an
    /// in-flight pending attempt.
    pub fn revoke_renewal(&self, b: &Binding, request_id: &str) -> Result<Status> {
        self.renewal_tx(|tx| {
            let (mut status, _) = load(tx, b)?;
            if !status.can_revoke() {
                return Err(Error::Conflict);
            }
            if let Some(pending) = status
                .receipts
                .last()
                .filter(|r| r.state == ReceiptState::Pending)
                .cloned()
            {
                settle_attempt_rows(
                    tx,
                    &status.policy.policy_id,
                    &status.policy.cell_id,
                    pending.sequence,
                    &pending.request_id,
                    None,
                )?;
            }
            audit(tx, b, request_id, "lease-renew-revoke")?;
            let now = clock(tx)?;
            status
                .revoke(Some(request_id), now)
                .map_err(refusal_error)?;
            save(tx, &status)?;
            Ok(status)
        })
    }

    /// Record an observed terminal Cell state (stopped, deleted, expired, or
    /// blocked) without ever recreating a lost guest.
    pub fn mark_renewal_terminal(&self, b: &Binding, terminal: State) -> Result<Status> {
        self.renewal_tx(|tx| {
            let (mut status, _) = load(tx, b)?;
            if let Some(pending) = status
                .receipts
                .last()
                .filter(|r| r.state == ReceiptState::Pending)
                .cloned()
            {
                settle_attempt_rows(
                    tx,
                    &status.policy.policy_id,
                    &status.policy.cell_id,
                    pending.sequence,
                    &pending.request_id,
                    None,
                )?;
            }
            let now = clock(tx)?;
            status.mark_terminal(terminal, now).map_err(refusal_error)?;
            save(tx, &status)?;
            Ok(status)
        })
    }
}

#[cfg(test)]
pub(super) use tests::test_renewal;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pg::{Launch, claim, finish, history};
    use std::sync::Barrier;
    use std::thread;

    const RUNNER: &str = "r56-runner";
    const OWNER: &str = "r56-owner";
    const HOST: &str = "r56-host";
    const CELL: &str = "c-56565656565656565656565656565656";

    fn key_n(n: u16) -> String {
        format!("56ce11000001{n:020x}")
    }

    fn sample_binding(policy_n: u16, grant_n: u16, initial_expires_at: u64) -> Binding {
        let policy_id = key_n(policy_n);
        let grant_id = key_n(grant_n);
        Binding {
            policy: Policy {
                policy_id: policy_id.clone(),
                runner: RUNNER.into(),
                owner: OWNER.into(),
                host: HOST.into(),
                cell_id: CELL.into(),
                generation: 1,
                initial_expires_at,
                step_seconds: 1_800,
                max_end_at: initial_expires_at + 3_000,
                max_renewals: 3,
            },
            grant: Grant {
                grant_id,
                policy_id,
                runner: RUNNER.into(),
                owner: OWNER.into(),
                host: HOST.into(),
                cell_id: CELL.into(),
                generation: 1,
                issued_at: initial_expires_at.saturating_sub(4_000),
                expires_at: initial_expires_at + 3_000,
                revoked: false,
            },
            pins: [0x56; 32],
        }
    }

    #[test]
    fn sql_schema_defines_ledger_tables_unique_index_and_constraints() {
        let sql = include_str!("renewal.sql");
        for expected in [
            "CREATE TABLE IF NOT EXISTS renewal_ledger",
            "CREATE TABLE IF NOT EXISTS lease_renewals",
            "CREATE UNIQUE INDEX IF NOT EXISTS enrolled_renewal",
            "WHERE retired_at IS NULL",
            "CREATE TABLE IF NOT EXISTS lease_renewal_attempts",
            "REFERENCES operations(request_id)",
            "committed_expires_at IS NULL OR committed_expires_at = requested_expires_at",
        ] {
            assert!(sql.contains(expected), "missing schema clause: {expected}");
        }
    }

    #[test]
    fn binding_validation_and_refusal_mapping_match_policy_invariants() {
        let b = sample_binding(1, 2, 5_000);
        assert!(b.valid());
        let status = b.initial_status().unwrap();
        assert_eq!(status.state, State::Active);
        assert_eq!(status.current_expires_at, 5_000);

        let mut mismatch = b.clone();
        mismatch.grant.runner = "other-runner".into();
        assert!(!mismatch.valid());
        assert!(mismatch.initial_status().is_none());

        assert_eq!(refusal_error(Refusal::InvalidRequest), Error::Invalid);
        assert_eq!(refusal_error(Refusal::DuplicateRequestId), Error::Invalid);
        assert_eq!(refusal_error(Refusal::Revoked), Error::Denied);
        assert_eq!(refusal_error(Refusal::GrantInactive), Error::Denied);
        assert_eq!(refusal_error(Refusal::ExceedsCeiling), Error::Conflict);
        assert_eq!(refusal_error(Refusal::StaleGeneration), Error::Conflict);
        assert_eq!(refusal_error(Refusal::Stopped), Error::Conflict);
        assert_eq!(refusal_error(Refusal::Deleted), Error::Conflict);
        assert_eq!(refusal_error(Refusal::Blocked), Error::Conflict);
    }

    fn assert_operation(writer: &Writer, request: &str, verb: &str, states: &[&str]) {
        let mut db = writer.0.lock().unwrap();
        let rows = history(&mut db, 0, Some(request)).unwrap();
        let op = &rows[0];
        let last = *states.last().unwrap();
        assert_eq!(op["request_id"], request);
        assert_eq!(op["actor"], RUNNER);
        assert_eq!(op["verb"], verb);
        assert_eq!(op["host"], HOST);
        assert_eq!(op["id"], CELL);
        assert_eq!(op["state"], last);
        assert_eq!(op["finished_at"].is_null(), last == "dispatched");
    }

    pub(in crate::pg) fn test_renewal(writer: &Writer, _dir: &std::path::Path) {
        use Error::{Conflict, Denied, Invalid};

        let launch = key_n(0);
        let name = format!("sandbox-{}", &launch[..12]);
        let ledger: String = {
            let mut db = writer.0.lock().unwrap();
            let spec = Launch {
                name: &name,
                network: "none",
            };
            claim(&mut db, &launch, RUNNER, 1, "run", None, None, Some(spec)).unwrap();
            db.execute(
                "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
                &[&name, &HOST, &CELL],
            )
            .unwrap();
            finish(&mut db, &launch, Some(HOST), Some(CELL), "ok", false, None).unwrap();
            db.query_one("SELECT ledger_id FROM renewal_ledger", &[])
                .unwrap()
                .get(0)
        };

        let now = writer.renewal_tx(clock).unwrap();
        let initial_exp = now + 3_600;
        let b1 = sample_binding(10, 11, initial_exp);

        // Startup refusal check passes when no active renewal policy exists.
        writer.require_no_renewal().unwrap();
        assert_eq!(writer.enroll_renewal(&launch, Some(&b1)), Err(Denied));

        // Stale generation cannot be enrolled.
        let mut stale_gen = b1.clone();
        stale_gen.policy.generation = 2;
        stale_gen.grant.generation = 2;
        assert_eq!(
            writer.enroll_renewal(&ledger, Some(&stale_gen)),
            Err(Denied)
        );

        // Enroll valid policy; feature-downgrade guard now refuses.
        writer.enroll_renewal(&ledger, Some(&b1)).unwrap();
        assert!(writer.require_no_renewal().is_err());
        assert_eq!(writer.renewal_target(&b1).unwrap(), name);

        // Bounded renewal: claim does NOT advance expiry before worker ack.
        let req1 = RenewalRequest {
            request_id: key_n(12),
            policy_id: b1.policy.policy_id.clone(),
            grant_id: b1.grant.grant_id.clone(),
            cell_id: CELL.into(),
            generation: 1,
            current_expires_at: initial_exp,
            step_seconds: 1_800,
        };
        let claimed = writer.claim_renewal(&b1, &req1, 1, || true).unwrap();
        assert_eq!(claimed.requested_expires_at, initial_exp + 1_800);
        let pending = writer.renewal_status(&b1).unwrap();
        assert_eq!(pending.state, State::Pending);
        assert_eq!(pending.current_expires_at, initial_exp);
        assert_operation(writer, &req1.request_id, "lease-renew", &["dispatched"]);

        // Competing claim while pending is refused.
        let req_race = RenewalRequest {
            request_id: key_n(13),
            ..req1.clone()
        };
        assert_eq!(
            writer.claim_renewal(&b1, &req_race, 1, || true),
            Err(Conflict)
        );

        // Worker confirms exact requested expiry -> committed.
        let confirmed = writer
            .settle_renewal(&b1, &req1.request_id, Some(initial_exp + 1_800))
            .unwrap();
        assert_eq!(confirmed.state, State::Active);
        assert_eq!(confirmed.current_expires_at, initial_exp + 1_800);
        assert_eq!(confirmed.renewals_used, 1);
        assert_operation(
            writer,
            &req1.request_id,
            "lease-renew",
            &["dispatched", "ok"],
        );

        // Refusal past hard max_end_at ceiling.
        let over = RenewalRequest {
            request_id: key_n(14),
            current_expires_at: initial_exp + 1_800,
            step_seconds: 1_800,
            ..req1.clone()
        };
        assert_eq!(writer.claim_renewal(&b1, &over, 1, || true), Err(Conflict));

        // Ambiguous worker reply leaves state Blocked without advancing expiry.
        let req2 = RenewalRequest {
            request_id: key_n(15),
            current_expires_at: initial_exp + 1_800,
            step_seconds: 1_200,
            ..req1.clone()
        };
        writer.claim_renewal(&b1, &req2, 1, || true).unwrap();
        let blocked = writer.settle_renewal(&b1, &req2.request_id, None).unwrap();
        assert_eq!(blocked.state, State::Blocked);
        assert_eq!(blocked.current_expires_at, initial_exp + 1_800);
        assert_eq!(blocked.receipts[1].state, ReceiptState::Unconfirmed);
        assert_operation(
            writer,
            &req2.request_id,
            "lease-renew",
            &["dispatched", "unconfirmed"],
        );
        // Never replays once blocked.
        let req3 = RenewalRequest {
            request_id: key_n(16),
            ..req2.clone()
        };
        assert_eq!(writer.claim_renewal(&b1, &req3, 1, || true), Err(Conflict));

        // Explicit withdrawal retires policy and restores startup guard.
        writer.enroll_renewal(&ledger, None).unwrap();
        writer.require_no_renewal().unwrap();
        assert_eq!(writer.enroll_renewal(&ledger, Some(&b1)), Err(Conflict));

        // Startup recovery settles an interrupted pending renewal as Blocked.
        let b2 = sample_binding(20, 21, initial_exp);
        writer.enroll_renewal(&ledger, Some(&b2)).unwrap();
        let req_crash = RenewalRequest {
            request_id: key_n(22),
            policy_id: b2.policy.policy_id.clone(),
            grant_id: b2.grant.grant_id.clone(),
            cell_id: CELL.into(),
            generation: 1,
            current_expires_at: initial_exp,
            step_seconds: 600,
        };
        let gate = Barrier::new(2);
        let race = |id: String| {
            let r = RenewalRequest {
                request_id: id,
                ..req_crash.clone()
            };
            gate.wait();
            writer.claim_renewal(&b2, &r, 1, || true)
        };
        let (ra, rb) = thread::scope(|scope| {
            let a = scope.spawn(|| race(key_n(22)));
            let b = scope.spawn(|| race(key_n(23)));
            (a.join().unwrap(), b.join().unwrap())
        });
        let winner = match (ra, rb) {
            (Ok(c), Err(Conflict)) | (Err(Conflict), Ok(c)) => c,
            other => panic!("expected single winner, got {other:?}"),
        };
        writer.enroll_renewal(&ledger, Some(&b2)).unwrap();
        let recovered = writer.renewal_status(&b2).unwrap();
        assert_eq!(recovered.state, State::Blocked);
        assert_eq!(recovered.current_expires_at, initial_exp);
        assert_operation(
            writer,
            &winner.request_id,
            "lease-renew",
            &["dispatched", "unconfirmed"],
        );
        // Revocation succeeds even from Blocked.
        let rev_id = key_n(24);
        let revoked = writer.revoke_renewal(&b2, &rev_id).unwrap();
        assert_eq!(revoked.state, State::Revoked);
        assert_eq!(
            revoked.revocation_request_id.as_deref(),
            Some(rev_id.as_str())
        );
        writer.enroll_renewal(&ledger, None).unwrap();

        // Stop and delete take strict precedence over renewal.
        let b3 = sample_binding(30, 31, initial_exp);
        writer.enroll_renewal(&ledger, Some(&b3)).unwrap();
        {
            let stop_id = key_n(32);
            let mut db = writer.0.lock().unwrap();
            claim(
                &mut db,
                &stop_id,
                RUNNER,
                1,
                "stop",
                Some(HOST),
                Some(CELL),
                None,
            )
            .unwrap();
            finish(&mut db, &stop_id, Some(HOST), Some(CELL), "ok", false, None).unwrap();
        }
        let req_after_stop = RenewalRequest {
            request_id: key_n(33),
            policy_id: b3.policy.policy_id.clone(),
            grant_id: b3.grant.grant_id.clone(),
            cell_id: CELL.into(),
            generation: 1,
            current_expires_at: initial_exp,
            step_seconds: 600,
        };
        assert_eq!(
            writer.claim_renewal(&b3, &req_after_stop, 1, || true),
            Err(Denied)
        );
        assert_eq!(
            writer.claim_renewal(
                &b3,
                &RenewalRequest {
                    request_id: "bad".into(),
                    ..req_after_stop
                },
                1,
                || true
            ),
            Err(Denied)
        );
        assert_eq!(writer.enroll_renewal(&ledger, Some(&b3)), Ok(()));
        writer.mark_renewal_terminal(&b3, State::Stopped).unwrap();
        assert_eq!(writer.renewal_status(&b3).unwrap().state, State::Stopped);
        assert_eq!(writer.revoke_renewal(&b3, "bad"), Err(Invalid));
        writer.enroll_renewal(&ledger, None).unwrap();
        writer.require_no_renewal().unwrap();
    }
}
