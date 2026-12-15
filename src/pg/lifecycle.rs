//! Single-use member actions. The agent still owns the Cell. Record the
//! member's confirmation and the ordinary runner transition together, so
//! accounting, recovery and generation checks see the canonical operation.
use super::{Approval, Writer, cell_id, claim, finish, id, live};
use cells_core::{
    compute::label,
    member::{MAX, lifecycle::Action},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    actor: String,
    cell: String,
    generation: u64,
    action: Action,
    allocation: live::Target,
}

impl Binding {
    pub fn host(&self) -> &str {
        &self.allocation.host
    }
    pub fn name(&self) -> &str {
        &self.allocation.name
    }
    pub fn runner(&self) -> &str {
        &self.actor
    }
    pub fn cell(&self) -> &str {
        &self.cell
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn action(&self) -> Action {
        self.action
    }

    pub fn current(&self, writer: &Writer) -> bool {
        writer
            .lifecycle_target(&self.actor, &self.cell, self.generation, self.action)
            .as_ref()
            == Some(self)
    }

    pub fn lease(&self, v: &Value, now: u64) -> Option<u64> {
        let lease = v["expires_at"].as_u64()?;
        let state = if self.action == Action::Stop {
            "running"
        } else {
            "stopped"
        };
        (v.get("error").is_none()
            && v["lifecycle"] == "member-v1"
            && self.matches(v, state, self.generation)
            && lease > now
            && lease <= now.checked_add(3605)?)
        .then_some(lease)
    }

    fn matches(&self, v: &Value, state: &str, generation: u64) -> bool {
        v["id"] == self.cell
            && v["name"] == self.allocation.name
            && v["image"] == "ubuntu:24.04"
            && v["network"] == "none"
            && v["generation"] == generation
            && v["state"] == state
    }

    fn receipt(&self, v: &Value, lease: u64) -> Option<Value> {
        let (state, generation) = match self.action {
            Action::Stop => ("stopped", self.generation),
            Action::Start => ("running", self.generation + 1),
            Action::Delete => ("deleted", self.generation),
        };
        if self.action == Action::Delete {
            if *v
                != json!({"id":self.cell,"state":"deleted","disk_removed":true,"unit_removed":true})
            {
                return None;
            }
        } else if !self.matches(v, state, generation)
            || v["expires_at"] != lease
            || v.get("error").is_some()
        {
            return None;
        }
        Some(json!({"state":state,"generation":generation}))
    }

    fn verb(&self, approval: bool) -> &'static str {
        match (self.action, approval) {
            (Action::Stop, true) => "approve-stop",
            (Action::Start, true) => "approve-start",
            (Action::Delete, true) => "approve-delete",
            (Action::Stop, false) => "member-stop",
            (Action::Start, false) => "member-start",
            (Action::Delete, false) => "member-delete",
        }
    }

    // Retain the assignment and the original ownership row through the
    // short transaction. An inventory refresh can replace assignment rows.
    fn lock(&self, tx: &mut postgres::Transaction<'_>) -> Option<()> {
        tx.query_one(
            "SELECT 1 FROM assignments a JOIN ownership o ON o.cell_id=a.id AND o.host=a.host
            WHERE a.id=$1 AND a.host=$2 AND a.name=$3 AND o.actor=$4 AND o.released_at IS NULL
            AND o.request_id=$5 FOR UPDATE OF a,o",
            &[
                &self.cell,
                &self.host(),
                &self.name(),
                &self.actor,
                &self.allocation.launch_key,
            ],
        )
        .ok()?;
        Some(())
    }
}

/// Constructed only at the serial link boundary. A missing result after
/// claim leaves the intent charged, including a worker disconnect.
pub struct Ticket {
    target: Binding,
    member: String,
    key: String,
    operation: String,
    lease: u64,
}

impl Writer {
    pub fn lifecycle_target(
        &self,
        actor: &str,
        cid: &str,
        generation: u64,
        action: Action,
    ) -> Option<Binding> {
        if !label(actor) || actor == "operator" || !cell_id(cid) || !(1..MAX).contains(&generation)
        {
            return None;
        }
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let allocation = live::power(
            &mut db,
            actor,
            cid,
            generation,
            Approval::NONE,
            action == Action::Stop,
        )
        .ok()??;
        Some(Binding {
            actor: actor.into(),
            cell: cid.into(),
            generation,
            action,
            allocation,
        })
    }

    /// Issue and cancellation never change the power state. Cancellation
    /// must remain possible even if the worker has already gone away.
    pub fn lifecycle_event(
        &self,
        target: &Binding,
        key: &str,
        revoke: bool,
        perform: impl FnOnce() -> Option<()>,
    ) -> Option<()> {
        if !id(key) || (!revoke && !target.current(self)) {
            return None;
        }
        let verb = if revoke {
            "revoke-action"
        } else {
            target.verb(true)
        };
        let host = Some(target.host());
        let cid = Some(target.cell());
        {
            let mut db = self.0.lock().ok()?;
            Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
            claim(&mut db, key, target.runner(), 0, verb, host, cid, None).ok()?;
        }
        let outcome = perform().filter(|_| revoke || target.current(self));
        let state = if outcome.is_some() {
            "ok"
        } else {
            "unconfirmed"
        };
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        finish(&mut db, key, host, cid, state, false, None).ok()?;
        outcome
    }

    /// No database lock crosses a worker exchange. Final authorization
    /// runs after the exact assignment check, before committing either row.
    pub fn begin_lifecycle(
        &self,
        target: &Binding,
        member: &str,
        key: &str,
        lease: u64,
        authorize: impl FnOnce() -> bool,
    ) -> Option<Ticket> {
        if !label(member)
            || member == "operator"
            || member == target.runner()
            || !id(key)
            || lease == 0
        {
            return None;
        }
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction().ok()?;
        tx.batch_execute("SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1s'")
            .ok()?;
        // A list holds the placement lock from before its worker fetch
        // through reconciliation. Reject a concurrent snapshot instead of
        // waiting for it here on the worker link it may itself be awaiting.
        // After commit the serial link finishes this action before serving
        // another list, so a pre-delete list cannot restore the assignment.
        if !tx
            .query_one("SELECT pg_try_advisory_xact_lock(438496305001)", &[])
            .ok()?
            .get::<_, bool>(0)
        {
            return None;
        }
        // Serialize against all ordinary lifecycle intents through the same
        // transaction lock as the existing operations audit trigger.
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
            .ok()?;
        target.lock(&mut tx)?;
        let allocation = live::resolve_in(
            &mut tx,
            target.runner(),
            target.cell(),
            target.generation,
            Approval::NONE,
            target.action == Action::Stop,
        )
        .ok()??;
        if allocation != target.allocation {
            return None;
        }
        let mut hash = Sha256::new();
        hash.update(b"bitop-cells/member-operation/v1\0");
        hash.update(key.as_bytes());
        let operation: String = hash.finalize()[..16]
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect();
        if tx
            .execute(
                "INSERT INTO operations (request_id,verb,actor,host,cell_id,state)
                VALUES ($1,$2,$3,$4,$5,'dispatched'),($6,$7,$8,$4,$5,'dispatched')
                ON CONFLICT DO NOTHING",
                &[
                    &key,
                    &target.verb(false),
                    &member,
                    &target.host(),
                    &target.cell(),
                    &operation,
                    &target.action.as_str(),
                    &target.runner(),
                ],
            )
            .ok()?
            != 2
            || !authorize()
        {
            return None;
        }
        tx.commit().ok()?;
        Some(Ticket {
            target: target.clone(),
            member: member.into(),
            key: key.into(),
            operation,
            lease,
        })
    }

    /// Only the serial dispatch owner can prove that it never called the
    /// transport. Keep both spent IDs and both original audit intents, but
    /// exclude a verified non-attempt from the launch's boot history.
    pub fn unsent_lifecycle(&self, ticket: Ticket) -> Option<()> {
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction().ok()?;
        let t = ticket.target;
        let changed = tx.execute(
            "UPDATE operations SET verb=verb || '-unsent', state='unconfirmed',
                    finished_at=clock_timestamp()
             WHERE state='dispatched' AND host=$1 AND cell_id=$2 AND
             ((request_id=$3 AND actor=$4 AND verb=$5) OR (request_id=$6 AND actor=$7 AND verb=$8))",
            &[&t.host(), &t.cell(), &ticket.key, &ticket.member, &t.verb(false),
              &ticket.operation, &t.runner(), &t.action.as_str()],
        ).ok()?;
        if changed != 2 {
            return None;
        }
        tx.commit().ok()
    }

    /// A deletion releases quota via cells_audit only in the transaction
    /// that removes the exact assignment. Never infer cleanup from silence.
    pub fn finish_lifecycle(&self, ticket: Ticket, reply: Option<&Value>) -> Option<Value> {
        let Ticket {
            target: t,
            member,
            key,
            operation,
            lease,
        } = ticket;
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction().ok()?;
        // Match inventory and claim lock order before locking the assignment.
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
            .ok()?;
        let result = reply
            .and_then(|v| t.receipt(v, lease))
            .filter(|_| t.lock(&mut tx).is_some());
        if result.is_some()
            && t.action == Action::Delete
            && tx
                .execute(
                    "DELETE FROM assignments WHERE id=$1 AND host=$2 AND name=$3",
                    &[&t.cell(), &t.host(), &t.name()],
                )
                .ok()?
                != 1
        {
            return None;
        }
        let state = if result.is_some() {
            "ok"
        } else {
            "unconfirmed"
        };
        if tx
            .execute(
                "UPDATE operations SET state=$1,finished_at=clock_timestamp()
            WHERE state='dispatched' AND host=$2 AND cell_id=$3 AND
            ((request_id=$4 AND actor=$5 AND verb=$6) OR (request_id=$7 AND actor=$8 AND verb=$9))",
                &[
                    &state,
                    &t.host(),
                    &t.cell(),
                    &key,
                    &member,
                    &t.verb(false),
                    &operation,
                    &t.runner(),
                    &t.action.as_str(),
                ],
            )
            .ok()?
            != 2
        {
            return None;
        }
        tx.commit().ok()?;
        result
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::test_actions;
