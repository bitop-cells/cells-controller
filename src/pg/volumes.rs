//! Reuse the lifecycle ledger and its transaction ordering. The disk and
//! attachment revision are authoritative only at the private worker.
use super::{Approval, Writer, finish, live};
use cells_core::volume::{Action, Change, Policy, Volume, key};

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::test_volumes;

pub struct Target(live::Target);

impl Target {
    pub fn name(&self) -> &str {
        &self.0.name
    }
}

impl Writer {
    pub fn volume_target(&self, policy: &Policy, c: &Change) -> Option<Target> {
        if !c.valid() || policy.volume_id != c.volume_id {
            return None;
        }
        let mut db = self.0.lock().ok()?;
        let t = live::power(
            &mut db,
            &policy.runner,
            &c.cell_id,
            c.generation,
            Approval::NONE,
            false,
        )
        .ok()??;
        (t.host == policy.host && t.network == "none").then_some(Target(t))
    }

    /// Revalidate the exact launch under the same lock as start/stop/delete
    /// and commit a globally unique intent before an at-most-once dispatch.
    /// The worker checks the stopped generation, lease and revision again
    /// under its own lock. Never hold a database lock across a worker call.
    pub fn change_volume(
        &self,
        policy: &Policy,
        target: &Target,
        action: Action,
        c: &Change,
        request: &str,
        perform: impl FnOnce() -> Option<Volume>,
    ) -> Option<Volume> {
        if !key(request)
            || !c.valid()
            || c.volume_id != policy.volume_id
            || target.0.host != policy.host
            || target.0.network != "none"
        {
            return None;
        }
        let verb = match action {
            Action::Attach => "volume-attach",
            Action::Detach => "volume-detach",
        };
        {
            let mut db = self.0.lock().ok()?;
            Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
            let mut tx = db
                .build_transaction()
                .isolation_level(postgres::IsolationLevel::ReadCommitted)
                .start()
                .ok()?;
            tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
                .ok()?;
            if live::resolve_in(
                &mut tx,
                &policy.runner,
                &c.cell_id,
                c.generation,
                Approval::NONE,
                false,
            )
            .ok()??
                != target.0
            {
                return None;
            }
            let inserted = tx
                .execute(
                    "INSERT INTO operations(request_id,verb,host,cell_id,state,actor)
                 VALUES($1,$2,$3,$4,'dispatched',$5) ON CONFLICT DO NOTHING",
                    &[&request, &verb, &policy.host, &c.cell_id, &policy.runner],
                )
                .ok()?;
            if inserted != 1 {
                return None;
            }
            tx.commit().ok()?;
        }
        let result = perform().filter(|v| v.confirms(action, c, request));
        let state = if result.is_some() {
            "ok"
        } else {
            "unconfirmed"
        };
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        finish(
            &mut db,
            request,
            Some(&policy.host),
            Some(&c.cell_id),
            state,
            false,
            None,
        )
        .ok()?;
        result
    }
}
