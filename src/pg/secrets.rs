//! Single-use approval of one synthetic check. No secret, commitment,
//! report, raw worker result or user-supplied text enters this ledger.
use super::{Writer, live};
use cells_core::secret::{Approval, Policy, key};
use postgres::{IsolationLevel, Transaction};
use serde_json::{Value, json};
use std::io;

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::test_secrets;

#[derive(Clone)]
pub struct Target(live::Target);
impl Target {
    pub fn launch(&self) -> &str {
        &self.0.launch_key
    }
}

enum Change<'a> {
    Issue(&'a Target),
    Revoke,
    Consume(&'a Target),
    Finish(bool),
}

fn matches(t: &live::Target, p: &Policy) -> bool {
    t.host == p.host
        && t.network == "none"
        && key(&t.launch_key)
        && t.name == format!("sandbox-{}", &t.launch_key[..12])
}

fn bound(tx: &mut Transaction<'_>, p: &Policy, a: &Approval, t: &Target) -> Option<()> {
    if !matches(&t.0, p)
        || a.approval_id == t.0.launch_key
        || live::resolve_in(tx, &p.runner, &a.cell_id, 1, super::Approval::NONE, true).ok()?? != t.0
    {
        return None;
    }
    // A first boot of a stopped creation or a restarted image does
    // not qualify. Require the initial run and no intervening commands.
    tx.query_opt(
        "SELECT 1 FROM operations o JOIN ownership b USING(request_id)
         JOIN assignments a ON a.id=b.cell_id AND a.host=b.host
         WHERE o.request_id=$1 AND o.verb='run' AND o.state='ok'
           AND o.cell_id=$2 AND o.host=$3 AND o.actor=$4 AND b.released_at IS NULL
           AND NOT EXISTS (SELECT FROM operations x WHERE x.cell_id=$2 AND x.seq>o.seq
                AND x.verb NOT IN ('secret-approve','status'))
         FOR SHARE OF b,a",
        &[&t.launch(), &a.cell_id, &p.host, &p.runner],
    )
    .ok()??;
    Some(())
}

impl Writer {
    pub fn secret_target(&self, p: &Policy, a: &Approval) -> Option<Target> {
        if !a.matches(p) {
            return None;
        }
        let mut db = self.0.lock().ok()?;
        let t = live::power(
            &mut db,
            &p.runner,
            &a.cell_id,
            1,
            super::Approval::NONE,
            true,
        )
        .ok()??;
        matches(&t, p).then_some(Target(t))
    }

    pub fn approve_secret(&self, p: &Policy, a: &Approval, t: &Target) -> bool {
        self.secret_change(p, a, &a.approval_id, Change::Issue(t))
            .is_some()
    }

    pub fn revoke_secret(&self, p: &Policy, a: &Approval, request: &str) -> bool {
        self.secret_change(p, a, request, Change::Revoke).is_some()
    }

    pub fn consume_secret(&self, p: &Policy, a: &Approval, t: &Target, request: &str) -> bool {
        self.secret_change(p, a, request, Change::Consume(t))
            .is_some()
    }

    pub fn confirm_secret(&self, p: &Policy, a: &Approval, request: &str) -> bool {
        self.secret_change(p, a, request, Change::Finish(true))
            .is_some()
    }

    pub fn unconfirmed_secret(&self, p: &Policy, a: &Approval, request: &str) {
        let _ = self.secret_change(p, a, request, Change::Finish(false));
    }

    // The worker queue calls consume at dequeue. Commit the spend before
    // contacting the supervisor, then release every database guard.
    fn secret_change(
        &self,
        p: &Policy,
        a: &Approval,
        request: &str,
        change: Change<'_>,
    ) -> Option<()> {
        if !a.matches(p)
            || !key(request)
            || matches!(change, Change::Issue(_)) != (request == a.approval_id)
        {
            return None;
        }
        let policy = serde_json::to_string(p).ok()?;
        let approval = serde_json::to_string(a).ok()?;
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .ok()?;
        tx.batch_execute("SET LOCAL lock_timeout='1200ms'; SET LOCAL statement_timeout='1800ms'")
            .ok()?;
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
            .ok()?;
        if let Change::Issue(t) | Change::Consume(t) = change {
            bound(&mut tx, p, a, t)?;
        }
        if let Change::Finish(verified) = change {
            let state = if verified { "ok" } else { "unconfirmed" };
            tx.query_opt(
                "UPDATE operations o SET state=$1, finished_at=clock_timestamp()
                 FROM secret_checks c WHERE c.consumed_by=o.request_id AND c.approval_id=$2
                  AND c.policy=$3 AND c.approval=$4 AND o.request_id=$5
                  AND o.verb='secret-check' AND o.actor=$6 AND o.state='dispatched'
                  AND ($1='unconfirmed' OR c.valid_until>extract(epoch FROM clock_timestamp()))
                 RETURNING 1",
                &[
                    &state,
                    &a.approval_id,
                    &policy,
                    &approval,
                    &request,
                    &p.runner,
                ],
            )
            .ok()??;
        } else {
            let (verb, actor, state) = match change {
                Change::Issue(_) => ("secret-approve", &p.owner, "ok"),
                Change::Revoke => ("secret-revoke", &p.owner, "ok"),
                Change::Consume(_) => ("secret-check", &p.runner, "dispatched"),
                Change::Finish(_) => return None,
            };
            tx.query_opt(
                "INSERT INTO operations(request_id,verb,host,cell_id,state,actor,finished_at)
                 VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $5='ok' THEN clock_timestamp() END)
                 ON CONFLICT DO NOTHING RETURNING 1",
                &[&request, &verb, &p.host, &a.cell_id, &state, actor],
            )
            .ok()??;
            match change {
                Change::Issue(t) => tx.query_opt(
                    "INSERT INTO secret_checks(approval_id,launch_id,policy,approval,valid_until)
                     VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING 1",
                    &[
                        &a.approval_id,
                        &t.launch(),
                        &policy,
                        &approval,
                        &(a.valid_until as i64),
                    ],
                ),
                Change::Revoke => tx.query_opt(
                    "UPDATE secret_checks SET revoked_by=$4 WHERE approval_id=$1 AND policy=$2
                      AND approval=$3 AND revoked_by IS NULL AND consumed_by IS NULL RETURNING 1",
                    &[&a.approval_id, &policy, &approval, &request],
                ),
                Change::Consume(t) => tx.query_opt(
                    "UPDATE secret_checks SET consumed_by=$4 WHERE approval_id=$1 AND policy=$2
                      AND approval=$3 AND revoked_by IS NULL AND consumed_by IS NULL
                      AND launch_id=$5 RETURNING 1",
                    &[&a.approval_id, &policy, &approval, &request, &t.launch()],
                ),
                Change::Finish(_) => return None,
            }
            .ok()??;
        }
        if !matches!(change, Change::Finish(false)) {
            // Sample wall time after *all* potentially blocking writes. A
            // refused transition rolls back both the key and its audit row.
            let unix: i64 = tx
                .query_one(
                    "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                    &[],
                )
                .ok()?
                .try_get(0)
                .ok()?;
            if !a.active(unix.try_into().ok()?) {
                return None;
            }
        }
        tx.commit().ok()
    }

    pub fn secret_result(&self, p: &Policy, approval_id: &str) -> io::Result<Option<Value>> {
        let invalid = || io::Error::other("cannot verify check metadata");
        if !key(approval_id) {
            return Ok(None);
        }
        let mut db = self.0.lock().map_err(|_| invalid())?;
        let Some(row) = db.query_opt(
            "SELECT c.approval,c.consumed_by,
              CASE WHEN c.revoked_by IS NOT NULL THEN 'revoked'
               WHEN c.consumed_by IS NOT NULL THEN CASE WHEN o.state='ok' THEN 'verified' ELSE 'unconfirmed' END
               WHEN c.valid_until<=extract(epoch FROM clock_timestamp()) THEN 'expired'
               ELSE 'approved' END, c.valid_until,
               CASE WHEN c.consumed_by IS NULL THEN TRUE
                    ELSE o.verb='secret-check' AND o.actor=$3 AND o.host=$4 AND o.cell_id=i.cell_id END,
               i.cell_id, i.verb='secret-approve' AND i.state='ok' AND i.actor=$5 AND i.host=$4
             FROM secret_checks c LEFT JOIN operations o ON o.request_id=c.consumed_by
             LEFT JOIN operations i ON i.request_id=c.approval_id
             WHERE c.approval_id=$1 AND c.policy=$2",
             &[&approval_id,&serde_json::to_string(p)?,&p.runner,&p.host,&p.owner],
        ).map_err(super::db_error)? else { return Ok(None); };
        let a = Approval::parse(
            row.try_get::<_, &str>(0)
                .map_err(super::db_error)?
                .as_bytes(),
        )
        .ok_or_else(invalid)?;
        let request: Option<&str> = row.try_get(1).map_err(super::db_error)?;
        let state: &str = row.try_get(2).map_err(super::db_error)?;
        if a.approval_id != approval_id
            || !a.matches(p)
            || row.try_get::<_, i64>(3).map_err(super::db_error)? != a.valid_until as i64
            || !row.try_get::<_, bool>(4).map_err(super::db_error)?
            || row.try_get::<_, &str>(5).map_err(super::db_error)? != a.cell_id
            || !row.try_get::<_, bool>(6).map_err(super::db_error)?
            || request.is_some_and(|s| !key(s) || s == approval_id)
        {
            return Err(invalid());
        }
        Ok(Some(
            json!({"approval":a,"request_id":request,"state":state}),
        ))
    }
}
