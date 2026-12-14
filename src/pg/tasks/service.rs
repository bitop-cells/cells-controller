//! A reviewed service task permits exactly one GET /, on its first boot, on
//! the single port its plan digest binds.
//! Only the task ID enters from the submitter. The ledger selects the target.
use super::{Error, Grant, Preview, Result, Writer, cell_id, hash, id};
use crate::pg::finish;
use cells_core::compute::Launch;
use postgres::Client;
use serde_json::{Value, json};

/// One deterministic, domain-separated audit key per task. Its presence in
/// the ledger, in any state, means the single read was spent.
pub(super) fn key(task: &str) -> String {
    hash(format!("cells/task-service/v1/{task}").as_bytes())[..32].to_owned()
}

/// The ledger proof and the liveness fence of a readable service. The single
/// read and the inventory share both, so neither can admit what the other
/// refuses. Callers add the task and grant predicates.
pub(super) const TARGET: &str = "FROM tasks t
    JOIN operations p ON p.request_id=t.run_key AND p.actor=t.runner AND p.verb='run' AND p.state='ok'
    JOIN ownership o ON o.request_id=p.request_id AND o.actor=t.runner AND o.released_at IS NULL
    JOIN assignments a ON a.id=p.cell_id AND a.host=p.host AND a.id=o.cell_id AND a.host=o.host";
pub(super) const FENCE: &str = "a.name='job-' || left(t.run_key,12) AND p.started_at>=t.created_at
    AND t.state='running' AND t.cooperative AND NOT t.cancel_requested AND t.step IS NOT NULL
    AND t.expires_at>clock_timestamp() AND t.deadline>clock_timestamp()
    AND p.started_at+((t.resources->>'ttl')::int * interval '1 second')>clock_timestamp()
    AND NOT pg_is_in_recovery()";

impl Writer {
    pub fn private_launch(&self, g: &Grant, key: &str, spec: &Launch) -> Result<bool> {
        if g.plan.service().is_none()
            || g.plan.max_lease_seconds.is_some()
            || spec.lease_seconds > 3600
            || spec.network != "private"
        {
            return Ok(false);
        }
        self.journaled_launch(g, key, spec, 0)
    }

    pub fn extended_launch(&self, g: &Grant, key: &str, spec: &Launch) -> Result<bool> {
        if g.plan.max_lease_seconds != Some(7200)
            || g.plan.service_port.is_some()
            || !(3601..=7200).contains(&spec.lease_seconds)
            || spec.network != "none"
        {
            return Ok(false);
        }
        self.journaled_launch(g, key, spec, i64::from(spec.lease_seconds))
    }

    /// Both exceptions require the executor's journaled run key, the exact
    /// submitted resources and the normal generated job name. A long launch
    /// must still fit after the claim, even if the grant has since changed.
    fn journaled_launch(&self, g: &Grant, key: &str, spec: &Launch, required: i64) -> Result<bool> {
        if !id(key) || !g.active() || spec.name != format!("job-{}", &key[..12]) {
            return Ok(false);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let row = db.query_opt(
            "SELECT resources::text FROM tasks WHERE run_key=$1 AND owner_id=$2 AND agent=$3
             AND runner=$4 AND plan_sha256=$5 AND state='running' AND cooperative
             AND NOT cancel_requested AND deadline IS NOT NULL
             AND least(expires_at,deadline,to_timestamp($6::bigint))>
                 clock_timestamp()+$7::bigint*interval '1 second'
             AND NOT pg_is_in_recovery()",
            &[
                &key,
                &g.owner,
                &g.agent,
                &g.plan.runner,
                &g.plan.plan_sha256,
                &g.expires_at,
                &required,
            ],
        )?;
        let Some(row) = row else { return Ok(false) };
        let input: Preview = serde_json::from_str(row.get(0)).map_err(|_| Error::Unavailable)?;
        let mut expected = input.launch().map_err(|_| Error::Invalid)?;
        expected.name = spec.name.clone();
        expected.network.clone_from(&spec.network);
        Ok(&expected == spec)
    }

    pub fn task_service(
        &self,
        g: &Grant,
        task: &str,
        idle: impl FnOnce(&str) -> bool,
        send: impl FnOnce(&str, &[&str]) -> std::result::Result<Value, Value>,
    ) -> Result<Value> {
        self.service_read(g, task, None, idle, send)
    }

    pub(super) fn service_read(
        &self,
        g: &Grant,
        task: &str,
        peer: Option<&super::peer::Permit<'_>>,
        idle: impl FnOnce(&str) -> bool,
        send: impl FnOnce(&str, &[&str]) -> std::result::Result<Value, Value>,
    ) -> Result<Value> {
        // The port comes from the reviewed plan alone, never from the request.
        let Some(port) = g.plan.service().filter(|_| id(task)) else {
            return Err(Error::Denied);
        };
        // A lost reply or failed GET consumes the key too. No automatic
        // retries or cached data.
        let key = &key(task);
        let (host, cid) = {
            let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
            let (host, cid) = destination(&mut db, g, task)?.ok_or(Error::Unknown)?;
            if let Some(permit) = peer
                && !permit.current(&mut db, &host, &cid)?
            {
                return Err(Error::Unknown);
            }
            // Avoid recording an attempt on an already busy or disconnected
            // host. After the insert the key is consumed, even on a timeout.
            if !idle(&host) {
                // Only an unused request may be reported as safe to try again.
                if db
                    .query_opt("SELECT 1 FROM operations WHERE request_id=$1", &[&key])?
                    .is_some()
                {
                    return Err(Error::Conflict);
                }
                return Err(Error::ServiceBusy);
            }
            let (verb, actor) = peer.map_or(("task-service", g.agent.as_str()), |p| {
                ("peer-service", p.agent())
            });
            let inserted = db.execute(
                "INSERT INTO operations(request_id,verb,host,cell_id,state,actor)
                VALUES ($1,$5,$2,$3,'dispatched',$4) ON CONFLICT DO NOTHING",
                &[&key, &host, &cid, &actor, &verb],
            )?;
            if inserted != 1 {
                return Err(Error::Conflict);
            }
            (host, cid)
        };
        let result = send(&host, &["fetch", &format!("{cid}@1"), &port.to_string()]).ok();
        let text = result
            .as_ref()
            .filter(|r| r["id"] == cid)
            .and_then(|r| r["body"].as_str())
            .filter(|b| b.len() <= 4096 && !b.contains('\0'));
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let allowed = destination(&mut db, g, task)?.is_some_and(|(h, c)| h == host && c == cid)
            && peer.is_none_or(|p| p.current(&mut db, &host, &cid).unwrap_or(false));
        let status = if allowed && text.is_some() {
            "ok"
        } else {
            "unconfirmed"
        };
        finish(&mut db, key, Some(&host), Some(&cid), status, false, None)
            .map_err(|_| Error::Unavailable)?;
        if !allowed {
            return Err(Error::Unknown);
        }
        Ok(
            json!({"task_id":task,"plan_sha256":g.plan.plan_sha256,"port":port,
            "untrusted_text":text.ok_or(Error::Unavailable)?}),
        )
    }
}
fn destination(db: &mut Client, g: &Grant, task: &str) -> Result<Option<(String, String)>> {
    if !g.active() {
        return Ok(None);
    }
    Writer::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
    let row = db.query_opt(
        &format!(
            "SELECT a.host,a.id {TARGET} WHERE t.task_id=$1 AND t.owner_id=$2 AND t.agent=$3
            AND t.runner=$4 AND t.plan_sha256=$5 AND {FENCE}"
        ),
        &[
            &task,
            &g.owner,
            &g.agent,
            &g.plan.runner,
            &g.plan.plan_sha256,
        ],
    )?;
    Ok(row
        .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
        .filter(|(_, id)| cell_id(id)))
}
