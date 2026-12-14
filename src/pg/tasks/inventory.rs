//! Which private task services a submitter may still read, and until when.
//! One read-only snapshot under the single read's own fence. No probe, no
//! ledger row and no authority: listing a service never consumes its read.
use super::service::{FENCE, TARGET, key};
use super::{Error, Grant, Result, Writer, cell_id, id, label};
use postgres::Transaction;
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc};

/// A runner holds one running task, so this also bounds the grants that match.
const LIMIT: usize = 256;

#[derive(Serialize)]
struct Entry {
    cell_id: String,
    host: String,
    #[serde(flatten)]
    service: Service,
}

// Only this projection is visible to the submitting agent.
#[derive(Serialize)]
struct Service {
    port: u16,
    access: &'static str,
    expires_at: i64,
}

impl Writer {
    /// `grants` are the roster's service grants, one per submitter. Anything
    /// that is not a currently active service grant is ignored. The result is
    /// complete or the call fails.
    pub fn services(&self, grants: &[Arc<Grant>]) -> Result<Value> {
        self.1.snapshot(|tx| {
            let (observed, services) = inventory(tx, grants.iter().map(Arc::as_ref), None)?;
            Ok(json!({"observed_at":observed,"services":services}))
        })
    }
}

/// Use the task detail read's own snapshot. Never return the operator's target.
pub(super) fn detail(tx: &mut Transaction<'_>, grant: &Grant, task: &str) -> Result<Option<Value>> {
    if grant.plan.service().is_none() {
        return Ok(None);
    }
    let (_, mut entries) = inventory(tx, [grant], Some(task))?;
    Ok(entries.pop().map(|entry| json!(entry.service)))
}

fn inventory<'a>(
    tx: &mut Transaction<'_>,
    grants: impl IntoIterator<Item = &'a Grant>,
    filter_task: Option<&str>,
) -> Result<(i64, Vec<Entry>)> {
    let mut submitters = BTreeSet::new();
    let (mut owners, mut agents, mut runners, mut plans, mut expiries, mut ports) =
        (vec![], vec![], vec![], vec![], vec![], vec![]);
    for g in grants.into_iter().filter(|g| g.active()) {
        let Some(port) = g.plan.service() else {
            continue;
        };
        // Two grants for one submitter would make the expiry ambiguous.
        if !submitters.insert((&g.owner, &g.agent)) {
            return Err(Error::Unavailable);
        }
        owners.push(g.owner.as_str());
        agents.push(g.agent.as_str());
        runners.push(g.plan.runner.as_str());
        plans.push(g.plan.plan_sha256.as_str());
        expiries.push(g.expires_at);
        // Each plan keeps its own port: one listing may mix several.
        ports.push(i32::from(port));
    }
    let observed: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )?
        .get(0);
    let rows = if owners.is_empty() {
        vec![]
    } else {
        tx.query(
            &format!(
                "SELECT a.id,a.host,t.task_id,least(g.expires,floor(extract(epoch FROM least(
                    t.expires_at,t.deadline,
                    p.started_at+((t.resources->>'ttl')::int * interval '1 second'))))::bigint),
                    g.port
                {TARGET}
                JOIN unnest($1::text[],$2::text[],$3::text[],$4::text[],$5::bigint[],$6::int[])
                    AS g(owner,agent,runner,plan,expires,port)
                    ON t.owner_id=g.owner AND t.agent=g.agent AND t.runner=g.runner
                    AND t.plan_sha256=g.plan
                WHERE ($7::text IS NULL OR t.task_id=$7)
                AND to_timestamp(g.expires)>clock_timestamp() AND {FENCE}
                ORDER BY a.id COLLATE \"C\" LIMIT {}",
                LIMIT + 1
            ),
            &[
                &owners,
                &agents,
                &runners,
                &plans,
                &expiries,
                &ports,
                &filter_task,
            ],
        )?
    };
    // A bad assignment must withhold the hint, but task reconciliation
    // still needs the underlying status. Fleet listings remain all-or-error.
    if filter_task.is_some() && rows.len() > 1 {
        return Ok((observed, vec![]));
    }
    if rows.len() > LIMIT {
        return Err(Error::Unavailable);
    }
    let (mut cells, mut tasks) = (BTreeSet::new(), BTreeSet::new());
    let mut found = vec![];
    for row in &rows {
        let (cell, host, task): (String, String, String) = (row.get(0), row.get(1), row.get(2));
        let expires: i64 = row.get(3);
        let port = u16::try_from(row.get::<_, i32>(4)).map_err(|_| Error::Unavailable)?;
        if !cell_id(&cell)
            || !label(&host)
            || !id(&task)
            || !cells.insert(cell.clone())
            || !tasks.insert(task.clone())
        {
            if filter_task.is_some() {
                return Ok((observed, vec![]));
            }
            return Err(Error::Unavailable);
        }
        // Whole seconds: a service in its final second is already gone.
        if expires > observed {
            found.push((cell, host, key(&task), expires, port));
        }
    }
    let keys: Vec<&str> = found.iter().map(|f| f.2.as_str()).collect();
    let used: BTreeSet<String> = if keys.is_empty() {
        BTreeSet::new()
    } else {
        tx.query(
            "SELECT request_id FROM operations WHERE request_id=ANY($1)",
            &[&keys],
        )?
        .iter()
        .map(|r| r.get(0))
        .collect()
    };
    let services = found
        .into_iter()
        .map(|(cell_id, host, key, expires_at, port)| Entry {
            cell_id,
            host,
            service: Service {
                port,
                access: if used.contains(&key) {
                    "consumed"
                } else {
                    "unused"
                },
                expires_at,
            },
        })
        .collect();
    Ok((observed, services))
}
