//! Dedicated service runner sandboxes and member workspace inventory.
//! One read-only snapshot: no worker call, no ledger row and no host or
//! address in the result. This is a list of current assignments, not their status.
use super::{COUNT_ACTIVE_ACTORS, Writer, cell_id, id, tasks::Error};
use cells_core::compute::label;
use postgres::Transaction;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "insights")]
pub mod history;

/// The largest runner quota. More live rows than this is never a valid ledger.
pub const LIMIT: usize = 8;

/// Roster ceiling for accounts, and therefore for owned runners in one workspace.
pub const WORKSPACE_AGENT_LIMIT: usize = 32;

/// An explicitly owned dedicated service runner selected from the roster.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceAgent {
    pub name: String,
    pub quota: u16,
}

struct OwnedCell {
    actor: String,
    id: String,
    name: String,
    host: String,
    request_id: String,
    created_at: i64,
}

#[derive(Serialize)]
struct Workspace {
    task_owner: String,
    observed_at: i64,
    agents: Vec<WorkspaceAgentView>,
}

#[derive(Serialize)]
struct WorkspaceAgentView {
    name: String,
    quota: u16,
    used: i64,
    cells: Vec<WorkspaceCell>,
}

#[derive(Serialize)]
struct WorkspaceCell {
    id: String,
    name: String,
    created_at: i64,
}

/// The launch name is derived from its idempotency key, never chosen later.
fn name_for(key: &str) -> String {
    format!("sandbox-{}", &key[..12])
}

// Every join is an equality on the same Cell, host and original key, so a
// later reservation of the name, a reassigned ID or a released ownership
// cannot be attributed to this actor.
const OWNED: &str = "SELECT o.actor,a.id,a.name,a.host,p.request_id,
        floor(extract(epoch FROM p.started_at))::bigint FROM ownership o
    JOIN operations p ON p.request_id=o.request_id AND p.actor=o.actor
        AND p.verb IN ('create','run') AND p.state='ok'
        AND p.network IS DISTINCT FROM 'container'
        AND p.cell_id=o.cell_id AND p.host=o.host
    JOIN assignments a ON a.id=o.cell_id AND a.host=o.host
    WHERE o.actor=ANY($1::text[]) AND o.released_at IS NULL AND o.cell_id IS NOT NULL
        AND a.name='sandbox-' || left(p.request_id,12)
    ORDER BY o.actor COLLATE \"C\", a.id COLLATE \"C\" LIMIT $2";

fn query_owned(
    tx: &mut Transaction<'_>,
    actors: &[&str],
    lock: bool,
) -> Result<Vec<OwnedCell>, Error> {
    if actors.is_empty() {
        return Ok(Vec::new());
    }
    if actors.len() > WORKSPACE_AGENT_LIMIT {
        return Err(Error::Unavailable);
    }
    let max_rows = actors.len().checked_mul(LIMIT).ok_or(Error::Unavailable)?;
    let query_limit = i64::try_from(max_rows.checked_add(1).ok_or(Error::Unavailable)?)
        .map_err(|_| Error::Unavailable)?;
    // On project edits, keep assignments and their ownership stable until commit.
    // If observation holds a row, abort the edit instead of waiting under the writer lock.
    let rows = if lock {
        tx.query(
            &format!("{OWNED} FOR SHARE OF a, o NOWAIT"),
            &[&actors, &query_limit],
        )?
    } else {
        tx.query(OWNED, &[&actors, &query_limit])?
    };
    if rows.len() > max_rows {
        return Err(Error::Unavailable);
    }
    let allowed: BTreeSet<&str> = actors.iter().copied().collect();
    let (mut ids, mut names, mut keys) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut per_actor: BTreeMap<String, usize> = BTreeMap::new();
    let mut cells = Vec::with_capacity(rows.len());
    for row in &rows {
        let actor: String = row.try_get(0).map_err(|_| Error::Unavailable)?;
        let cell: String = row.try_get(1).map_err(|_| Error::Unavailable)?;
        let name: String = row.try_get(2).map_err(|_| Error::Unavailable)?;
        let host: String = row.try_get(3).map_err(|_| Error::Unavailable)?;
        let key: String = row.try_get(4).map_err(|_| Error::Unavailable)?;
        let created_at: i64 = row.try_get(5).map_err(|_| Error::Unavailable)?;
        if !allowed.contains(actor.as_str())
            || !cell_id(&cell)
            || !label(&host)
            || !id(&key)
            || name != name_for(&key)
            || created_at < 0
            || !ids.insert(cell.clone())
            || !names.insert(name.clone())
            || !keys.insert(key.clone())
        {
            return Err(Error::Unavailable);
        }
        let count = per_actor.entry(actor.clone()).or_insert(0);
        *count += 1;
        if *count > LIMIT {
            return Err(Error::Unavailable);
        }
        cells.push(OwnedCell {
            actor,
            id: cell,
            name,
            host,
            request_id: key,
            created_at,
        });
    }
    Ok(cells)
}

pub(super) fn assigned_ids(
    tx: &mut Transaction<'_>,
    actor: &str,
    lock: bool,
) -> Result<BTreeSet<String>, Error> {
    Ok(query_owned(tx, &[actor], lock)?
        .into_iter()
        .map(|c| c.id)
        .collect())
}

impl Writer {
    /// The caller has already established a dedicated service runner. The
    /// result is complete or the call fails.
    pub fn sandboxes(&self, actor: &str) -> Result<Value, Error> {
        self.1.snapshot(|tx| {
            let cells = query_owned(tx, &[actor], false)?
                .into_iter()
                .map(|c| json!({"id":c.id,"name":c.name,"request_id":c.request_id}))
                .collect::<Vec<_>>();
            Ok(json!({ "cells": cells }))
        })
    }

    /// The caller has already authenticated a Member and resolved its
    /// explicitly owned dedicated service runners from the roster. One
    /// read-only snapshot returns all owned runners (even empty) or fails closed.
    pub fn workspace(&self, owner: &str, agents: &[WorkspaceAgent]) -> Result<Value, Error> {
        self.workspace_targets(owner, agents).map(|(view, _)| view)
    }

    /// Like [`Self::workspace`], and in the same read-only primary snapshot
    /// returns each listed Cell ID mapped to its assigned host alias. The JSON
    /// payload never includes host aliases.
    pub fn workspace_targets(
        &self,
        owner: &str,
        agents: &[WorkspaceAgent],
    ) -> Result<(Value, BTreeMap<String, String>), Error> {
        if !label(owner) || owner == "operator" || agents.len() > WORKSPACE_AGENT_LIMIT {
            return Err(Error::Unavailable);
        }
        let mut ordered: BTreeMap<&str, u16> = BTreeMap::new();
        for agent in agents {
            if !label(&agent.name)
                || agent.name == "operator"
                || agent.name == owner
                || !(1..=LIMIT as u16).contains(&agent.quota)
                || ordered.insert(agent.name.as_str(), agent.quota).is_some()
            {
                return Err(Error::Unavailable);
            }
        }
        let names: Vec<&str> = ordered.keys().copied().collect();
        self.1.snapshot(|tx| {
            let observed_at: i64 = tx
                .query_one(
                    "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                    &[],
                )?
                .try_get(0)
                .map_err(|_| Error::Unavailable)?;
            if observed_at < 0 {
                return Err(Error::Unavailable);
            }
            let mut counts: BTreeMap<String, i64> = BTreeMap::new();
            let mut by_actor: BTreeMap<String, Vec<WorkspaceCell>> = BTreeMap::new();
            let mut targets: BTreeMap<String, String> = BTreeMap::new();
            if !names.is_empty() {
                for row in tx.query(COUNT_ACTIVE_ACTORS, &[&names])? {
                    let actor: String = row.try_get(0).map_err(|_| Error::Unavailable)?;
                    let used: i64 = row.try_get(1).map_err(|_| Error::Unavailable)?;
                    if !ordered.contains_key(actor.as_str())
                        || used < 0
                        || counts.insert(actor, used).is_some()
                    {
                        return Err(Error::Unavailable);
                    }
                }
                for cell in query_owned(tx, &names, false)? {
                    if targets.insert(cell.id.clone(), cell.host).is_some() {
                        return Err(Error::Unavailable);
                    }
                    by_actor.entry(cell.actor).or_default().push(WorkspaceCell {
                        id: cell.id,
                        name: cell.name,
                        created_at: cell.created_at,
                    });
                }
            }
            let mut out = Vec::with_capacity(ordered.len());
            let mut listed = 0usize;
            #[cfg(feature = "policy")]
            super::policy::workspace_limits(tx, &names, &mut ordered)?;
            for (name, quota) in ordered {
                let mut cells = by_actor.remove(name).unwrap_or_default();
                cells.sort_by(|a, b| a.id.cmp(&b.id));
                let used = counts.get(name).copied().unwrap_or(0);
                if used < i64::try_from(cells.len()).map_err(|_| Error::Unavailable)? {
                    return Err(Error::Unavailable);
                }
                listed += cells.len();
                out.push(WorkspaceAgentView {
                    name: name.to_owned(),
                    quota,
                    used,
                    cells,
                });
            }
            if !by_actor.is_empty() || targets.len() != listed {
                return Err(Error::Unavailable);
            }
            let view = serde_json::to_value(Workspace {
                task_owner: owner.to_owned(),
                observed_at,
                agents: out,
            })
            .map_err(|_| Error::Unavailable)?;
            Ok((view, targets))
        })
    }
}

#[cfg(test)]
pub(super) fn test_sandboxes(writer: &Writer, ledger: &mut super::Ledger) {
    use super::{claim, finish};
    let list = |actor: &str| writer.sandboxes(actor);
    let operations = || -> i64 {
        writer
            .0
            .lock()
            .unwrap()
            .query_one("SELECT count(*) FROM operations", &[])
            .unwrap()
            .get(0)
    };
    // Record a launch the way operate() does: intent, assignment, outcome.
    let launch = |actor: &str, key: &str, cell: Option<&str>, name: &str, host: &str, ok: bool| {
        let mut db = writer.0.lock().unwrap();
        // A lowered roster quota can leave more live rows than the current limit.
        claim(&mut db, key, actor, 16, "run", None, None, None).unwrap();
        if let Some(cell) = cell {
            db.execute(
                "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
                &[&name, &host, &cell],
            )
            .unwrap();
        }
        let status = if ok { "ok" } else { "unconfirmed" };
        finish(&mut db, key, Some(host), cell, status, false, None).unwrap();
    };
    let cell = |c: char| format!("c-{}", c.to_string().repeat(32));
    let key =
        |c: char, n: char| format!("{}{}", c.to_string().repeat(12), n.to_string().repeat(20));
    let entry = |c: &str, k: &str| json!({"id":c,"name":name_for(k),"request_id":k});

    assert_eq!(list("sandboxer").unwrap(), json!({"cells":[]}));
    // Recorded out of order, listed by ID.
    let (k1, k2) = (key('e', '1'), key('f', '2'));
    let (c1, c2) = (cell('e'), cell('d'));
    launch("sandboxer", &k1, Some(&c1), &name_for(&k1), "worker", true);
    launch("sandboxer", &k2, Some(&c2), &name_for(&k2), "worker", true);
    // Another actor's sandbox on the same host is never visible.
    let (k3, c3) = (key('9', '3'), cell('9'));
    launch("neighbour", &k3, Some(&c3), &name_for(&k3), "worker", true);
    // Pending intent, an unconfirmed launch and a mismatched name are not attributable.
    writer
        .0
        .lock()
        .map(|mut db| {
            claim(
                &mut db,
                &key('8', '4'),
                "sandboxer",
                8,
                "run",
                None,
                None,
                None,
            )
        })
        .unwrap()
        .unwrap();
    let (k5, c5) = (key('7', '5'), cell('7'));
    launch("sandboxer", &k5, Some(&c5), &name_for(&k5), "worker", false);
    let (k6, c6) = (key('6', '6'), cell('6'));
    launch(
        "sandboxer",
        &k6,
        Some(&c6),
        &format!("job-{}", &k6[..12]),
        "worker",
        true,
    );
    // Even a bound ownership needs the launch itself to have succeeded.
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE ownership SET cell_id=$2,host='worker' WHERE request_id=$1",
            &[&k5, &c5],
        )
        .unwrap();
    let before = operations();
    let both = json!({"cells":[entry(&c2, &k2), entry(&c1, &k1)]});
    assert_eq!(list("sandboxer").unwrap(), both);
    assert_eq!(
        list("neighbour").unwrap(),
        json!({"cells":[entry(&c3, &k3)]})
    );
    assert_eq!(list("operator").unwrap(), json!({"cells":[]}));
    assert_eq!(operations(), before, "listing never records an operation");

    // A verified deletion releases ownership and the entry disappears.
    {
        let mut db = writer.0.lock().unwrap();
        let del = "de".repeat(16);
        claim(
            &mut db,
            &del,
            "sandboxer",
            8,
            "delete",
            Some("worker"),
            Some(&c2),
            None,
        )
        .unwrap();
        // The worker's row is still present until the next reconciliation.
        finish(&mut db, &del, Some("worker"), Some(&c2), "ok", false, None).unwrap();
    }
    assert_eq!(
        list("sandboxer").unwrap(),
        json!({"cells":[entry(&c1, &k1)]})
    );

    // Expiry: the host no longer reports the Cell. Reconciliation removes the
    // assignment and releases ownership, and a later reservation of the same
    // name under a new ID is never attributed to the original key.
    let rest: Vec<(String, String)> = writer
        .0
        .lock()
        .unwrap()
        .query(
            "SELECT name,id FROM assignments WHERE host='worker' AND id<>$1",
            &[&c1],
        )
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    ledger.observe("worker", &rest).unwrap();
    assert_eq!(list("sandboxer").unwrap(), json!({"cells":[]}));
    let mut reused = rest.clone();
    reused.push((name_for(&k1), cell('5')));
    ledger.observe("worker", &reused).unwrap();
    assert_eq!(list("sandboxer").unwrap(), json!({"cells":[]}));
    assert_eq!(
        list("neighbour").unwrap(),
        json!({"cells":[entry(&c3, &k3)]})
    );

    // An assignment that moved to another host is no longer this launch.
    let (k7, c7) = (key('4', '7'), cell('4'));
    launch("sandboxer", &k7, Some(&c7), &name_for(&k7), "worker", true);
    assert_eq!(
        list("sandboxer").unwrap(),
        json!({"cells":[entry(&c7, &k7)]})
    );
    writer
        .0
        .lock()
        .unwrap()
        .execute("UPDATE assignments SET host='other' WHERE id=$1", &[&c7])
        .unwrap();
    assert_eq!(list("sandboxer").unwrap(), json!({"cells":[]}));

    // A malformed attributable row fails the whole listing.
    let bad = key('3', '8');
    launch(
        "malformed",
        &bad,
        Some("c-short"),
        &name_for(&bad),
        "worker",
        true,
    );
    assert_eq!(list("malformed"), Err(Error::Unavailable));

    // More live rows than any quota permits is never truncated.
    for i in 0..=LIMIT {
        let k = format!("{:012x}{}", 0xa00 + i, "0".repeat(20));
        let c = format!("c-{:032x}", 0xb00 + i);
        launch("crowded", &k, Some(&c), &name_for(&k), "spare", true);
    }
    assert_eq!(list("crowded"), Err(Error::Unavailable));
}

#[cfg(test)]
pub(super) fn test_workspace(writer: &Writer, ledger: &mut super::Ledger) {
    use super::{claim, finish};
    let agent = |name: &str, quota: u16| WorkspaceAgent {
        name: name.into(),
        quota,
    };
    let counts_before = || -> (i64, i64) {
        let mut db = writer.0.lock().unwrap();
        let ops: i64 = db
            .query_one("SELECT count(*) FROM operations", &[])
            .unwrap()
            .get(0);
        let act: i64 = db
            .query_one("SELECT count(*) FROM activity", &[])
            .unwrap()
            .get(0);
        (ops, act)
    };
    let key = |prefix: u64| format!("{prefix:012x}{}", "a".repeat(20));
    let cell = |n: u64| format!("c-{n:032x}");
    let launch = |actor: &str,
                  verb: &str,
                  k: &str,
                  c: Option<&str>,
                  name: &str,
                  host: &str,
                  ok: bool,
                  release: bool,
                  started_at: Option<f64>| {
        let mut db = writer.0.lock().unwrap();
        claim(&mut db, k, actor, 16, verb, None, None, None).unwrap();
        if let Some(ts) = started_at {
            db.execute(
                "UPDATE operations SET started_at=to_timestamp($2) WHERE request_id=$1",
                &[&k, &ts],
            )
            .unwrap();
        }
        if let Some(cid) = c {
            db.execute(
                "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
                &[&name, &host, &cid],
            )
            .unwrap();
        }
        let status = if ok { "ok" } else { "unconfirmed" };
        finish(&mut db, k, Some(host), c, status, release, None).unwrap();
    };
    let keys_of =
        |v: &Value| -> BTreeSet<String> { v.as_object().unwrap().keys().cloned().collect() };

    // Unmapped member gets an empty agents array and exact keys without writing.
    let before = counts_before();
    let empty = writer.workspace("ws-carol", &[]).unwrap();
    assert_eq!(counts_before(), before);
    assert_eq!(
        keys_of(&empty),
        BTreeSet::from([
            "agents".to_owned(),
            "observed_at".to_owned(),
            "task_owner".to_owned(),
        ])
    );
    assert_eq!(empty["task_owner"], "ws-carol");
    assert!(empty["observed_at"].as_i64().unwrap() > 1_700_000_000);
    assert_eq!(empty["agents"], json!([]));

    // Explicitly owned runners appear even when empty, sorted by principal name.
    let alice_agents = [agent("ws-zeta", 4), agent("ws-alpha", 2)];
    let initial = writer.workspace("ws-alice", &alice_agents).unwrap();
    assert_eq!(
        initial["agents"],
        json!([
            {"name":"ws-alpha","quota":2,"used":0,"cells":[]},
            {"name":"ws-zeta","quota":4,"used":0,"cells":[]},
        ])
    );

    // Record assigned successes out of ID order (both run and create) with
    // fractional started_at timestamps to verify floor (not round).
    let (k1, c1) = (key(0x2001), cell(0x2002));
    let (k2, c2) = (key(0x2002), cell(0x2001));
    launch(
        "ws-alpha",
        "run",
        &k1,
        Some(&c1),
        &name_for(&k1),
        "worker",
        true,
        false,
        Some(1_700_000_123.95),
    );
    launch(
        "ws-alpha",
        "create",
        &k2,
        Some(&c2),
        &name_for(&k2),
        "worker",
        true,
        false,
        Some(1_700_000_456.80),
    );

    // Pending intent, unconfirmed (even with bound ownership), and non-sandbox
    // names all count toward `used` (same quota predicate), never `cells`.
    let k_pending = key(0x2003);
    {
        let mut db = writer.0.lock().unwrap();
        claim(&mut db, &k_pending, "ws-alpha", 16, "run", None, None, None).unwrap();
    }
    let (k_unconf, c_unconf) = (key(0x2004), cell(0x2004));
    launch(
        "ws-alpha",
        "run",
        &k_unconf,
        Some(&c_unconf),
        &name_for(&k_unconf),
        "worker",
        false,
        false,
        Some(1_700_000_500.0),
    );
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE ownership SET cell_id=$2,host='worker' WHERE request_id=$1",
            &[&k_unconf, &c_unconf],
        )
        .unwrap();
    // Refused before allocation releases ownership: neither in `used` nor `cells`.
    let k_refused = key(0x2005);
    launch(
        "ws-alpha",
        "run",
        &k_refused,
        None,
        &name_for(&k_refused),
        "worker",
        false,
        true,
        Some(1_700_000_501.0),
    );
    // A non-sandbox name is still an active ownership row, so counted in `used`.
    let (k_job, c_job) = (key(0x2006), cell(0x2006));
    launch(
        "ws-alpha",
        "run",
        &k_job,
        Some(&c_job),
        &format!("job-{}", &k_job[..12]),
        "worker",
        true,
        false,
        Some(1_700_000_502.0),
    );
    // An assignment that moved hosts is not attributable in `cells`, still in `used`.
    let (k_moved, c_moved) = (key(0x2007), cell(0x2007));
    launch(
        "ws-alpha",
        "run",
        &k_moved,
        Some(&c_moved),
        &name_for(&k_moved),
        "worker",
        true,
        false,
        Some(1_700_000_503.0),
    );
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE assignments SET host='other' WHERE id=$1",
            &[&c_moved],
        )
        .unwrap();

    // Second member's runner and an unmapped runner share the same host.
    let (k_bob, c_bob) = (key(0x2008), cell(0x2008));
    launch(
        "ws-bob-runner",
        "run",
        &k_bob,
        Some(&c_bob),
        &name_for(&k_bob),
        "worker",
        true,
        false,
        Some(1_700_000_789.99),
    );
    let (k_free, c_free) = (key(0x2009), cell(0x2009));
    launch(
        "ws-free",
        "run",
        &k_free,
        Some(&c_free),
        &name_for(&k_free),
        "worker",
        true,
        false,
        Some(1_700_000_800.5),
    );

    // ws-alpha has 6 active ownership rows (k1, k2, k_pending, k_unconf, k_job, k_moved)
    // and 2 listed confirmed sandboxes (c2 then c1, ordered by id).
    assert!(writer.quota_full("ws-alpha", 6).unwrap());
    assert!(!writer.quota_full("ws-alpha", 7).unwrap());

    let before = counts_before();
    let alice = writer.workspace("ws-alice", &alice_agents).unwrap();
    let bob = writer
        .workspace("ws-bob", &[agent("ws-bob-runner", 3)])
        .unwrap();
    let carol = writer.workspace("ws-carol", &[]).unwrap();
    let (alice_view, alice_targets) = writer.workspace_targets("ws-alice", &alice_agents).unwrap();
    let (bob_view, bob_targets) = writer
        .workspace_targets("ws-bob", &[agent("ws-bob-runner", 3)])
        .unwrap();
    let (carol_view, carol_targets) = writer.workspace_targets("ws-carol", &[]).unwrap();
    assert_eq!(
        counts_before(),
        before,
        "workspace never writes ledger rows"
    );

    assert_eq!(alice_view["task_owner"], alice["task_owner"]);
    assert_eq!(alice_view["agents"], alice["agents"]);
    assert_eq!(
        alice_targets,
        BTreeMap::from([
            (c1.clone(), "worker".to_owned()),
            (c2.clone(), "worker".to_owned()),
        ])
    );
    assert!(!alice_view.to_string().contains("worker"));
    assert_eq!(bob_view["task_owner"], bob["task_owner"]);
    assert_eq!(bob_view["agents"], bob["agents"]);
    assert_eq!(
        bob_targets,
        BTreeMap::from([(c_bob.clone(), "worker".to_owned())])
    );
    assert!(!bob_view.to_string().contains("worker"));
    assert_eq!(carol_view["agents"], json!([]));
    assert!(carol_targets.is_empty());

    assert_eq!(alice["task_owner"], "ws-alice");
    assert_eq!(
        alice["agents"],
        json!([
            {
                "name": "ws-alpha",
                "quota": 2,
                "used": 6,
                "cells": [
                    {"id": c2, "name": name_for(&k2), "created_at": 1_700_000_456_i64},
                    {"id": c1, "name": name_for(&k1), "created_at": 1_700_000_123_i64},
                ]
            },
            {"name": "ws-zeta", "quota": 4, "used": 0, "cells": []}
        ])
    );
    // Exact key enforcement: no request_id, host, team or extra fields anywhere.
    for entry in alice["agents"].as_array().unwrap() {
        assert_eq!(
            keys_of(entry),
            BTreeSet::from([
                "cells".to_owned(),
                "name".to_owned(),
                "quota".to_owned(),
                "used".to_owned(),
            ])
        );
        for item in entry["cells"].as_array().unwrap() {
            assert_eq!(
                keys_of(item),
                BTreeSet::from(["created_at".to_owned(), "id".to_owned(), "name".to_owned(),])
            );
        }
    }
    let alice_text = alice.to_string();
    assert!(!alice_text.contains(&k1));
    assert!(!alice_text.contains("worker"));
    assert!(!alice_text.contains("ws-bob-runner"));
    assert!(!alice_text.contains("ws-free"));

    // Two-member isolation and unmapped member remain empty.
    assert_eq!(bob["task_owner"], "ws-bob");
    assert_eq!(
        bob["agents"],
        json!([
            {
                "name": "ws-bob-runner",
                "quota": 3,
                "used": 1,
                "cells": [
                    {"id": c_bob, "name": name_for(&k_bob), "created_at": 1_700_000_789_i64}
                ]
            }
        ])
    );
    assert_eq!(carol["agents"], json!([]));

    // Verified deletion releases ownership: removed from both `used` and `cells`.
    {
        let mut db = writer.0.lock().unwrap();
        let del = key(0x200a);
        claim(
            &mut db,
            &del,
            "ws-alpha",
            16,
            "delete",
            Some("worker"),
            Some(&c2),
            None,
        )
        .unwrap();
        finish(&mut db, &del, Some("worker"), Some(&c2), "ok", false, None).unwrap();
    }
    let after_del = writer.workspace("ws-alice", &alice_agents).unwrap();
    assert_eq!(after_del["agents"][0]["used"], 5);
    assert_eq!(
        after_del["agents"][0]["cells"],
        json!([{"id": c1, "name": name_for(&k1), "created_at": 1_700_000_123_i64}])
    );
    let (after_del_view, after_del_targets) =
        writer.workspace_targets("ws-alice", &alice_agents).unwrap();
    assert_eq!(after_del_view["agents"], after_del["agents"]);
    assert_eq!(
        after_del_targets,
        BTreeMap::from([(c1.clone(), "worker".to_owned())])
    );
    assert!(!after_del_view.to_string().contains("worker"));

    // Reconciliation expiry removes assignment and releases ownership; reusing
    // the name under a new ID is never attributed.
    let rest: Vec<(String, String)> = writer
        .0
        .lock()
        .unwrap()
        .query(
            "SELECT name,id FROM assignments WHERE host='worker' AND id<>$1",
            &[&c1],
        )
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    ledger.observe("worker", &rest).unwrap();
    let mut reused = rest;
    reused.push((name_for(&k1), cell(0x2099)));
    ledger.observe("worker", &reused).unwrap();
    let after_exp = writer.workspace("ws-alice", &alice_agents).unwrap();
    assert_eq!(after_exp["agents"][0]["used"], 4);
    assert_eq!(after_exp["agents"][0]["cells"], json!([]));
    let (after_exp_view, after_exp_targets) =
        writer.workspace_targets("ws-alice", &alice_agents).unwrap();
    assert_eq!(after_exp_view["agents"], after_exp["agents"]);
    assert!(after_exp_targets.is_empty());
    // Bob's cell on the same host is untouched.
    let bob_after = writer
        .workspace("ws-bob", &[agent("ws-bob-runner", 3)])
        .unwrap();
    assert_eq!(bob_after["agents"][0]["used"], 1);
    assert_eq!(bob_after["agents"][0]["cells"].as_array().unwrap().len(), 1);
    let (bob_after_view, bob_after_targets) = writer
        .workspace_targets("ws-bob", &[agent("ws-bob-runner", 3)])
        .unwrap();
    assert_eq!(bob_after_view["agents"], bob_after["agents"]);
    assert_eq!(
        bob_after_targets,
        BTreeMap::from([(c_bob.clone(), "worker".to_owned())])
    );

    // Fail closed on malformed/ambiguous data on an owned runner, without
    // affecting another member.
    assert_eq!(
        writer.workspace("ws-bad", &[agent("malformed", 1)]),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.workspace(
            "ws-crowd-owner",
            &[agent("ws-zeta", 4), agent("crowded", 8)]
        ),
        Err(Error::Unavailable)
    );
    let (k_neg, c_neg) = (key(0x200b), cell(0x200b));
    launch(
        "ws-neg",
        "run",
        &k_neg,
        Some(&c_neg),
        &name_for(&k_neg),
        "worker",
        true,
        false,
        Some(-10.0),
    );
    assert_eq!(
        writer.workspace("ws-neg-owner", &[agent("ws-neg", 1)]),
        Err(Error::Unavailable)
    );
    // Input bounds and malformed arguments fail closed.
    let too_many: Vec<WorkspaceAgent> = (0..=WORKSPACE_AGENT_LIMIT)
        .map(|i| agent(&format!("r-{i}"), 1))
        .collect();
    assert_eq!(
        writer.workspace("ws-alice", &too_many),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.workspace("ws-alice", &[agent("ws-zeta", 1), agent("ws-zeta", 2)]),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.workspace("ws-alice", &[agent("ws-zeta", 0)]),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.workspace("ws-alice", &[agent("ws-zeta", 9)]),
        Err(Error::Unavailable)
    );
    assert_eq!(writer.workspace("operator", &[]), Err(Error::Unavailable));
    assert_eq!(
        writer.workspace("ws-alice", &[agent("ws-alice", 1)]),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.workspace_targets("operator", &[]),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.workspace_targets("ws-alice", &[agent("ws-alice", 1)]),
        Err(Error::Unavailable)
    );

    // workspace_targets across multiple hosts and two distinct owners: exact
    // host alias per owned listed Cell ID, no host alias in JSON, and release
    // drops the Cell from both payload and targets without touching the other owner.
    let owner_a_agents = [agent("ws-ta-two", 3), agent("ws-ta-one", 2)];
    let owner_b_agents = [agent("ws-tb-one", 4)];
    let (ka1, ca1) = (key(0x2101), cell(0x2101));
    let (ka2, ca2) = (key(0x2102), cell(0x2102));
    let (kb1, cb1) = (key(0x2103), cell(0x2103));
    let (kb2, cb2) = (key(0x2104), cell(0x2104));
    launch(
        "ws-ta-one",
        "run",
        &ka1,
        Some(&ca1),
        &name_for(&ka1),
        "ws-east",
        true,
        false,
        Some(1_700_001_001.2),
    );
    launch(
        "ws-ta-two",
        "create",
        &ka2,
        Some(&ca2),
        &name_for(&ka2),
        "ws-west",
        true,
        false,
        Some(1_700_001_002.9),
    );
    launch(
        "ws-tb-one",
        "run",
        &kb1,
        Some(&cb1),
        &name_for(&kb1),
        "ws-east",
        true,
        false,
        Some(1_700_001_003.4),
    );
    launch(
        "ws-tb-one",
        "run",
        &kb2,
        Some(&cb2),
        &name_for(&kb2),
        "ws-west",
        true,
        false,
        Some(1_700_001_004.7),
    );

    let before = counts_before();
    let plain_a = writer.workspace("ws-targets-a", &owner_a_agents).unwrap();
    let (view_a, targets_a) = writer
        .workspace_targets("ws-targets-a", &owner_a_agents)
        .unwrap();
    let (view_b, targets_b) = writer
        .workspace_targets("ws-targets-b", &owner_b_agents)
        .unwrap();
    assert_eq!(counts_before(), before);
    assert_eq!(view_a["task_owner"], plain_a["task_owner"]);
    assert_eq!(view_a["agents"], plain_a["agents"]);
    assert_eq!(
        targets_a,
        BTreeMap::from([
            (ca1.clone(), "ws-east".to_owned()),
            (ca2.clone(), "ws-west".to_owned()),
        ])
    );
    assert_eq!(
        targets_b,
        BTreeMap::from([
            (cb1.clone(), "ws-east".to_owned()),
            (cb2.clone(), "ws-west".to_owned()),
        ])
    );
    for view in [&view_a, &view_b] {
        assert_eq!(
            keys_of(view),
            BTreeSet::from([
                "agents".to_owned(),
                "observed_at".to_owned(),
                "task_owner".to_owned(),
            ])
        );
        for entry in view["agents"].as_array().unwrap() {
            assert_eq!(
                keys_of(entry),
                BTreeSet::from([
                    "cells".to_owned(),
                    "name".to_owned(),
                    "quota".to_owned(),
                    "used".to_owned(),
                ])
            );
            for item in entry["cells"].as_array().unwrap() {
                assert_eq!(
                    keys_of(item),
                    BTreeSet::from(["created_at".to_owned(), "id".to_owned(), "name".to_owned()])
                );
            }
        }
        let text = view.to_string();
        assert!(!text.contains("ws-east"));
        assert!(!text.contains("ws-west"));
        assert!(!text.contains("\"host\""));
    }

    // Verified release removes the released Cell from both view and targets.
    {
        let mut db = writer.0.lock().unwrap();
        let del = key(0x2105);
        claim(
            &mut db,
            &del,
            "ws-ta-one",
            16,
            "delete",
            Some("ws-east"),
            Some(&ca1),
            None,
        )
        .unwrap();
        finish(
            &mut db,
            &del,
            Some("ws-east"),
            Some(&ca1),
            "ok",
            false,
            None,
        )
        .unwrap();
    }
    let (view_a_del, targets_a_del) = writer
        .workspace_targets("ws-targets-a", &owner_a_agents)
        .unwrap();
    assert_eq!(view_a_del["agents"][0]["cells"], json!([]));
    assert_eq!(view_a_del["agents"][0]["used"], 0);
    assert_eq!(
        targets_a_del,
        BTreeMap::from([(ca2.clone(), "ws-west".to_owned())])
    );
    assert!(!view_a_del.to_string().contains("ws-east"));
    assert!(!view_a_del.to_string().contains("ws-west"));

    // Reconciliation expiry on ws-west drops owner A's remaining Cell while
    // keeping owner B's Cells on both hosts.
    ledger
        .observe("ws-west", &[(name_for(&kb2), cb2.clone())])
        .unwrap();
    let (view_a_exp, targets_a_exp) = writer
        .workspace_targets("ws-targets-a", &owner_a_agents)
        .unwrap();
    assert_eq!(view_a_exp["agents"][1]["cells"], json!([]));
    assert_eq!(view_a_exp["agents"][1]["used"], 0);
    assert!(targets_a_exp.is_empty());
    let (view_b_after, targets_b_after) = writer
        .workspace_targets("ws-targets-b", &owner_b_agents)
        .unwrap();
    assert_eq!(view_b_after["agents"], view_b["agents"]);
    assert_eq!(targets_b_after, targets_b);

    // A malformed host alias fails closed without affecting another owner.
    let (k_bad_host, c_bad_host) = (key(0x2106), cell(0x2106));
    launch(
        "ws-bad-host",
        "run",
        &k_bad_host,
        Some(&c_bad_host),
        &name_for(&k_bad_host),
        "Not A Host",
        true,
        false,
        Some(1_700_001_005.0),
    );
    assert_eq!(
        writer.workspace_targets("ws-bad-host-owner", &[agent("ws-bad-host", 1)]),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer
            .workspace_targets("ws-targets-b", &owner_b_agents)
            .unwrap()
            .1,
        targets_b
    );
}
