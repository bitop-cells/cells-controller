//! A dedicated service runner's own recorded sandboxes. One read-only snapshot:
//! no worker call, no ledger row and no host or address in the result. This is
//! a list of current assignments, not their status.
use super::{Writer, cell_id, id, tasks::Error};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// The largest runner quota. More live rows than this is never a valid ledger.
pub const LIMIT: usize = 8;

/// The launch name is derived from its idempotency key, never chosen later.
fn name_for(key: &str) -> String {
    format!("sandbox-{}", &key[..12])
}

// Every join is an equality on the same Cell, host and original key, so a
// later reservation of the name, a reassigned ID or a released ownership
// cannot be attributed to this actor.
const OWNED: &str = "SELECT a.id,a.name,p.request_id FROM ownership o
    JOIN operations p ON p.request_id=o.request_id AND p.actor=o.actor
        AND p.verb IN ('create','run') AND p.state='ok'
        AND p.cell_id=o.cell_id AND p.host=o.host
    JOIN assignments a ON a.id=o.cell_id AND a.host=o.host
    WHERE o.actor=$1 AND o.released_at IS NULL AND o.cell_id IS NOT NULL
        AND a.name='sandbox-' || left(p.request_id,12)
    ORDER BY a.id COLLATE \"C\" LIMIT $2";

impl Writer {
    /// The caller has already established a dedicated service runner. The
    /// result is complete or the call fails.
    pub fn sandboxes(&self, actor: &str) -> Result<Value, Error> {
        self.1.snapshot(|tx| {
            let rows = tx.query(OWNED, &[&actor, &(LIMIT as i64 + 1)])?;
            if rows.len() > LIMIT {
                return Err(Error::Unavailable);
            }
            let (mut ids, mut names) = (BTreeSet::new(), BTreeSet::new());
            let mut cells = Vec::with_capacity(rows.len());
            for row in &rows {
                let (cell, name, key): (String, String, String) =
                    (row.get(0), row.get(1), row.get(2));
                if !cell_id(&cell)
                    || !id(&key)
                    || name != name_for(&key)
                    || !ids.insert(cell.clone())
                    || !names.insert(name.clone())
                {
                    return Err(Error::Unavailable);
                }
                cells.push(json!({"id":cell,"name":name,"request_id":key}));
            }
            Ok(json!({ "cells": cells }))
        })
    }
}

#[cfg(test)]
pub(super) fn test_sandboxes(writer: &Writer, mut ledger: super::Ledger) {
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
        claim(&mut db, key, actor, 16, "run", None, None).unwrap();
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
        .map(|mut db| claim(&mut db, &key('8', '4'), "sandboxer", 8, "run", None, None))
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
