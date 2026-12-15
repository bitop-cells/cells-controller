use super::*;
use crate::pg::Launch;

const HOST: &str = "life-worker";
const RUNNER: &str = "life-runner";
const MEMBER: &str = "life-owner";
const LEASE: u64 = 1_900_000_000;

fn key(i: u32) -> String {
    format!("{:012x}{}", 0x50aa00 + i, "e".repeat(20))
}
fn cid(i: u32) -> String {
    format!("c-{:032x}", 0x50aa00 + i)
}

fn setup(writer: &Writer, i: u32, network: &str) {
    let mut db = writer.0.lock().unwrap();
    let name = format!("sandbox-{}", &key(i)[..12]);
    claim(
        &mut db,
        &key(i),
        RUNNER,
        8,
        "run",
        None,
        None,
        Some(Launch {
            network,
            name: &name,
        }),
    )
    .unwrap();
    db.execute(
        "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
        &[&name, &HOST, &cid(i)],
    )
    .unwrap();
    finish(
        &mut db,
        &key(i),
        Some(HOST),
        Some(&cid(i)),
        "ok",
        false,
        None,
    )
    .unwrap();
}

fn worker(t: &Binding, state: &str, generation: u64) -> Value {
    json!({"id":t.cell(), "name":t.name(), "network":"none", "image":"ubuntu:24.04",
        "state":state, "generation":generation, "expires_at":LEASE,"lifecycle":"member-v1"})
}
fn deleted(t: &Binding) -> Value {
    json!({"id":t.cell(),"state":"deleted","disk_removed":true,"unit_removed":true})
}
fn held(w: &Writer, i: u32, expected: bool) {
    let mut db = w.0.lock().unwrap();
    let row = db
        .query_one(
            "SELECT released_at IS NULL, EXISTS (SELECT 1 FROM assignments WHERE id=$1)
        FROM ownership WHERE cell_id=$1",
            &[&cid(i)],
        )
        .unwrap();
    assert_eq!(row.get::<_, bool>(0), expected);
    assert_eq!(row.get::<_, bool>(1), expected);
}

pub(crate) fn test_actions(w: &Writer, ledger: &mut crate::pg::Ledger) {
    use Action::*;
    for (i, network) in [
        "none", "internet", "project", "none", "none", "none", "none", "none",
    ]
    .iter()
    .enumerate()
    {
        setup(w, i as u32, network);
    }
    for actor in [MEMBER, "other-runner", "operator", ""] {
        assert!(w.lifecycle_target(actor, &cid(0), 1, Stop).is_none());
    }
    let find = |i: u32, g, action| w.lifecycle_target(RUNNER, &cid(i), g, action);
    for (i, g, action) in [
        (0, 0, Stop),
        (0, 2, Stop),
        (0, 1, Start),
        (0, 1, Delete),
        (1, 1, Stop),
        (2, 1, Stop),
    ] {
        assert!(find(i, g, action).is_none());
    }
    let stop = find(0, 1, Stop).unwrap();
    let sample = worker(&stop, "running", 1);
    assert_eq!(stop.lease(&sample, LEASE - 120), Some(LEASE));
    assert_eq!(stop.lease(&sample, LEASE), None);
    for (field, value) in [
        ("name", json!("sandbox-aa")),
        ("id", json!(cid(3))),
        ("lifecycle", Value::Null),
        ("error", json!("contradictory response")),
        ("error", Value::Null),
        ("image", json!("busybox")),
        ("network", json!("project")),
        ("generation", json!(2)),
        ("state", json!("stopped")),
    ] {
        let mut bad = sample.clone();
        bad[field] = value;
        assert_eq!(stop.lease(&bad, LEASE - 120), None);
    }
    assert!(
        w.lifecycle_event(&stop, &key(10), false, || Some(()))
            .is_some()
    );
    assert!(
        w.lifecycle_event(&stop, &key(10), false, || panic!("approval replay"))
            .is_none()
    );
    let begin = |b: &Binding, k| w.begin_lifecycle(b, MEMBER, &key(k), LEASE, || true);
    for invalid in [RUNNER, "operator", ""] {
        assert!(
            w.begin_lifecycle(&stop, invalid, &key(11), LEASE, || true)
                .is_none()
        );
    }
    // Rollback both claims when cancellation wins, including the partial
    // insert on a conflict with a different operation's idempotency key.
    assert!(begin(&stop, 10).is_none());
    assert!(
        w.begin_lifecycle(&stop, MEMBER, &key(11), LEASE, || false)
            .is_none()
    );
    assert!(stop.current(w));
    // A deadline can elapse after the database commit but before any wire
    // call. The old key stays spent and a new approval remains possible.
    let unsent = begin(&stop, 70).unwrap();
    w.unsent_lifecycle(unsent).unwrap();
    assert!(stop.current(w));
    assert!(begin(&stop, 70).is_none());
    assert_eq!(
        w.0.lock()
            .unwrap()
            .query_one(
                "SELECT count(*) FROM operations WHERE cell_id=$1 AND state='unconfirmed'
         AND verb IN ('member-stop-unsent','stop-unsent')",
                &[&cid(0)]
            )
            .unwrap()
            .get::<_, i64>(0),
        2
    );
    let ticket = begin(&stop, 11).unwrap();
    assert!(w.0.try_lock().is_ok());
    assert!(begin(&stop, 12).is_none());
    assert!(find(0, 1, Delete).is_none());
    assert_eq!(
        w.finish_lifecycle(ticket, Some(&worker(&stop, "stopped", 1))),
        Some(json!({"state":"stopped","generation":1}))
    );
    held(w, 0, true);
    assert!(!stop.current(w));
    assert!(begin(&stop, 11).is_none());
    let start = find(0, 1, Start).unwrap();
    let deletion = find(0, 1, Delete).unwrap();
    assert!(begin(&start, 11).is_none());
    let ticket = begin(&start, 12).unwrap();
    assert_eq!(
        w.finish_lifecycle(ticket, Some(&worker(&start, "running", 2))),
        Some(json!({"state":"running","generation":2}))
    );
    held(w, 0, true);
    assert!(begin(&deletion, 13).is_none());
    assert!(find(0, 1, Stop).is_none());
    let next = find(0, 2, Stop).unwrap();
    let ticket = begin(&next, 13).unwrap();
    assert!(
        w.finish_lifecycle(ticket, Some(&worker(&next, "stopped", 2)))
            .is_some()
    );
    let remove = find(0, 2, Delete).unwrap();
    ledger
        .0
        .query_one("SELECT pg_advisory_lock(438496305001)", &[])
        .unwrap();
    assert!(
        w.begin_lifecycle(&remove, MEMBER, &key(99), LEASE, || {
            panic!("a pre-delete inventory is still being reconciled")
        })
        .is_none()
    );
    assert!(
        ledger
            .0
            .query_one("SELECT pg_advisory_unlock(438496305001)", &[])
            .unwrap()
            .get::<_, bool>(0)
    );
    held(w, 0, true);
    let ticket = begin(&remove, 14).unwrap();
    assert_eq!(
        w.finish_lifecycle(ticket, Some(&deleted(&remove))),
        Some(json!({"state":"deleted","generation":2}))
    );
    held(w, 0, false);
    assert!(find(0, 2, Start).is_none());

    for (i, bad) in [
        (3, Some("unit_removed")),
        (4, Some("disk_removed")),
        (5, None),
    ] {
        let b = find(i, 1, Stop).unwrap();
        let ticket = begin(&b, 20 + i).unwrap();
        assert!(
            w.finish_lifecycle(ticket, Some(&worker(&b, "stopped", 1)))
                .is_some()
        );
        let d = find(i, 1, Delete).unwrap();
        let ticket = begin(&d, 30 + i).unwrap();
        let mut reply = deleted(&d);
        let reply = bad.map(|k| {
            reply[k] = json!(false);
            &reply
        });
        assert_eq!(w.finish_lifecycle(ticket, reply), None);
        held(w, i, true);
        assert!(find(i, 1, Start).is_none());
        assert!(begin(&d, 40 + i).is_none());
    }
    let b = find(6, 1, Stop).unwrap();
    let ticket = begin(&b, 50).unwrap();
    let mut shifted = worker(&b, "stopped", 1);
    shifted["expires_at"] = json!(LEASE + 1);
    assert!(w.finish_lifecycle(ticket, Some(&shifted)).is_none());
    held(w, 6, true);
    let b = find(7, 1, Stop).unwrap();
    w.0.lock()
        .unwrap()
        .execute(
            "UPDATE assignments SET host='other-worker' WHERE id=$1",
            &[&cid(7)],
        )
        .unwrap();
    assert!(begin(&b, 51).is_none());
    assert!(w.lifecycle_event(&b, &key(52), true, || Some(())).is_some());
    // Uncertain cleanup stays charged even after a complete, empty host
    // list. Ordinary inventory reconciliation still releases other Cells.
    ledger.observe(HOST, &[]).unwrap();
    let mut db = w.0.lock().unwrap();
    for i in 1..=6 {
        let row = db
            .query_one(
                "SELECT released_at IS NULL, EXISTS (SELECT 1 FROM assignments WHERE id=$1)
             FROM ownership WHERE cell_id=$1",
                &[&cid(i)],
            )
            .unwrap();
        assert_eq!(row.get::<_, bool>(0), (3..=5).contains(&i));
        assert!(!row.get::<_, bool>(1));
    }
    for (actor, verb) in [(RUNNER, "delete"), (MEMBER, "member-delete")] {
        let row=db.query_one("SELECT count(*) FILTER (WHERE state='ok'), count(*) FILTER (WHERE state='unconfirmed')
             FROM operations WHERE actor=$1 AND verb=$2",&[&actor,&verb]).unwrap();
        assert_eq!((row.get::<_, i64>(0), row.get::<_, i64>(1)), (1, 3));
    }
}
