//! Tests for the recorded launch network. The policy itself is in pg.rs.
use super::{Launch, Writer, cell_access, claim, finish};
use serde_json::json;

#[test]
fn launch_record_follows_what_reaches_the_worker() {
    let of = |c: &[&'static str]| Launch::of(c).map(|l| (l.network, l.name));
    assert_eq!(of(&["run", "demo"]), Some(("none", "demo")));
    assert_eq!(
        of(&[
            "run",
            "sandbox-a",
            "--network",
            "internet",
            "--image",
            "ubuntu"
        ]),
        Some(("internet", "sandbox-a"))
    );
    assert_eq!(
        of(&["create", "x", "--network", "private", "--trust", "private"]),
        Some(("private", "x"))
    );
    // Core refuses duplicates, but a repeated internet request is never hidden.
    assert_eq!(
        of(&["run", "x", "--network", "internet", "--network", "none"]),
        Some(("internet", "x"))
    );
    assert_eq!(
        of(&["run", "x", "--network", "INTERNET"]),
        Some(("invalid", "x"))
    );
    // A clone keeps its snapshot's network unless a worker flag replaces it.
    assert_eq!(of(&["clone", "snap", "x"]), Some(("inherited", "x")));
    assert_eq!(
        of(&[
            "clone", "snap", "x", "--trust", "private", "--arch", "amd64"
        ]),
        Some(("inherited", "x"))
    );
    assert_eq!(
        of(&["clone", "snap", "x", "--memory", "1Gi"]),
        Some(("none", "x"))
    );
    assert_eq!(
        of(&["clone", "snap", "x", "--network", "internet"]),
        Some(("internet", "x"))
    );
    for other in [
        &["start", "c-1@1"][..],
        &["exec", "c-1@1", "true"],
        &["delete", "c-1@1"],
        &["host", "drain", "w"],
    ] {
        assert_eq!(of(other), None);
    }
}

fn launch(
    db: &mut postgres::Client,
    actor: &str,
    k: &str,
    cmd: &[&str],
    id: Option<&str>,
    ok: bool,
) {
    let record = Launch::of(cmd);
    claim(db, k, actor, 8, cmd[0], None, None, record).unwrap();
    if let (Some(id), Some(record), true) = (id, record, ok) {
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,'worker',$2)",
            &[&record.name, &id],
        )
        .unwrap();
    }
    let status = if ok { "ok" } else { "unconfirmed" };
    let host = ok.then_some("worker");
    finish(db, k, host, id.filter(|_| ok), status, false, None).unwrap();
}

fn access(db: &mut postgres::Client, actor: &str, id: &str) -> (bool, bool) {
    let a = cell_access(db, actor, id).unwrap();
    (a.owns, a.restricted)
}

fn recorded(db: &mut postgres::Client, k: &str) -> (Option<String>, Option<String>) {
    let row = db
        .query_one(
            "SELECT network,launch_name FROM operations WHERE request_id=$1",
            &[&k],
        )
        .unwrap();
    (row.get(0), row.get(1))
}

pub(super) fn test_launch_network(writer: &Writer) {
    // Distinct from every other fixture in the shared isolated ledger.
    // Leading digits differ, so each sandbox name differs too.
    let cell = |c: char| format!("c-{:08x}{}", 0x1e7c_0000 + c as u32, "0".repeat(24));
    let key = |c: char| format!("{:08x}{}", 0x1e70_0000 + c as u32, "0".repeat(24));
    let (internet, ordinary, legacy, lost, cloned) =
        (cell('b'), cell('c'), cell('d'), cell('e'), cell('f'));
    let (k1, k4) = (key('b'), key('e'));
    let (n1, n4) = (
        format!("sandbox-{}", &k1[..12]),
        format!("sandbox-{}", &k4[..12]),
    );
    let net = ["--network", "internet", "--image", "ubuntu"];
    let mut guard = writer.0.lock().unwrap();
    let db = &mut *guard;
    launch(
        db,
        "netrunner",
        &k1,
        &["run", n1.as_str(), net[0], net[1], net[2], net[3]],
        Some(&internet),
        true,
    );
    launch(
        db,
        "netrunner",
        &key('c'),
        &["run", "plain"],
        Some(&ordinary),
        true,
    );
    // A legacy launch has no recorded network.
    claim(db, &key('d'), "netrunner", 8, "run", None, None, None).unwrap();
    db.execute(
        "INSERT INTO assignments(name,host,id) VALUES ('legacy','worker',$1)",
        &[&legacy],
    )
    .unwrap();
    finish(
        db,
        &key('d'),
        Some("worker"),
        Some(&legacy),
        "ok",
        false,
        None,
    )
    .unwrap();
    // An ambiguous internet launch whose Cell appears later through reconciliation.
    launch(
        db,
        "netrunner",
        &k4,
        &["run", n4.as_str(), net[0], net[1], net[2], net[3]],
        None,
        false,
    );
    db.execute(
        "INSERT INTO assignments(name,host,id) VALUES ($1,'worker',$2)",
        &[&n4, &lost],
    )
    .unwrap();
    // An operator clone that keeps its snapshot's network.
    launch(
        db,
        "operator",
        &key('f'),
        &["clone", "snap", "copy"],
        Some(&cloned),
        true,
    );
    // A start records no launch.
    let start = key('9');
    let record = Launch::of(&["start", "x"]);
    claim(
        db,
        &start,
        "netrunner",
        8,
        "start",
        None,
        Some(&internet),
        record,
    )
    .unwrap();

    assert_eq!(access(db, "netrunner", &internet), (true, true));
    assert_eq!(access(db, "manager", &internet), (false, true));
    assert_eq!(access(db, "netrunner", &ordinary), (true, false));
    assert_eq!(access(db, "manager", &ordinary), (false, false));
    assert_eq!(access(db, "netrunner", &legacy), (true, false));
    assert_eq!(access(db, "netrunner", &lost), (false, true));
    assert_eq!(access(db, "manager", &cloned), (false, true));
    // Unknown assignment: fail closed for a start or exec.
    assert_eq!(access(db, "netrunner", &cell('a')), (false, true));
    assert_eq!(
        recorded(db, &k1),
        (Some("internet".into()), Some(n1.clone()))
    );
    assert_eq!(
        recorded(db, &key('c')),
        (Some("none".into()), Some("plain".into()))
    );
    assert_eq!(
        recorded(db, &key('f')),
        (Some("inherited".into()), Some("copy".into()))
    );
    assert_eq!(recorded(db, &start), (None, None));
    assert_eq!(recorded(db, &key('d')), (None, None));
    // The record never changes after intent, including from a direct write.
    for sql in [
        "UPDATE operations SET network='none' WHERE request_id=$1",
        "UPDATE operations SET network=NULL WHERE request_id=$1",
        "UPDATE operations SET launch_name='other' WHERE request_id=$1",
    ] {
        assert!(db.execute(sql, &[&k1]).is_err());
    }
    // A deletion releases ownership but leaves the provenance.
    db.execute(
        "UPDATE ownership SET released_at=now() WHERE cell_id=$1",
        &[&ordinary],
    )
    .unwrap();
    assert_eq!(access(db, "netrunner", &ordinary), (false, false));
    drop(guard);

    // A file transfer reaches an internet guest only with current approval.
    let reference = format!("{internet}@1");
    let get = ["get", reference.as_str(), "report.txt", "0"];
    let denied = writer.transfer("netrunner", &key('7'), &get, false, |_, _| panic!());
    assert_eq!(denied.unwrap(), None);
    let sent = writer
        .transfer("netrunner", &key('7'), &get, true, |host, _| {
            assert_eq!(host, "worker");
            Ok(json!({"id":internet}))
        })
        .unwrap()
        .unwrap();
    assert_eq!(sent["id"], internet.as_str());
    // The operator still needs the approval flag, which the API always sets for it.
    let operator = writer.transfer("operator", &key('6'), &get, false, |_, _| panic!());
    assert_eq!(operator.unwrap(), None);
    let reference = format!("{legacy}@1");
    let get = ["get", reference.as_str(), "report.txt", "0"];
    let plain = writer.transfer("netrunner", &key('5'), &get, false, |_, _| {
        Ok(json!({"id":legacy}))
    });
    assert!(plain.unwrap().is_some());
}
