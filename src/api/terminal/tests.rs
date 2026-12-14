use super::*;

const OPEN: &str = "1234567890abcdef1234567890abcdef";
const NEXT: &str = "aa34567890abcdef1234567890abcdef";
const CELL: &str = "c-abcdef1234567890abcdef1234567890";

fn parse(body: &str, key: &str) -> Option<Request> {
    Request::parse(
        format!(r#"{{"generation":1,"terminal_id":"{OPEN}",{body}}}"#).as_bytes(),
        key,
    )
}

#[test]
fn strict_shapes_and_scoped_keys() {
    let open = parse(r#""action":"open","rows":2,"cols":400"#, OPEN).unwrap();
    let cmd = open.command("runner", "member", CELL);
    assert_eq!(&cmd[..3], &["tty", &format!("{CELL}@1"), "agent-open"]);
    assert_eq!(&cmd[4..], &["2", "400"]);
    assert!(valid_hex(&cmd[3]));
    for alt in [
        open.command("b", "member", CELL),
        open.command("runner", "other", CELL),
        open.command("runner", "member", "different"),
    ] {
        assert_ne!(alt[3], cmd[3]);
    }
    assert_ne!(cmd[3], OPEN);
    let path = format!("/v1/cells/{CELL}/terminal");
    assert_eq!(target(&path), Some(CELL));
    for bad in [
        format!("{path}/"),
        format!("{path}/more"),
        path.replace("c-", "c-/"),
        path.replace("c-", "C-"),
        path.replace("terminal", "tty"),
    ] {
        assert!(target(&bad).is_none());
    }
    for invalid in [
        r#""action":"open","rows":1,"cols":80"#,
        r#""action":"open","rows":201,"cols":80"#,
        r#""action":"open","rows":20,"cols":9"#,
        r#""action":"open","rows":20,"cols":401"#,
        r#""action":"open","rows":20,"cols":80,"host":"worker""#,
        r#""action":"open","rows":20,"cols":80,"generation":2"#,
        r#""action":"open","rows":20,"cols":80,"cols":80"#,
        r#""action":"read","cursor":0,"action":"read""#,
        r#""action":"input","sequence":0,"data":"AQ==""#,
        r#""action":"input","sequence":1,"data":"AQ""#,
        r#""action":"input","sequence":1,"data":"AB==""#,
        r#""action":"input","sequence":1,"data":"""#,
        r#""action":"read","cursor":9007199254740992"#,
        r#""action":"close","sequence":true"#,
        r#""action":"close","sequence":1,"rows":null"#,
        r#""action":"resize","sequence":1,"rows":20,"cols":0"#,
        r#""action":"io","data":"""#,
    ] {
        assert!(
            parse(invalid, OPEN).is_none() && parse(invalid, NEXT).is_none(),
            "{invalid}"
        );
    }
    assert!(parse(r#""action":"open","rows":2,"cols":400"#, NEXT).is_none());
    assert!(parse(r#""action":"read","cursor":0"#, OPEN).is_none());
    for (action, op, n) in [
        (
            r#""action":"input","sequence":1,"data":"YQ==""#,
            "agent-input",
            6,
        ),
        (
            r#""action":"resize","sequence":1,"rows":30,"cols":91"#,
            "agent-resize",
            7,
        ),
        (r#""action":"close","sequence":1"#, "agent-close", 5),
    ] {
        let act = parse(action, NEXT).unwrap();
        let args = act.command("runner", "member", CELL);
        assert_eq!(args.len(), n);
        assert_eq!(args[2], op);
        assert_eq!(args[3], cmd[3]);
        for answer in [
            json!({"id":"else","sequence":1}),
            json!({"id":CELL,"sequence":2}),
            json!({"id":CELL,"sequence":1,"data":""}),
        ] {
            assert!(act.validated(CELL, answer).is_none());
        }
        assert!(
            act.validated(CELL, json!({"id":CELL,"sequence":1}))
                .is_some()
        );
    }
    assert!(
        open.validated(CELL, json!({"id":CELL,"sequence":1}))
            .is_none()
    );
    for bytes in [INPUT, INPUT + 1] {
        let data = STANDARD.encode(vec![0; bytes]);
        assert_eq!(
            parse(
                &format!(r#""action":"input","sequence":1,"data":"{data}""#),
                NEXT
            )
            .is_some(),
            bytes == INPUT
        );
    }
}

#[test]
fn exact_lease_and_output_bounds() {
    let status = json!({"id":CELL,"name":"sandbox-x","image":"ubuntu:24.04","generation":8,"network":"project","state":"running","expires_at":120});
    let current = |v: &Value| lease(v, &format!("{CELL}@8"), "sandbox-x", "project", 100);
    assert_eq!(current(&status), Some(120));
    for (key, change) in [
        ("id", json!("else")),
        ("name", json!("other")),
        ("image", json!("busybox")),
        ("generation", json!(9)),
        ("network", json!("internet")),
        ("state", json!("stopped")),
        ("expires_at", json!(100)),
        ("expires_at", json!(3706)),
    ] {
        let mut v = status.clone();
        v[key] = change;
        assert_eq!(current(&v), None);
    }
    let read = parse(r#""action":"read","cursor":79"#, NEXT).unwrap();
    let good =
        json!({"id":CELL,"sequence":2,"cursor":79,"next_cursor":82,"data":"YWJj","done":false});
    assert!(read.validated(CELL, good.clone()).is_some());
    for (key, change) in [
        ("id", json!("else")),
        ("data", json!("!!")),
        ("sequence", json!(MAX + 1)),
        ("cursor", json!(80)),
        ("next_cursor", json!(83)),
        ("done", json!(true)),
        ("extra", json!("field")),
    ] {
        let mut v = good.clone();
        v[key] = change;
        assert!(read.validated(CELL, v).is_none());
    }
    for len in [0, OUTPUT, OUTPUT + 1] {
        let frame = json!({"id":CELL,"sequence":2,"cursor":79,"next_cursor":79+len,"data":STANDARD.encode(vec![1;len]),"done":len==0});
        assert_eq!(read.validated(CELL, frame).is_some(), len <= OUTPUT);
    }
}

#[test]
fn terminal_budget_is_per_runner_and_sliding() {
    let mut budget = Budget::default();
    let t = Instant::now();
    for n in 0..PER_SECOND {
        assert!(budget.allow("one", t + Duration::from_millis(n as u64)));
    }
    assert!(!budget.allow("one", t + Duration::from_millis(999)));
    assert!(budget.allow("peer", t + Duration::from_millis(999)));
    assert!(budget.allow("one", t + Duration::from_secs(1)));
    assert!(!budget.allow("one", t + Duration::from_secs(1)));
    assert!(budget.allow("one", t + Duration::from_millis(1001)));
}
