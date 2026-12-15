use super::*;

fn binding() -> Binding {
    Binding {
        runner: "runner".into(),
        owner: "member".into(),
        host: "private".into(),
        pins: [1; 32],
        plan: Plan {
            schedule_id: "1".repeat(32),
            cell_id: format!("c-{}", "2".repeat(32)),
            generation: 2,
            expires_at: 400,
            workload: "check".into(),
            command_sha256: identities::digest(b"true"),
            interval_seconds: 15,
            count: 2,
        },
    }
}

#[test]
fn policy_and_mutations_are_closed_named_objects() {
    let null = br#"{"version":1,"ledger_id":"aaa","approval":null}"#;
    assert!(exact::<Policy>(null).is_some());
    for bad in [
        r#"{"version":1,"ledger_id":"aaa"}"#,
        r#"{"version":1,"ledger_id":"aaa","approval":null,"approval":null}"#,
        r#"[1,"aaa",null]"#,
        r#"{"version":1,"ledger_id":"aaa","approval":null,"runner":"member"}"#,
    ] {
        assert!(exact::<Policy>(bad.as_bytes()).is_none());
    }
    let v = json!({"plan":binding().plan});
    let accepted = |v: &Value| exact::<Start>(&serde_json::to_vec(v).unwrap()).is_some();
    assert!(accepted(&v));
    for name in ["runner", "host", "command", "owner", "lease", "expires_at"] {
        let mut extra = v.clone();
        extra[name] = json!("override");
        assert!(!accepted(&extra));
    }
    assert!(!accepted(&json!([v["plan"]])));
    assert!(
        exact::<Cancel>(br#"{"schedule_id":"a","start_request_id":"b","command":"true"}"#)
            .is_none()
    );
    assert!(exact::<Cancel>(br#"["a","b"]"#).is_none());
    assert_eq!(binding().plan.command_sha256.len(), 64);
}

#[test]
fn only_explicitly_linked_offline_dedicated_runners_are_eligible() {
    let roster: Roster = serde_json::from_value(json!({
        "member":{"role":"member","kind":"user","quota":0},
        "runner":{"role":"runner","kind":"service","quota":1,"compute_owner":"member"}
    }))
    .unwrap();
    assert!(linked(&roster, "runner", "member"));
    assert!(!linked(&roster, "member", "runner"));
    for value in ["internet", "project"] {
        let mut altered = roster.clone();
        altered.get_mut("runner").unwrap().compute_network = Some(value.into());
        assert!(!linked(&altered, "runner", "member"));
    }
    let mut unlinked = roster.clone();
    unlinked.get_mut("runner").unwrap().compute_owner = None;
    assert!(!linked(&unlinked, "runner", "member"));
    let mut member = roster;
    member.get_mut("member").unwrap().role = Role::Manager;
    assert!(!linked(&member, "runner", "member"));
}

#[test]
fn exact_target_and_live_lease_are_required_for_each_check() {
    let b = binding();
    let good = json!({"id":b.plan.cell_id,"generation":2,"name":"sandbox-one","state":"running",
        "expires_at":400,"image":"ubuntu:24.04","network":"none","host":"private"});
    let matches = |v: &Value| dispatch::matches(v, &b, "sandbox-one", 100);
    assert!(matches(&good));
    assert!(!dispatch::matches(&good, &b, "sandbox-one", 400));
    for (k, v) in [
        ("host", json!("other")),
        ("name", json!("sandbox-two")),
        ("generation", json!(3)),
        ("expires_at", json!(401)),
        ("expires_at", json!(399)),
        ("network", json!("project")),
        ("id", json!("other")),
        ("image", json!("busybox")),
        ("state", json!("stopped")),
    ] {
        let mut changed = good.clone();
        changed[k] = v;
        assert!(!matches(&changed), "{k}");
    }
}

#[test]
fn output_and_unknown_or_conflicting_worker_fields_cannot_become_receipts() {
    let b = binding();
    let good = json!({"id":b.plan.cell_id,"host":"private","exit_code":7,"output":"do not store"});
    assert_eq!(dispatch::exit_code(&good, &b), Some(7));
    for (field, value) in [
        ("extra", json!(null)),
        ("error", json!("failure")),
        ("exit_code", json!(false)),
        ("exit_code", json!(256)),
        ("exit_code", json!(-1)),
        ("output", json!(null)),
        ("output", json!("x".repeat(8193))),
        ("host", json!("other")),
        ("id", json!("wrong")),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        assert_eq!(dispatch::exit_code(&bad, &b), None);
    }
}
