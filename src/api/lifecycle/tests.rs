use super::*;

#[test]
fn delayed_link_cannot_send_an_expired_confirmation() {
    assert!(may_transmit(80, 100, 190, 105));
    assert!(!may_transmit(80, 100, 190, 106));
    assert!(!may_transmit(80, 100, 103, 103));
    assert!(!may_transmit(80, 81, 190, 79));
    assert!(!may_transmit(80, 100, 190, 94));
}

fn claim(command: Command) -> Claim {
    let now = clock().unwrap();
    Claim {
        owner: "alice".into(),
        login: "b".repeat(64),
        request_id: "c".repeat(32),
        issued_at: now,
        ends_at: now + 60,
        command,
    }
}

#[test]
fn workspace_requires_both_the_linked_member_and_a_fresh_portal_proof() {
    let mut hub = crate::api::tests::isolated_hub();
    let roster: Roster = serde_json::from_value(json!({
        "alice":{"kind":"user","role":"member","quota":0},
        "bob":{"kind":"user","role":"member","quota":0},
        "build":{"kind":"service","role":"runner","quota":1,"compute_owner":"alice"},
        "admin":{"kind":"user","role":"manager","quota":1}
    }))
    .unwrap();
    let key = PortalKey::new(&[73; 32]);
    let c = claim(Command::Confirm {
        action: Action::Delete,
        approval_id: "a".repeat(32),
        cell_id: format!("c-{}", "b".repeat(32)),
        generation: 2,
    });
    let signed = key.seal_lifecycle(&c).unwrap();
    let serve = |h: &Hub, actor: &str, method: &str, wire: &[u8], id: Option<&str>| {
        Route::Workspace
            .serve(h, actor, &roster, method, id, wire)
            .status()
            .as_u16()
    };
    assert_eq!(serve(&hub, "alice", "POST", &signed, None), 403);
    hub.lifecycle.proof = Some(key);
    for actor in ["bob", "build", "admin", "operator"] {
        assert_eq!(serve(&hub, actor, "POST", &signed, None), 403);
    }
    for method in ["GET", "PUT", "DELETE", "HEAD"] {
        assert_eq!(serve(&hub, "alice", method, &signed, None), 403);
    }
    assert_eq!(
        serve(&hub, "alice", "POST", &signed, Some(&c.request_id)),
        403
    );
    for wire in [
        serde_json::to_vec(&c.command).unwrap(),
        serde_json::to_vec(&c).unwrap(),
        PortalKey::new(&[19; 32]).seal_lifecycle(&c).unwrap(),
    ] {
        assert_eq!(serve(&hub, "alice", "POST", &wire, None), 403);
    }
    let mut old = claim(Command::Offers {});
    old.issued_at -= 6;
    let stale = hub
        .lifecycle
        .proof
        .as_ref()
        .unwrap()
        .seal_lifecycle(&old)
        .unwrap();
    assert_eq!(serve(&hub, "alice", "POST", &stale, None), 403);
    // Valid only as far as this isolated hub's absent database.
    assert_eq!(serve(&hub, "alice", "POST", &signed, None), 503);
    for route in [
        "/v1/compute/lifecycle/",
        "/v1/workspace/lifecycle/delete",
        "/v1/workspace/lifecycle?host=other",
        "/v1/cells/lifecycle",
    ] {
        assert!(Route::parse(route).is_none());
    }
}

#[test]
fn duplicate_or_positional_approvals_never_select_an_action() {
    let cell = format!("c-{}", "a".repeat(32));
    let doc = json!({"cell_id":cell,"generation":1,"action":"stop","ttl_seconds":15});
    assert!(object::<Approve>(&serde_json::to_vec(&doc).unwrap()).is_some());
    let duplicate = doc.to_string().replacen('{', r#"{"action":"start","#, 1);
    assert!(object::<Approve>(duplicate.as_bytes()).is_none());
    for bad in [
        json!([cell, 1, "stop", 15]),
        json!({"action":"stop"}),
        json!({"cell_id":cell,"generation":1,"action":{"stop":null},"ttl_seconds":15}),
        json!({"cell_id":cell,"generation":1,"action":"stop","ttl_seconds":15,"host":"worker"}),
    ] {
        assert!(object::<Approve>(&serde_json::to_vec(&bad).unwrap()).is_none());
    }
    assert!(object::<Revoke>(br#"{"approval_id":"a","approval_id":"b"}"#).is_none());
    assert!(object::<Revoke>(br#"["a"]"#).is_none());
    let mut oversized = vec![b' '; 256];
    oversized.extend_from_slice(&serde_json::to_vec(&doc).unwrap());
    assert!(object::<Approve>(&oversized).is_none());
}

#[test]
fn request_replay_and_logout_are_fenced_by_login() {
    let reg = Registry::default();
    let mut first = claim(Command::Offers {});
    reg.accept(&first).unwrap();
    assert!(reg.accept(&first).is_none());
    let mut logout = claim(Command::Logout {});
    logout.request_id = "d".repeat(32);
    reg.accept(&logout).unwrap();
    assert!(!reg.active_login(&first));
    first.request_id = "e".repeat(32);
    assert!(reg.accept(&first).is_none());
    first.login = "f".repeat(64);
    assert!(reg.active_login(&first));
    reg.accept(&first).unwrap();
    let mut old = claim(Command::Offers {});
    old.issued_at -= 6;
    old.login = first.login;
    old.request_id = "1".repeat(32);
    assert!(reg.accept(&old).is_none());
}

#[test]
fn one_runner_cannot_exhaust_another_runners_issue_limit() {
    let reg = Registry::default();
    for _ in 0..8 {
        reg.issuing("alice").unwrap();
    }
    assert!(reg.issuing("alice").is_none());
    assert!(reg.issuing("bob").is_some());
}
