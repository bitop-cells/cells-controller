use super::*;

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
fn no_raw_member_credential_browser_payload_or_alternate_route_grants_authority() {
    let mut hub = crate::api::tests::isolated_hub();
    let roster: Roster = serde_json::from_value(json!({
      "alice":{"kind":"user","role":"member","quota":0},
      "bob":{"kind":"user","role":"member","quota":0},
      "build":{"kind":"service","role":"runner","quota":1,"compute_owner":"alice"},
      "admin":{"kind":"user","role":"manager","quota":1}
    }))
    .unwrap();
    let key = PortalKey::new(&[12; 32]);
    let c = claim(Command::Offers {});
    let wire = key.seal(&c).unwrap();
    let serve = |hub: &Hub, who: &str, data: &[u8], id: Option<&str>| {
        Route::Workspace
            .serve(hub, who, &roster, "POST", id, data)
            .status()
            .as_u16()
    };
    assert_eq!(serve(&hub, "alice", &wire, None), 403);
    hub.member_access.proof = Some(key);
    for actor in ["admin", "build", "bob", "operator"] {
        assert_eq!(serve(&hub, actor, &wire, None), 403)
    }
    assert_eq!(
        serve(&hub, "alice", &serde_json::to_vec(&c).unwrap(), None),
        403
    );
    assert_eq!(serve(&hub, "alice", &wire, Some(&c.request_id)), 403);
    assert_eq!(serve(&hub, "alice", &wire, None), 503); // correct proof, no writer
    for url in [
        "/v1/workspace/access/",
        "/v1/workspace/access/open",
        "/v1/cells/access",
        "/v1/compute/access/files",
    ] {
        assert!(Route::parse(url).is_none());
    }
}

#[test]
fn shares_accept_only_explicit_bounded_modes() {
    let id = format!("c-{}", "a".repeat(32));
    let doc = json!({"cell_id":id,"generation":1,"access":"terminal","ttl_seconds":120});
    assert!(Share::parse(doc.to_string().as_bytes()).is_some());
    let mut files = doc.clone();
    files["access"] = json!("files");
    files["ttl_seconds"] = json!(15);
    assert!(Share::parse(files.to_string().as_bytes()).is_some());
    for (name, value) in [
        ("owner", json!("bob")),
        ("host", json!("worker")),
        ("access", json!("shell")),
        ("cell_id", json!("bad")),
        ("access", json!(["terminal"])),
        ("access", json!({"terminal":null})),
        ("generation", json!(0)),
        ("generation", json!(MAX + 1)),
        ("ttl_seconds", json!(14)),
        ("ttl_seconds", json!(121)),
    ] {
        let mut bad = doc.clone();
        bad[name] = value;
        assert!(Share::parse(bad.to_string().as_bytes()).is_none());
    }
    assert!(Share::parse(format!(r#"["{id}",1,"terminal",30]"#).as_bytes()).is_none());
    assert!(Share::parse(format!(r#"{{"cell_id":"{id}","generation":1,"access":"files","access":"terminal","ttl_seconds":30}}"#).as_bytes()).is_none());
}

#[test]
fn replay_and_signout_are_checked_under_the_same_lock() {
    let reg = Registry::default();
    let mut c = claim(Command::Offers {});
    assert!(reg.accept(&c).is_some());
    assert!(reg.accept(&c).is_none());
    let mut quit = claim(Command::Logout {});
    quit.request_id = "d".repeat(32);
    assert!(reg.accept(&quit).is_some());
    c.request_id = "e".repeat(32);
    assert!(reg.accept(&c).is_none());
    c.login = "a".repeat(64);
    assert!(reg.accept(&c).is_some());
    for _ in 0..8 {
        assert!(reg.allow_share("runner"))
    }
    assert!(!reg.allow_share("runner"));
    assert!(reg.allow_share("separate"));
}
