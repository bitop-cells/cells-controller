use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
const DISK: &str = "v-44444444444444444444444444444444";
const CID: &str = "c-55555555555555555555555555555555";

fn policy() -> Policy {
    Policy {
        version: 1,
        runner: "build".into(),
        owner: "alice".into(),
        host: "worker".into(),
        volume_id: DISK.into(),
    }
}

fn roster() -> Roster {
    serde_json::from_value(json!({
        "alice":{"role":"member","kind":"user","quota":0},
        "other":{"role":"member","kind":"user","quota":0},
        "build":{"role":"runner","kind":"service","quota":2,"compute_owner":"alice"},
        "admin":{"role":"manager","kind":"user","quota":1}
    }))
    .unwrap()
}

#[test]
fn operator_file_is_optional_and_must_be_private() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(load(dir.path()).unwrap(), None);
    let path = dir.path().join("volume.json");
    fs::write(&path, serde_json::to_vec(&policy()).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(load(dir.path()).unwrap(), Some(policy()));
    let alias = dir.path().join("alias");
    fs::hard_link(&path, &alias).unwrap();
    assert!(load(dir.path()).is_err());
    fs::remove_file(&alias).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(load(dir.path()).is_err());
    fs::rename(&path, &alias).unwrap();
    symlink(&alias, &path).unwrap();
    assert!(load(dir.path()).is_err());
}

#[test]
fn dedicated_runner_is_the_only_caller_even_when_the_member_is_known() {
    let p = policy();
    let mut roster = roster();
    assert!(linked(&p, &roster));
    let mut hub = crate::api::tests::isolated_hub();
    assert!(validate(&hub, &roster).is_ok());
    hub.volume = Some(p.clone());
    assert!(validate(&hub, &roster).is_err()); // no ledger or enrolled host
    for actor in ["alice", "other", "admin", "operator", "foreign"] {
        assert_eq!(
            Route::Inspect
                .serve(&hub, actor, &roster, "GET", None, b"")
                .status(),
            403
        );
        assert_eq!(
            Route::Change(Action::Attach)
                .serve(&hub, actor, &roster, "POST", None, b"")
                .status(),
            403
        );
    }
    roster.get_mut("build").unwrap().compute_owner = Some("other".into());
    assert!(!linked(&p, &roster));
    assert_eq!(
        Route::Inspect
            .serve(&hub, "build", &roster, "GET", None, b"")
            .status(),
        403
    );
    for path in [
        "/v1/compute/volume/",
        "/v1/compute/volume/format",
        "/v1/compute/volume/attach/x",
        "/v1/compute/volumes",
    ] {
        assert!(Route::parse(path).is_none());
    }
}

#[test]
fn no_out_of_scope_worker_reply_can_authorize_a_volume() {
    let mut p = policy();
    let correct = json!({"protocol":VERSION,"policy":p,"volume":{
        "volume_id":DISK,"revision":1,"size_mib":64,"clean":true,"attached_to":null,"last_request_id":null}});
    assert!(report(&correct, &p).is_some());
    for (k, value) in [
        ("protocol", json!("volume-v2")),
        ("error", json!("stale")),
        ("host", json!("other")),
        ("volume", json!(null)),
        ("path", json!("/work/volume")),
    ] {
        let mut bad = correct.clone();
        bad[k] = value;
        assert!(report(&bad, &p).is_none());
    }
    p.owner = "other".into();
    assert!(report(&correct, &p).is_none());
    let c = Change {
        volume_id: DISK.into(),
        revision: 1,
        cell_id: CID.into(),
        generation: 3,
        expires_at: 180,
    };
    let status = json!({"id":CID,"state":"stopped","name":"sandbox","image":"ubuntu:24.04",
        "generation":3,"expires_at":180,"network":"none"});
    assert!(stopped(&status, &c, "sandbox", "worker", 179));
    assert!(!stopped(&status, &c, "sandbox", "worker", 180));
    for (k, v) in [
        ("generation", json!(4)),
        ("expires_at", json!(181)),
        ("name", json!("other")),
        ("state", json!("running")),
        ("network", json!("project")),
        ("arch", json!("amd64")),
        ("trust", json!("public")),
        ("image", json!("busybox")),
        ("error", Value::Null),
        ("host", json!("other")),
        ("id", Value::Null),
    ] {
        let mut bad = status.clone();
        bad[k] = v;
        assert!(!stopped(&bad, &c, "sandbox", "worker", 179));
    }
}
