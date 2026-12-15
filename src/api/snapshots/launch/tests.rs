use super::*;
use cells_core::snapshot::Image;

const REQUEST: &str = "11111111111111111111111111111111";

fn policy() -> Policy {
    Policy {
        version: 1,
        runner: "builder".into(),
        owner: "alice".into(),
        host: "worker".into(),
        snapshot_id: format!("s-{}", "6".repeat(32)),
    }
}

fn slot() -> Slot {
    Slot {
        snapshot_id: policy().snapshot_id,
        revision: 2,
        last_request_id: Some("5".repeat(32)),
        source: Some(Image {
            cell_id: format!("c-{}", "2".repeat(32)),
            generation: 2,
            sha256: "a".repeat(64),
            size_mib: 1024,
            created_at: 930,
            expires_at: 2730,
        }),
    }
}

fn original() -> Value {
    json!({"protocol":VERSION, "policy":policy(), "snapshot":slot(),"request_id":REQUEST,
      "cell":{"id":format!("c-{}","7".repeat(32)),"name":"sandbox-111111111111",
        "image":"ubuntu:24.04","vcpu":1,"memory_mib":512,"disk_mib":1024,
        "disk_allocated_bytes":1073741824,"network":"none","max_run_seconds":300,
        "state":"running","generation":1,"expires_at":1300,"runtime":"firecracker"}})
}

#[test]
fn a_clone_has_a_fresh_identity_lease_and_bound_receipt() {
    let verify = |v: &Value| check_receipt(v, &policy(), &slot(), REQUEST, 1000, 1010);
    let receipt = verify(&original()).unwrap();
    assert_eq!(receipt["sha256"], "a".repeat(64));
    assert!(receipt.get("host").is_none() && receipt.get("policy").is_none());
    assert!(check_receipt(&original(), &policy(), &slot(), REQUEST, 1000, 999).is_none());
    for (field, v) in [
        ("id", json!(slot().source.unwrap().cell_id)),
        ("id", json!("bogus")),
        ("name", json!("sandbox-999999999999")),
        ("generation", json!(2)),
        ("error", Value::Null),
        ("state", json!("stopped")),
        ("network", json!("internet")),
        ("expires_at", json!(1011)),
        ("expires_at", json!(1316)),
        ("vcpu", json!(2)),
        ("memory_mib", json!(1024)),
        ("image", json!("busybox")),
        ("disk_mib", json!(2048)),
        ("host", json!("other")),
        ("extra", json!(true)),
    ] {
        let mut v1 = original();
        v1["cell"][field] = v;
        assert!(verify(&v1).is_none(), "{field}");
    }
    for path in [
        "/policy/runner",
        "/policy/owner",
        "/policy/host",
        "/request_id",
        "/snapshot/source/sha256",
        "/snapshot/revision",
        "/protocol",
    ] {
        let mut changed = original();
        *changed.pointer_mut(path).unwrap() = json!("other");
        assert!(verify(&changed).is_none(), "{path}");
    }
}

#[test]
fn queue_expiry_and_ambiguous_transport_failures_are_distinct() {
    let then = Instant::now();
    let (job, _) = Job::new(&[VERSION, "launch"], false, mpsc::sync_channel(1).0, then);
    assert!(job.expired(then + Duration::from_secs(6)));
    assert_eq!(failure(job.cancelled())["not_sent"], true);
    let remote = agent_reply(1, 1, VERSION, job.cancelled())
        .unwrap()
        .unwrap_err();
    for err in [remote, missing("worker"), json!({"error":"timeout"})] {
        assert!(failure(err).get("not_sent").is_none());
    }
}

#[test]
fn unavailable_policy_or_relinked_runner_never_opens_a_worker() {
    let mut hub = crate::api::tests::isolated_hub();
    let mut accounts: Roster = serde_json::from_value(json!({
        "alice":{"role":"member","kind":"user","quota":0},
        "builder":{"role":"runner","kind":"service","quota":1,"compute_owner":"alice"}
    }))
    .unwrap();
    let denied = |hub: &Hub, r: &Roster| {
        assert_eq!(
            Route::Inspect
                .serve(hub, "builder", r, "GET", None, b"")
                .status(),
            403
        );
    };
    denied(&hub, &accounts);
    hub.snapshot = Some(policy());
    assert!(validate(&hub, &accounts).is_err());
    accounts.get_mut("builder").unwrap().compute_owner = Some("other".into());
    denied(&hub, &accounts);
    for path in [
        "/v1/compute/snapshot/",
        "/v1/compute/snapshot/provision",
        "/v1/compute/snapshot/clone",
    ] {
        assert!(Route::parse(path).is_none());
    }
}
