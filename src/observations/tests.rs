use super::*;
use crate::api::tests::isolated_hub;

const ID: &str = "c-0123456789abcdef0123456789abcdef";
const NAME: &str = "sandbox-0123456789ab";
fn cell(now: u64) -> Value {
    json!({"id": ID,"name": NAME,"state":"running","generation":2,
        "expires_at":now+200,"host":"untrusted","address":"private","request_id":"hidden"})
}

fn link(hub: &Hub, host: &str) -> mpsc::Receiver<Job> {
    let (tx, rx) = mpsc::sync_channel(1);
    hub.sessions.lock().unwrap().insert(
        host.into(),
        Session {
            #[cfg(feature = "insights")]
            stats: crate::StatsLink::Unsupported,
            tx,
            waiting: true,
            control: None,
            inventory: Inventory::default(),
            stream_epoch: Arc::new(()),
        },
    );
    rx
}

#[test]
fn sample_rejects_ambiguous_inventory_wrong_identity_and_stale_clocks() {
    let t = now().unwrap();
    let c = cell(t);
    let row = json!({"id":ID,"name":NAME,"created_at":t-1});
    let parse = |v: &Value| Sample::parse(Instant::now(), t, v);
    let inventory = json!([c]);
    let sample = parse(&inventory).unwrap();
    assert_eq!(
        sample.observation(&row, t),
        Some(json!({"state":"running","generation":2,
        "expires_at":t+200,"observed_at":t}))
    );
    for field in ["id", "name", "created_at"] {
        let mut changed = row.clone();
        changed[field] = if field == "created_at" {
            json!(t + 1)
        } else {
            json!("another")
        };
        assert!(sample.observation(&changed, t).is_none());
    }
    for time in [t - 1, t + 30, t + 201] {
        assert!(sample.observation(&row, time).is_none());
    }
    let delayed = Sample::parse(Instant::now() - MAX_AGE, t, &inventory).unwrap();
    assert!(delayed.observation(&row, t).is_none());
    for (field, bad) in [
        ("state", json!("deleting")),
        ("generation", json!(0)),
        ("generation", json!(9_007_199_254_740_992u64)),
        ("expires_at", json!(t)),
        ("expires_at", json!(LAST_SECOND + 1)),
    ] {
        let mut list = inventory.clone();
        list[0][field] = bad;
        assert!(parse(&list).unwrap().observation(&row, t).is_none());
    }
    for field in ["id", "name"] {
        let mut changed = c.clone();
        changed[field] = json!("different");
        assert!(parse(&json!([c, changed])).is_none());
    }
    assert!(parse(&json!([null])).is_none());
    assert!(parse(&json!({})).is_none());
}

#[test]
fn active_session_and_exact_host_required_even_after_lifecycle_errors() {
    let hub = isolated_hub();
    let _rx = link(&hub, "west");
    let t = now().unwrap();
    let visible = |host: &str| {
        let mut data = json!({"agents":[{"cells":[{"id":ID,"name":NAME,"created_at":t-2}]}]});
        attach(&hub, &mut data, &BTreeMap::from([(ID.into(), host.into())])).unwrap();
        data["agents"][0]["cells"][0]["observation"].clone()
    };
    let sample = || record(&hub, "west", (Instant::now(), t), &Ok(json!([cell(t)])));
    assert!(visible("west").is_null());
    sample();
    assert!(visible("east").is_null());
    assert_eq!(visible("west")["state"], "running");
    for op in ["run", "start", "create", "delete", "stop", "clone"] {
        sample();
        before(&hub, "west", &[op.into(), ID.into()]);
        assert!(visible("west").is_null());
    }
    for result in [Err(json!({"error":"busy"})), Ok(json!([{}])), Ok(json!([]))] {
        sample();
        record(&hub, "west", (Instant::now(), t), &result);
        assert!(visible("west").is_null());
    }
    sample();
    hub.sessions.lock().unwrap().remove("west");
    assert!(visible("west").is_null());
    let _new = link(&hub, "west");
    assert!(visible("west").is_null());
}

#[test]
fn cold_reads_coalesce_and_never_enqueue_on_unassigned_or_busy_workers() {
    let hub = isolated_hub();
    let rx = link(&hub, "west");
    let other = link(&hub, "east");
    let hosts = BTreeMap::from([(ID.into(), "west".into()), ("second".into(), "west".into())]);
    assert!(!refresh(&hub, &BTreeMap::new()));
    thread::scope(|scope| {
        scope.spawn(|| assert!(refresh(&hub, &hosts)));
        let job = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(job.advisory);
        assert_eq!(job.args, ["list"]);
        assert!(!refresh(&hub, &hosts));
        job.reply.send(Ok(json!([]))).unwrap();
    });
    hub.sessions
        .lock()
        .unwrap()
        .get_mut("west")
        .unwrap()
        .waiting = true;
    assert!(!refresh(&hub, &hosts));
    assert!(rx.try_recv().is_err() && other.try_recv().is_err());
}
