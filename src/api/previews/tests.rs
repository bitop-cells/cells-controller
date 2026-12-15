use super::*;

#[test]
fn grant_accepts_only_the_fixed_service_and_explicit_short_lifetime() {
    let id = "a".repeat(32);
    let ok = json!({"cell_id":format!("c-{id}"),"port":3001,"generation":1,"ttl_seconds":30});
    let parse = |v: Value| Share::parse(&serde_json::to_vec(&v).unwrap()).is_some();
    assert!(parse(ok.clone()));
    for (key, value) in [
        ("generation", json!(0)),
        ("generation", json!(1_u64 << 53)),
        ("generation", json!("1")),
        ("port", json!(80)),
        ("port", json!(3128)),
        ("port", json!(65536)),
        ("ttl_seconds", json!(4)),
        ("ttl_seconds", json!(61)),
        ("owner", json!("alice")),
        ("url", json!("https://example.invalid")),
        ("cell_id", json!(id)),
    ] {
        let mut bad = ok.clone();
        bad[key] = value;
        assert!(!parse(bad), "{key}");
    }
    assert!(!parse(json!([format!("c-{id}"), 1, 3001, 30])));
    assert_eq!(
        Selection::parse(json!({"preview_id":id}).to_string().as_bytes()),
        Some(id.clone())
    );
    for s in [
        format!(r#"{{"preview_id":"{id}","preview_id":"{id}"}}"#),
        format!(r#"["{id}"]"#),
        format!(r#"{{"preview_id":"{id}","agent":"foreign"}}"#),
        id,
    ] {
        assert_eq!(Selection::parse(s.as_bytes()), None);
    }
}
#[test]
fn time_bounds_survive_clock_changes_and_withdrawal() {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(5);
    let p = Permit {
        issued: 120,
        expires: 125,
        epoch: Arc::new(()),
        deadline,
        cancelled: AtomicBool::new(false),
    };
    assert!(p.active(124, start));
    assert!(!p.active(119, start));
    assert!(!p.active(125, start));
    assert!(!p.active(120, deadline));
    p.cancelled.store(true, Ordering::Release);
    assert!(!p.active(120, start));
}
#[test]
fn rate_per_runner_recovers_after_the_interval() {
    let reg = Registry::default();
    let now = Instant::now();
    for _ in 0..8 {
        assert!(reg.allow("alpha", now));
    }
    assert!(!reg.allow("alpha", now));
    assert!(reg.allow("beta", now));
    assert!(reg.allow("alpha", now + Duration::from_secs(10)));
}

#[test]
fn a_preview_can_only_use_the_idle_link_that_issued_it() {
    let hub = crate::api::tests::isolated_hub();
    let (tx, rx) = mpsc::sync_channel(1);
    let epoch = Arc::new(());
    let start = clock().unwrap();
    let permit = Permit {
        issued: start,
        expires: start + 30,
        epoch: epoch.clone(),
        deadline: Instant::now() + Duration::from_secs(30),
        cancelled: AtomicBool::new(false),
    };
    hub.sessions.lock().unwrap().insert(
        "worker".into(),
        Session {
            #[cfg(feature = "insights")]
            stats: crate::StatsLink::Unsupported,
            tx,
            waiting: false,
            inventory: Default::default(),
            control: None,
            stream_epoch: epoch.clone(),
        },
    );
    let request = || send_with(&hub, "worker", &epoch, &["app-preview"], advisory);
    assert!(permit.current(&hub, "worker"));
    assert!(request().is_none());
    // The queue can still accept lifecycle work while another job is active.
    let stop = Job::new(&["stop"], false, mpsc::sync_channel(1).0, Instant::now()).0;
    hub.sessions
        .lock()
        .unwrap()
        .get_mut("worker")
        .unwrap()
        .submit(stop)
        .unwrap();
    assert_eq!(rx.try_recv().unwrap().args, ["stop"]);
    hub.sessions
        .lock()
        .unwrap()
        .get_mut("worker")
        .unwrap()
        .waiting = true;
    thread::scope(|threads| {
        let pending = threads.spawn(request);
        let job = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(job.advisory);
        assert_eq!(job.read_timeout, LINK_READ);
        assert!(job.expired(Instant::now() + Duration::from_millis(500)));
        assert!(request().is_none());
        // Simulate a control-link replacement before the old receiver replies.
        let mut sessions = hub.sessions.lock().unwrap();
        let replacement = sessions.get_mut("worker").unwrap();
        replacement.stream_epoch = Arc::new(());
        replacement.waiting = true;
        drop(sessions);
        job.reply.send(Ok(json!({"html":"T0s="}))).unwrap();
        assert!(pending.join().unwrap().is_none());
    });
    assert!(!permit.current(&hub, "worker"));
    assert!(request().is_none());
    assert!(rx.try_recv().is_err());
}
