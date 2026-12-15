use super::*;
use crate::api::tests::isolated_hub;

fn assignment(now: u64) -> History {
    History {
        agent: "build".into(),
        cell_id: format!("c-{}", "a".repeat(32)),
        name: "sandbox-4a1bfac84431".into(),
        host: "west".into(),
        launch_key: "4a1bfac84431".to_owned() + &"b".repeat(20),
        created_at: now - 7,
        observed_at: now,
        running: Some(1),
        events: vec![],
        truncated: false,
    }
}
fn reading(h: &History) -> Value {
    json!({"id":h.cell_id,"name":h.name,"generation":1,"state":"running","expires_at":h.observed_at+200,"cpu_usage_ns":0,"host_memory_bytes":1024,"host_tasks":7,"site":"internal-only","network":"none","private_address":"must stay hidden"})
}
fn link(hub: &Hub) -> mpsc::Receiver<Job> {
    let (tx, rx) = mpsc::sync_channel(1);
    hub.sessions.lock().unwrap().insert(
        "west".into(),
        Session {
            stats: crate::StatsLink::Ready,
            tx,
            waiting: true,
            inventory: Default::default(),
            stream_epoch: Arc::new(()),
            control: None,
        },
    );
    rx
}
#[test]
fn readings_reject_invalid_counter_identity_state_or_time() {
    let now = clock().unwrap();
    let h = assignment(now);
    let mut s = Sample {
        started: Instant::now(),
        at: now,
        epoch: Arc::new(()),
        raw: reading(&h),
    };
    let expected = json!({"generation":1,"observed_at":now,"expires_at":now+200,"cpu_usage_ns":0,"host_memory_bytes":1024,"host_tasks":7});
    assert_eq!(counters(&s, &h, now), Some(expected));
    for (field, value) in [
        ("id", json!(format!("c-{}", "d".repeat(32)))),
        ("name", json!("other")),
        ("state", json!("stopped")),
        ("generation", json!(2)),
        ("expires_at", json!(now)),
        ("expires_at", json!(now + 86406)),
        ("host_tasks", json!(MAX_COUNTER + 1)),
        ("host_memory_bytes", json!(-1)),
        ("cpu_usage_ns", json!(0.5)),
        ("cpu_usage_ns", json!("1")),
        ("host_tasks", Value::Null),
    ] {
        s.raw = reading(&h);
        s.raw[field] = value;
        assert!(counters(&s, &h, now).is_none(), "{field}");
    }
    s.raw = reading(&h);
    for key in [
        "host_tasks",
        "cpu_usage_ns",
        "host_memory_bytes",
        "expires_at",
    ] {
        let v = s.raw.as_object_mut().unwrap().remove(key).unwrap();
        assert!(counters(&s, &h, now).is_none());
        s.raw[key] = v;
    }
    for local in [now - 5, now - 1, now, now + 1, now + 5] {
        assert!(counters(&s, &h, local).is_some());
    }
    assert!(counters(&s, &h, now - 6).is_none());
    assert!(counters(&s, &h, now + 6).is_none());
    s.started = Instant::now() - Duration::from_secs(3);
    assert!(counters(&s, &h, now).is_none());
}

#[test]
fn a_sample_never_consumes_the_lifecycle_queue_position() {
    for dequeue_first in [true, false] {
        let hub = isolated_hub();
        let rx = link(&hub);
        let h = assignment(clock().unwrap());
        thread::scope(|threads| {
            let sampling = threads.spawn(|| probe(&hub, &h));
            let start = Instant::now();
            let sample = loop {
                let mut sessions = hub.sessions.lock().unwrap();
                let session = sessions.get_mut("west").unwrap();
                if matches!(session.stats, crate::StatsLink::Sampling(_)) {
                    let job = |cmd, advisory| {
                        Job::new(&[cmd], advisory, mpsc::sync_channel(1).0, Instant::now()).0
                    };
                    let early = dequeue_first.then(|| rx.try_recv().unwrap());
                    assert!(session.submit(job("list", true)).is_err());
                    session.submit(job("stop", false)).unwrap();
                    assert!(session.submit(job("delete", false)).is_err());
                    break early.unwrap_or_else(|| session.prepare_wait(&rx).unwrap());
                }
                drop(sessions);
                assert!(start.elapsed() < Duration::from_secs(1));
                thread::yield_now();
            };
            assert_eq!(sample.args[0], "stats");
            assert!(sample.advisory);
            let mut sessions = hub.sessions.lock().unwrap();
            let session = sessions.get_mut("west").unwrap();
            let stop = session.prepare_wait(&rx).unwrap();
            assert_eq!(stop.args, ["stop"]);
            assert!(!session.waiting);
            assert!(session.prepare_wait(&rx).is_none() && session.waiting);
            assert!(matches!(session.stats, crate::StatsLink::Ready));
            drop(sessions);
            sample.reply.send(Ok(reading(&h))).unwrap();
            assert!(sampling.join().unwrap().is_some());
        });
    }
}

#[test]
fn idle_only_probe_rechecks_the_exact_assignment_and_authenticated_worker() {
    let hub = isolated_hub();
    let h = assignment(clock().unwrap());
    assert!(probe(&hub, &h).is_none());
    let rx = link(&hub);
    let bound = |supported| {
        hub.sessions.lock().unwrap().get_mut("west").unwrap().stats = if supported {
            crate::StatsLink::Ready
        } else {
            crate::StatsLink::Unsupported
        };
    };
    bound(false);
    assert!(probe(&hub, &h).is_none());
    assert!(rx.try_recv().is_err());
    bound(true);
    let mut stopped = h.clone();
    stopped.running = None;
    assert!(probe(&hub, &stopped).is_none());
    let sample = thread::scope(|threads| {
        let sampling = threads.spawn(|| probe(&hub, &h));
        let job = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(job.advisory);
        assert_eq!(
            job.args,
            ["stats", &format!("{}@1", h.cell_id), "bounded-v1"]
        );
        assert_eq!(job.read_timeout, LINK_READ);
        assert!(probe(&hub, &h).is_none());
        job.reply.send(Ok(reading(&h))).unwrap();
        sampling.join().unwrap().unwrap()
    });
    let mut last = h.clone();
    last.observed_at = sample.at;
    let read = |target: &History| project(&hub, "user", &h, target, Some(&sample));
    let out = read(&last).unwrap();
    assert_eq!(out["metrics"]["host_tasks"], 7);
    assert_eq!(out["metrics"]["cpu_usage_ns"], 0);
    for hidden in [
        "host\":",
        "west",
        "site",
        "private_address",
        "network",
        "internal-only",
        &h.launch_key,
    ] {
        assert!(!out.to_string().contains(hidden));
    }
    for field in ["agent", "host", "name", "creation", "key", "id"] {
        let mut other = last.clone();
        match field {
            "agent" => other.agent.push('x'),
            "host" => other.host.push('x'),
            "name" => other.name.push('x'),
            "creation" => other.created_at += 1,
            "key" => other.launch_key.push('x'),
            _ => other.cell_id.push('x'),
        };
        assert!(read(&other).is_none(), "{field}");
    }
    let mut restarted = last.clone();
    restarted.running = Some(2);
    assert!(read(&restarted).unwrap()["metrics"].is_null());
    {
        let mut sessions = hub.sessions.lock().unwrap();
        assert!(
            sessions
                .get_mut("west")
                .unwrap()
                .prepare_wait(&rx)
                .is_none()
        );
    }
    assert!(
        probe(&hub, &h).is_none(),
        "the throttle survives ordinary list reads"
    );
    assert!(rx.try_recv().is_err());
    observations::before(&hub, "west", &["stop".into()]);
    assert!(read(&last).unwrap()["metrics"].is_null());
    let _new = link(&hub);
    assert!(read(&last).unwrap()["metrics"].is_null());
    hub.sessions.lock().unwrap().clear();
    assert!(read(&last).unwrap()["metrics"].is_null());
}
