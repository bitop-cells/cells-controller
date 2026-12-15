use super::*;
use crate::api::tests::isolated_hub;
use cells_core::project::{
    Member, Project,
    network::{Endpoint, Rule},
};

fn grant() -> StreamTarget {
    let members = ["api", "web", "db"]
        .iter()
        .enumerate()
        .map(|(i, n)| Member {
            name: n.to_string(),
            cell_id: format!("c-{:032x}", i + 1),
        })
        .collect::<Vec<_>>();
    let endpoints = members
        .iter()
        .map(|m| Endpoint {
            host: "west".into(),
            cell_id: m.cell_id.clone(),
            generation: 2,
            expires_at: 500,
        })
        .collect();
    let rules = [
        ("api", "db", 5432),
        ("api", "web", 8080),
        ("web", "api", 9000),
    ]
    .into_iter()
    .map(|(a, b, port)| Rule {
        from: a.into(),
        to: b.into(),
        port,
    })
    .collect();
    let policy = Policy {
        owner: "alice".into(),
        runner: "tester".into(),
        issued_at: 100,
        expires_at: 200,
        project: Project {
            name: "app".into(),
            revision: 2,
            members,
        },
        endpoints,
        rules,
    };
    assert!(policy.valid());
    StreamTarget {
        key: "b".repeat(32),
        policy,
        confirmed: true,
        current: true,
    }
}

fn row(t: &StreamTarget, counts: Value) -> Value {
    let digest: String = Sha256::digest(serde_json::to_string(&t.policy).unwrap())
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    json!({"key":t.key, "digest":digest,"counts":counts})
}

#[test]
fn strict_worker_batch_and_private_projection() {
    let t = grant();
    let wanted = BTreeMap::from([(t.key.as_str(), &t.policy)]);
    let good = row(&t, json!([6, 4, 6]));
    let batch = |v| parse(v, &wanted);
    assert_eq!(batch(json!({"streams":[good]})).unwrap()[&t.key], [6, 4, 6]);
    assert!(batch(json!({"streams":[]})).unwrap().is_empty());
    for bad in [
        json!([11, 0, 0]),
        json!([6, 5, 0]),
        json!([7, 3, 7]),
        json!([0, 0]),
        json!([-1, 0, 0]),
        json!([null, 0, 0]),
        json!([0, 0, 0, 0]),
    ] {
        assert!(batch(json!({"streams":[row(&t,bad)]})).is_none());
    }
    for bad in [
        json!({"streams":[good,good]}),
        json!({"streams":[good],"extra":1}),
        json!({"streams":[[good["key"],good["digest"],good["counts"]]]}),
        json!({"streams":[{"key":t.key,"digest":good["digest"],"counts":[0,0,0],"host":"west"}]}),
        json!({"streams":[{"key":t.key,"digest":"bad","counts":[0,0,0]}]}),
        json!({"streams":[{"key":"other","digest":good["digest"],"counts":[0,0,0]}]}),
    ] {
        assert!(batch(bad).is_none())
    }
    let projected = project(&t.policy, Some(&[3, 0, 1]));
    assert_eq!(
        projected,
        json!({"name":"app","revision":2,"expires_at":200,"rules":[
          {"from":"api","to":"db","port":5432,"open":3},
          {"from":"api","to":"web","port":8080,"open":0},
          {"from":"web","to":"api","port":9000,"open":1}
        ]})
    );
    assert!(
        project(&t.policy, None)["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r.get("open") == Some(&Value::Null))
    );
}

fn link(hub: &Hub) -> mpsc::Receiver<Job> {
    let (tx, rx) = mpsc::sync_channel(1);
    hub.sessions.lock().unwrap().insert(
        "west".into(),
        Session {
            #[cfg(feature = "insights")]
            stats: crate::StatsLink::Unsupported,
            tx,
            waiting: true,
            inventory: Default::default(),
            control: None,
            stream_epoch: Arc::new(()),
        },
    );
    rx
}

#[test]
fn one_advisory_batch_rejects_replacements_and_changed_sessions() {
    let mut two = grant();
    two.key = "c".repeat(32);
    two.policy.project.name = "second".into();
    let mut held = grant();
    held.key = "d".repeat(32);
    held.current = false;
    let initial = [grant(), two, held];
    let hub = isolated_hub();
    let rx = link(&hub);
    let samples = thread::scope(|s| {
        let work = s.spawn(|| probe(&hub, &initial));
        let job = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(job.advisory);
        assert_eq!(
            job.args,
            ["project-streams", &initial[0].key, &initial[1].key]
        );
        assert!(
            probe(&hub, &initial).is_empty(),
            "a busy link cannot queue another read"
        );
        job.reply
            .send(Ok(json!({"streams":[row(&initial[0],json!([0,1,0]))]})))
            .unwrap();
        work.join().unwrap()
    });
    let visible = |t: &StreamTarget| counts(t, &initial, &hub.sessions.lock().unwrap(), &samples);
    let t = &initial[0];
    assert_eq!(visible(t), Some([0, 1, 0].as_slice()));
    assert!(visible(&initial[1]).is_none());
    assert!(visible(&initial[2]).is_none());
    let mut changed = t.clone();
    changed.key = "e".repeat(32);
    assert!(visible(&changed).is_none());
    changed = t.clone();
    changed.policy.endpoints[0].generation += 1;
    assert!(visible(&changed).is_none());
    changed = t.clone();
    changed.current = false;
    assert!(visible(&changed).is_none());
    observations::before(&hub, "west", &["stop".into()]);
    assert!(visible(t).is_none());
    let _rx = link(&hub);
    assert!(visible(t).is_none());
    hub.sessions.lock().unwrap().clear();
    assert!(visible(t).is_none());
}

#[test]
fn split_receipt_without_active_binding_never_dispatches() {
    let hub = isolated_hub();
    let rx = link(&hub);
    let mut t = grant();
    t.policy.endpoints[2].host = "east".into();
    assert!(probe(&hub, &[t]).is_empty());
    assert!(rx.try_recv().is_err());
}

#[test]
fn member_totals_recheck_ownership_epoch_and_expiry_without_disclosing_rules() {
    for mode in [
        "zero",
        "many",
        "replaced",
        "reconnected",
        "closed",
        "expired",
        "withdrawn",
        "drift",
    ] {
        let hub = isolated_hub();
        let rx = link(&hub);
        let first = grant();
        let mut updated = first.clone();
        if mode == "replaced" {
            updated.key = "c".repeat(32);
        }
        if mode == "drift" {
            updated.policy.endpoints[0].generation += 1;
        }
        let tick = std::cell::Cell::new(0);
        let observed = thread::scope(|scope| {
            scope.spawn(move || {
                let request = rx.recv_timeout(Duration::from_secs(1)).unwrap();
                assert_eq!(request.args, ["project-streams", &first.key]);
                let values = if mode == "zero" {
                    json!([0, 0, 0])
                } else {
                    json!([3, 2, 1])
                };
                request
                    .reply
                    .send(Ok(json!({"streams":[row(&first, values)]})))
                    .unwrap();
            });
            observe(
                &hub,
                || {
                    tick.set(tick.get() + 1);
                    if tick.get() == 1 {
                        return Ok((110, vec![grant()]));
                    }
                    if mode == "reconnected" {
                        let _new_session = link(&hub);
                    }
                    match mode {
                        "closed" => Ok((111, Vec::new())),
                        "expired" => Ok((200, Vec::new())),
                        _ => Ok((111, vec![updated.clone()])),
                    }
                },
                |who| who == "tester" && !(mode == "withdrawn" && tick.get() == 2),
            )
            .unwrap()
        });
        assert_eq!(tick.get(), 2);
        let reply = summaries("alice", &["empty".into(), "tester".into()], observed).unwrap();
        let total = match mode {
            "zero" => json!(0),
            "many" => json!(6),
            _ => Value::Null,
        };
        let projects = if matches!(mode, "closed" | "expired") {
            json!([])
        } else {
            json!([{"name":"app","revision":2,"state":"confirmed","expires_at":200,"open":total}])
        };
        assert_eq!(
            reply,
            json!({"task_owner":"alice","observed_at":if mode=="expired"{200}else{111},
            "agents":[{"name":"empty","projects":[]},{"name":"tester","projects":projects}]}),
            "{mode}"
        );
    }
}

#[test]
fn receipts_survive_missing_approval_without_any_worker_contact() {
    let hub = isolated_hub();
    let rx = link(&hub);
    for confirmed in [false, true] {
        let mut t = grant();
        t.confirmed = confirmed;
        let read = || observe(&hub, || Ok((110, vec![t.clone()])), |_| !confirmed).unwrap();
        let answer = summaries("alice", &["tester".into()], read()).unwrap();
        let receipt = &answer["agents"][0]["projects"][0];
        assert_eq!(receipt.get("open"), Some(&Value::Null));
        assert_eq!(
            receipt["state"],
            if confirmed {
                "confirmed"
            } else {
                "unconfirmed"
            }
        );
        assert!(summaries("bob", &["tester".into()], read()).is_err());
        assert!(summaries("alice", &["other".into()], read()).is_err());
    }
    let batch = (0..=pg::projects::LIMIT)
        .map(|i| {
            let mut t = grant();
            t.key = format!("{i:032x}");
            t.policy.runner = format!("runner-{i}");
            t
        })
        .collect::<Vec<_>>();
    assert!(probe(&hub, &batch).is_empty());
    assert!(rx.try_recv().is_err());
}
