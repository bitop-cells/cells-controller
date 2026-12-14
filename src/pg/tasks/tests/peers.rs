//! Real lease, ownership and audit ledger. Worker observations are simulated.
use super::*;
use crate::pg::tasks::peer::{Approval, Runtime};
use cells_core::State;

fn bind(w: &Writer, g: &Grant, task: &str, host: &str, cell: &str) {
    let run = hash(format!("launch:{task}").as_bytes())[..32].to_string();
    let mut db = w.0.lock().unwrap();
    db.execute("INSERT INTO tasks(task_id,owner_id,agent,runner,project,revision,plan_sha256,resources,expires_at,deadline,claim_id,run_key,cooperative,state,step)
         VALUES($1,'nick',$2,$3,'demo',$4,$5,'{\"ttl\":180}',now()+interval '1 hour',now()+interval '300 seconds',gen_random_uuid(),$6,true,'running','web.sh')",
         &[&task,&g.agent,&g.plan.runner,&g.plan.revision,&g.plan.plan_sha256,&run]).unwrap();
    db.execute("INSERT INTO operations(request_id,actor,host,cell_id,verb,state) VALUES ($1,$2,$3,$4,'run','ok')",&[&run,&g.plan.runner,&host,&cell]).unwrap();
    db.execute(
        "INSERT INTO ownership(request_id,actor,host,cell_id) VALUES ($1,$2,$3,$4)",
        &[&run, &g.plan.runner, &host, &cell],
    )
    .unwrap();
    db.execute(
        "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
        &[&format!("job-{}", &run[..12]), &host, &cell],
    )
    .unwrap();
}

pub(super) fn exercise(w: &Writer) {
    w.0.lock()
        .unwrap()
        .batch_execute(include_str!("../peer.sql"))
        .unwrap();
    for (i, action) in [
        "same-host",
        "cross-host",
        "cancel",
        "lost",
        "reboot",
        "withdraw",
        "agent-first",
        "idle-revoke",
        "destination-expiry",
        "source-expiry",
        "permit-expiry",
    ]
    .into_iter()
    .enumerate()
    {
        let a = port_grant(&format!("src-agent-{i}"), &format!("src-run-{i}"), 3000);
        let b = port_grant(&format!("dst-agent-{i}"), &format!("dst-run-{i}"), 3001);
        let src = &format!("{:032x}", 0x10000 + i);
        let dst = &format!("{:032x}", 0x20000 + i);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let rule = || Approval {
            source: (&a, src),
            destination: (&b, dst),
            name: "orders",
            expires_at: now as i64 + 90,
        };
        let running = Runtime {
            host: "east",
            cell: &format!("c-{src}"),
            generation: 1,
            state: State::Running,
            network: "private",
            expires_at: now + 170,
        };
        let target = Runtime {
            host: if i == 0 { "east" } else { "west" },
            cell: &format!("c-{dst}"),
            ..running
        };
        let live = [running, target];
        bind(w, &a, src, running.host, running.cell);
        assert!(rule().issue(w).is_err());
        bind(w, &b, dst, target.host, target.cell);
        let before = fingerprint(w);
        assert!(
            Approval {
                expires_at: now as i64 + 400,
                ..rule()
            }
            .issue(w)
            .is_err()
        );
        assert!(
            Approval {
                expires_at: now as i64,
                ..rule()
            }
            .issue(w)
            .is_err()
        );
        assert!(
            Approval {
                name: "bad.name",
                ..rule()
            }
            .issue(w)
            .is_err()
        );
        assert!(
            Approval {
                destination: (&a, src),
                ..rule()
            }
            .issue(w)
            .is_err()
        );
        assert!(
            Approval {
                destination: (&b, src),
                ..rule()
            }
            .issue(w)
            .is_err()
        );
        let mut bad = port_grant(&b.agent, &b.plan.runner, 3002);
        assert!(
            Approval {
                destination: (&bad, dst),
                ..rule()
            }
            .issue(w)
            .is_err()
        );
        bad.owner = "other".into();
        assert!(matches!(
            Approval {
                destination: (&bad, dst),
                ..rule()
            }
            .issue(w),
            Err(Error::Denied)
        ));
        let mut different = port_grant(&b.agent, &b.plan.runner, 3001);
        different.plan.project = "other".into();
        assert!(different.valid());
        assert!(matches!(
            Approval {
                destination: (&different, dst),
                ..rule()
            }
            .issue(w),
            Err(Error::Denied)
        ));
        let permit = rule().issue(w).unwrap();
        assert!(matches!(rule().issue(w), Err(Error::Conflict)));
        let q=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x06orders\x03svc\x05cells\x08internal\x00\x00\x01\x00\x01";
        let nx = cells_core::service::denied_dns(q);
        assert_eq!(nx.as_ref().unwrap()[3], 3);
        let dns = |pair| permit.dns(w, pair, q);
        assert_eq!(dns(None), nx);
        {
            let _slots = w.1.slots.each_ref().map(|slot| slot.lock().unwrap());
            assert_eq!(dns(Some(live)), nx);
        }
        let answer = dns(Some(live)).unwrap();
        assert_eq!(answer[7], 1);
        assert!(answer.ends_with(&[192, 0, 2, 1]));
        let get = b"GET / HTTP/1.1\r\nHost: orders.svc.cells.internal:3001\r\n\r\n";
        let refused = |pair, port, req: &[u8]| {
            permit.fetch(w, || Some(pair), port, req, |_| panic!(), |_, _| panic!())
        };
        assert!(refused(live, 3000, get).is_err());
        assert!(
            refused(
                live,
                3001,
                b"GET / HTTP/1.1\r\nHost: 192.0.2.1:3001\r\n\r\n"
            )
            .is_err()
        );
        for wrong in [
            [target, running],
            [
                Runtime {
                    generation: 2,
                    ..running
                },
                target,
            ],
            [
                Runtime {
                    host: "unknown",
                    ..running
                },
                target,
            ],
            [
                Runtime {
                    network: "none",
                    ..running
                },
                target,
            ],
            [
                running,
                Runtime {
                    state: State::Stopped,
                    ..target
                },
            ],
            [
                running,
                Runtime {
                    expires_at: now + 1,
                    ..target
                },
            ],
        ] {
            assert_eq!(dns(Some(wrong)), nx);
            assert!(refused(wrong, 3001, get).is_err());
        }
        assert_eq!(
            permit.fetch(w, || Some(live), 3001, get, |_| false, |_, _| panic!()),
            Err(Error::ServiceBusy)
        );
        assert_eq!(before, fingerprint(w));
        if action == "permit-expiry" {
            // Only the approval lapses. Neither task has spent its read.
            assert_eq!(w.0.lock().unwrap().execute(
                "UPDATE peer_approvals SET expires_at=clock_timestamp() WHERE destination=$1",
                &[dst],
            ).unwrap(), 1);
            assert_eq!(dns(Some(live)), nx);
            assert_eq!(refused(live, 3001, get), Err(Error::Unknown));
            assert_eq!(before, fingerprint(w));
            w.task_service(
                &b,
                dst,
                |_| true,
                |_, _| Ok(json!({"id":target.cell,"body":"ok"})),
            )
            .unwrap();
            continue;
        }
        let audit = || {
            let row =
                w.0.lock()
                    .unwrap()
                    .query_one(
                        "SELECT o.state,o.actor,o.verb,p.source,p.service,p.revoked_at IS NOT NULL
                 FROM operations o JOIN peer_approvals p USING(request_id)
                 WHERE p.destination=$1 AND o.request_id=$2",
                        &[dst, &super::super::service::key(dst)],
                    )
                    .unwrap();
            assert_eq!(
                row.get::<_, String>(0),
                if i < 2 { "ok" } else { "unconfirmed" }
            );
            assert_eq!(row.get::<_, String>(1), a.agent);
            assert_eq!(row.get::<_, String>(2), "peer-service");
            assert_eq!(row.get::<_, String>(3), *src);
            assert_eq!(row.get::<_, String>(4), "orders");
            assert_eq!(
                row.get::<_, bool>(5),
                matches!(action, "withdraw" | "idle-revoke")
            );
        };
        if action == "idle-revoke" {
            assert!(
                permit
                    .fetch(
                        w,
                        || Some(live),
                        3001,
                        get,
                        |_| {
                            assert_eq!(permit.revoke(w), Err(Error::Unavailable));
                            true
                        },
                        |_, _| panic!("revocation before dispatch")
                    )
                    .is_err()
            );
            assert_eq!(dns(Some(live)), nx);
            permit.revoke(w).unwrap();
            audit();
            assert!(rule().issue(w).is_err());
            continue;
        }
        if action == "agent-first" {
            w.task_service(
                &b,
                dst,
                |_| true,
                |_, _| Ok(json!({"id":target.cell,"body":"ok"})),
            )
            .unwrap();
            assert_eq!(dns(Some(live)), nx);
            assert!(refused(live, 3001, get).is_err());
            continue;
        }
        let sent = std::cell::Cell::new(false);
        let out = permit.fetch(
            w,
            || {
                Some(if sent.get() && action == "reboot" {
                    [
                        Runtime {
                            generation: 2,
                            ..running
                        },
                        target,
                    ]
                } else {
                    live
                })
            },
            3001,
            get,
            |_| true,
            |host, args| {
                assert!(!sent.replace(true));
                assert_eq!(host, target.host);
                assert_eq!(args, ["fetch", &format!("{}@1", target.cell), "3001"]);
                assert_eq!(dns(Some(live)), nx);
                assert_eq!(
                    w.task_service(&b, dst, |_| true, |_, _| panic!()),
                    Err(Error::Conflict)
                );
                match action {
                    "cancel" => {
                        w.0.lock()
                            .unwrap()
                            .execute(
                                "UPDATE tasks SET cancel_requested=true WHERE task_id=$1",
                                &[src],
                            )
                            .unwrap();
                    }
                    "lost" => {
                        w.0.lock()
                            .unwrap()
                            .execute("DELETE FROM assignments WHERE id=$1", &[&target.cell])
                            .unwrap();
                    }
                    "destination-expiry" | "source-expiry" => {
                        w.0.lock()
                            .unwrap()
                            .execute(
                                "UPDATE tasks SET deadline=clock_timestamp() WHERE task_id=$1",
                                &[if action == "source-expiry" { src } else { dst }],
                            )
                            .unwrap();
                    }
                    "withdraw" => permit.revoke(w).unwrap(),
                    _ => {}
                }
                Ok(json!({"id":target.cell,"body":"ok","extra":"not returned"}))
            },
        );
        assert!(sent.get());
        if i < 2 {
            assert_eq!(out.as_deref(), Ok("ok"));
        } else {
            assert!(out.is_err());
        }
        assert_eq!(dns(Some(live)), nx);
        assert!(refused(live, 3001, get).is_err());
        assert!(rule().issue(w).is_err());
        audit();
    }
}
