use super::*;
use std::sync::Arc;

mod extended;
mod peers;

pub(crate) fn test_task_history(writer: &Writer) {
    let mut g: Grant = parse(
        json!({"owner":"nick","agent":"codex","expires_at":4102444800_i64,"plan":{
            "project":"demo","runner":"builder","revision":"a".repeat(40),"sha256":"b".repeat(64),
            "steps":["test.sh","test.sh"],"artifacts":["report.txt"],"plan_sha256":"c".repeat(64)
        }}),
    )
    .unwrap();
    let task = "d".repeat(32);
    let submit = json!({"task_id":task,"resources":{"class":"nano","image":"busybox","ttl":120},"plan_sha256":g.plan.plan_sha256});
    let call = |a, m, p: &[&str], k: Option<&str>, b| writer.task(a, m, p, k, b);
    let agent = Access::Agent(&g);
    let worker = Access::Worker(&g);
    let member = Access::Member("nick");
    assert_eq!(
        call(member, "POST", &[], Some(&task), submit.clone()),
        Err(Error::Denied)
    );
    let mut wrong_plan = submit.clone();
    wrong_plan["plan_sha256"] = json!("e".repeat(64));
    assert_eq!(
        call(agent, "POST", &[], Some(&task), wrong_plan),
        Err(Error::Invalid)
    );
    for _ in 0..2 {
        assert_eq!(
            call(agent, "POST", &[], Some(&task), submit.clone()).unwrap()["state"],
            "queued"
        );
    }
    assert_eq!(
        call(Access::Member("bob"), "GET", &[], None, json!({})).unwrap()["tasks"],
        json!([])
    );
    assert_eq!(
        call(Access::Member("bob"), "GET", &[&task], None, json!({})),
        Err(Error::Unknown)
    );
    assert_eq!(
        call(member, "GET", &[&task], None, json!({})).unwrap()["task_owner"],
        "nick"
    );
    let payload = json!({"plan_sha256":g.plan.plan_sha256});
    let sibling: Grant = parse(json!({"owner":"nick","agent":"other","expires_at":4102444800_i64,"plan":{
        "project":"other","runner":"other-worker","revision":"f".repeat(40),"sha256":"a".repeat(64),
        "steps":["other.sh"],"artifacts":["result.txt"],"plan_sha256":"e".repeat(64)
    }})).unwrap();
    let sibling_worker = Access::Worker(&sibling);
    assert_eq!(
        call(sibling_worker, "POST", &["claim"], None, payload.clone()),
        Err(Error::Denied)
    );
    let sibling_plan = json!({"plan_sha256":sibling.plan.plan_sha256});
    assert_eq!(
        call(sibling_worker, "POST", &["claim"], None, sibling_plan).unwrap()["task"],
        Value::Null
    );
    let claim = call(worker, "POST", &["claim"], None, payload.clone()).unwrap()["task"].clone();
    assert_eq!(claim["task_id"], task);
    assert_eq!(
        call(worker, "POST", &["claim"], None, payload.clone()).unwrap()["task"],
        Value::Null
    );
    assert_eq!(
        call(agent, "POST", &[&task, "cancel"], Some(&task), json!({})),
        Err(Error::Conflict)
    );
    // The new flag cannot interrupt a worker using the old protocol.
    let stop = json!({"allow_running":true});
    assert_eq!(
        call(agent, "POST", &[&task, "cancel"], Some(&task), stop.clone()),
        Err(Error::Conflict)
    );
    let token = &claim["claim_id"];
    let run = "7".repeat(32);
    let delete = "8".repeat(32);
    let cid = format!("c-{}", "b".repeat(32));
    let j = json!({"run":run,"delete":delete,"claim_id":token});
    assert_eq!(
        call(worker, "POST", &[&task, "journal"], None, j.clone()).unwrap()["ok"],
        true
    );
    assert_eq!(
        call(worker, "POST", &[&task, "journal"], None, j),
        Err(Error::Conflict)
    );
    call(
        worker,
        "POST",
        &[&task, "progress"],
        None,
        json!({"claim_id":token,"step":"test.sh"}),
    )
    .unwrap();
    assert_eq!(
        call(
            worker,
            "POST",
            &[&task, "checkpoint"],
            None,
            json!({"claim_id":token})
        ),
        Err(Error::Unknown)
    );
    let progress = |index, probe, log: &str| {
        call(
            worker,
            "POST",
            &[&task, "progress"],
            None,
            json!({"claim_id":token,"step":"test.sh","sample":{"index":index,"probe":probe,"log":log}}),
        )
    };
    assert_eq!(progress(0, 1, &"x".repeat(1025)), Err(Error::Invalid));
    assert_eq!(progress(2, 1, "wrong step"), Err(Error::Invalid));
    assert_eq!(progress(0, 1, "a\0b"), Err(Error::Invalid));
    assert_eq!(progress(0, 1, &"✓".repeat(1024)).unwrap()["ok"], true);
    let first = call(member, "GET", &[&task], None, json!({})).unwrap();
    assert_eq!(first["live_log"], "✓".repeat(1024));
    assert_eq!(progress(0, 3, "new").unwrap()["ok"], true);
    assert_eq!(progress(0, 2, "late"), Err(Error::Conflict));
    let latest = call(agent, "GET", &[&task], None, json!({})).unwrap();
    assert_eq!(latest["live_log"], "new");
    assert!(latest.get("service").is_none());
    assert_eq!(latest["events"], first["events"]);
    assert!(
        call(member, "GET", &[], None, json!({})).unwrap()["tasks"][0]
            .get("live_log")
            .is_none()
    );
    assert_eq!(
        call(Access::Member("bob"), "GET", &[&task], None, json!({})),
        Err(Error::Unknown)
    );
    assert_eq!(
        call(
            worker,
            "POST",
            &[&task, "progress"],
            None,
            json!({"claim_id":"1".repeat(32),"step":"test.sh"})
        ),
        Err(Error::Unknown)
    );
    progress(1, 0, "").unwrap();
    let repeated = call(member, "GET", &[&task], None, json!({})).unwrap();
    assert!(repeated.get("live_log").is_none());
    assert_eq!(
        repeated["events"].as_array().unwrap().len(),
        latest["events"].as_array().unwrap().len() + 1
    );
    assert_eq!(progress(0, 4, "late"), Err(Error::Conflict));
    progress(1, 1, "second run").unwrap();
    let report = json!({"task_id":task,"revision":g.plan.revision,"sha256":g.plan.sha256,"plan_sha256":g.plan.plan_sha256,
        "cell_id":cid,"generation":1,"steps":[{"script":"test.sh","log":"done","exit_code":0},{"script":"test.sh","log":"again","exit_code":0}],
        "artifacts":[{"name":"report.txt","size":2,"text":"ok","sha256":hash(b"ok")}],"missing":[],
        "cleanup_verified":true,"cleanup_error":null,"failure":null});
    let body = json!({"claim_id":token,"report":report});
    let finish = |b| call(worker, "POST", &[&task, "finish"], None, b);
    assert_eq!(finish(body.clone()), Err(Error::Conflict));
    let mut bad = body.clone();
    bad["report"]["artifacts"][0]["text"] = json!("no");
    assert_eq!(finish(bad), Err(Error::Invalid));
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO operations(request_id,actor,verb,state,cell_id) VALUES
        ($1,'builder','run','ok',$3),($2,'builder','delete','ok',$3)",
            &[&run, &delete, &cid],
        )
        .unwrap();
    let mut forged = body.clone();
    forged["report"]["cancelled"] = json!(true);
    assert_eq!(finish(forged), Err(Error::Conflict));
    for _ in 0..2 {
        finish(body.clone()).unwrap();
    }
    assert_eq!(
        finish(json!({"claim_id":token,"report":null})),
        Err(Error::Conflict)
    );
    let saved = call(member, "GET", &[&task], None, json!({})).unwrap();
    assert!(saved.get("live_log").is_none());
    assert_eq!(progress(0, 4, "late"), Err(Error::Conflict));
    assert!(
        writer
            .0
            .lock()
            .unwrap()
            .query_one(
                "SELECT live_log IS NULL AND live_seq IS NULL FROM tasks WHERE task_id=$1",
                &[&task]
            )
            .unwrap()
            .get::<_, bool>(0)
    );
    assert_eq!(saved["report_expired"], false);
    assert_eq!(saved["events"][0]["state"], "queued");
    assert_eq!(
        saved["events"].as_array().unwrap().last().unwrap()["cleanup"],
        "verified"
    );
    assert_eq!(saved["state"], "succeeded");
    assert_eq!(saved["cleanup"], "verified");
    assert_eq!(saved["report"], report);
    writer
        .0
        .lock()
        .unwrap()
        .execute("UPDATE tasks SET finished_at=now()-interval '8 days'", &[])
        .unwrap();
    assert_eq!(
        call(member, "GET", &[&task], None, json!({})).unwrap()["report"],
        Value::Null
    );
    writer.maintain_tasks().unwrap();
    // The read path never waits for the mutation session.
    {
        let _guard = writer.0.lock().unwrap();
        let expired = call(member, "GET", &[&task], None, json!({})).unwrap();
        assert_eq!(expired["report_expired"], true);
        assert_eq!(expired["report"], Value::Null);
    }
    let mut more = submit;
    for c in ["e", "f"] {
        let id = c.repeat(32);
        more["task_id"] = json!(id);
        call(agent, "POST", &[], Some(&id), more.clone()).unwrap();
        if c == "e" {
            assert_eq!(
                call(agent, "POST", &[&id, "cancel"], Some(&id), json!({})).unwrap()["state"],
                "cancelled"
            );
        } else {
            let claimed = call(worker, "POST", &["claim"], None, payload.clone()).unwrap();
            let token = &claimed["task"]["claim_id"];
            call(
                worker,
                "POST",
                &[&id, "journal"],
                None,
                json!({"claim_id":token,"run":"ab".repeat(16),"delete":"cd".repeat(16)}),
            )
            .unwrap();
            writer
                .0
                .lock()
                .unwrap()
                .execute(
                    "UPDATE tasks SET expires_at=now()-interval '1 second' WHERE task_id=$1",
                    &[&id],
                )
                .unwrap();
            let sample = json!({"claim_id":token,"step":"test.sh","sample":{"index":0,"probe":1,"log":"expired"}});
            call(worker, "POST", &[&id, "progress"], None, sample.clone()).unwrap();
            let after = call(member, "GET", &[&id], None, json!({})).unwrap();
            assert_eq!(after["step"], "test.sh");
            assert!(after.get("live_log").is_none());
            assert!(
                writer
                    .0
                    .lock()
                    .unwrap()
                    .query_one(
                        "SELECT live_log IS NULL FROM tasks WHERE task_id=$1",
                        &[&id]
                    )
                    .unwrap()
                    .get::<_, bool>(0)
            );
            writer
                .0
                .lock()
                .unwrap()
                .execute(
                    "UPDATE tasks SET deadline=now()-interval '1 second',live_log='pending' WHERE task_id=$1",
                    &[&id],
                )
                .unwrap();
            assert_eq!(
                call(worker, "POST", &[&id, "progress"], None, sample),
                Err(Error::Denied)
            );
            writer.maintain_tasks().unwrap();
            assert!(
                writer
                    .0
                    .lock()
                    .unwrap()
                    .query_one(
                        "SELECT live_log IS NULL AND live_seq IS NULL FROM tasks WHERE task_id=$1",
                        &[&id]
                    )
                    .unwrap()
                    .get::<_, bool>(0)
            );
            assert_eq!(
                call(worker, "POST", &["claim"], None, payload.clone()).unwrap()["task"],
                Value::Null
            );
            assert_eq!(
                call(member, "GET", &[&id], None, json!({})).unwrap()["state"],
                "unconfirmed"
            );
        }
    }
    let mut cooperative = payload.clone();
    cooperative["cooperative"] = json!(true);
    for (n, outcome) in [
        (5, "before"),
        (6, "unconfirmed"),
        (7, "cancelled"),
        (8, "succeeded"),
    ] {
        let before_journal = outcome == "before";
        let id = n.to_string().repeat(32);
        more["task_id"] = json!(id);
        call(agent, "POST", &[], Some(&id), more.clone()).unwrap();
        let claimed = call(worker, "POST", &["claim"], None, cooperative.clone()).unwrap();
        let token = &claimed["task"]["claim_id"];
        let keys = json!({"claim_id":token,"run":format!("1{n}").repeat(16),"delete":format!("3{n}").repeat(16)});
        if !before_journal {
            call(worker, "POST", &[&id, "journal"], None, keys.clone()).unwrap();
        }
        let cancel = |a, key| call(a, "POST", &[&id, "cancel"], key, stop.clone());
        assert_eq!(cancel(member, Some(&id)), Err(Error::Denied));
        assert_eq!(cancel(agent, None), Err(Error::Invalid));
        let first = cancel(agent, Some(&id)).unwrap();
        assert_eq!(first, cancel(agent, Some(&id)).unwrap());
        if before_journal {
            assert_eq!(first["state"], "cancelled");
            assert_eq!(first["cleanup"], "not_needed");
            call(
                worker,
                "POST",
                &[&id, "finish"],
                None,
                json!({"claim_id":token,"report":null}),
            )
            .unwrap();
            assert_eq!(
                call(worker, "POST", &[&id, "journal"], None, keys),
                Err(Error::Conflict)
            );
            call(
                worker,
                "POST",
                &[&id, "finish"],
                None,
                json!({"claim_id":token,"report":null}),
            )
            .unwrap();
        } else {
            assert_eq!(first["state"], "running");
            let stop_ack = call(
                worker,
                "POST",
                &[&id, "progress"],
                None,
                json!({"claim_id":token,"step":"test.sh"}),
            )
            .unwrap();
            assert_eq!(stop_ack["cancel_requested"], true);
            assert_eq!(first, cancel(agent, Some(&id)).unwrap());
            assert_eq!(first["cancel_requested"], true);
            assert_eq!(
                call(
                    worker,
                    "POST",
                    &[&id, "checkpoint"],
                    None,
                    json!({"claim_id":token})
                )
                .unwrap()["cancel_requested"],
                true
            );
            assert_eq!(
                call(
                    worker,
                    "POST",
                    &[&id, "checkpoint"],
                    None,
                    json!({"claim_id":"0".repeat(32)})
                ),
                Err(Error::Unknown)
            );
            let mut partial = report.clone();
            partial["task_id"] = json!(id);
            partial["cancelled"] = json!(true);
            partial["steps"] = json!([]);
            partial["artifacts"] = json!([]);
            writer.0.lock().unwrap().execute("INSERT INTO operations(request_id,actor,verb,state,cell_id) VALUES ($1,'builder','run','ok',$2)",&[&keys["run"].as_str().unwrap(),&cid]).unwrap();
            let complete = |r| {
                call(
                    worker,
                    "POST",
                    &[&id, "finish"],
                    None,
                    json!({"claim_id":token,"report":r}),
                )
            };
            assert_eq!(complete(partial.clone()), Err(Error::Conflict));
            if outcome == "unconfirmed" {
                partial["cleanup_verified"] = json!(false);
            } else {
                writer.0.lock().unwrap().execute("INSERT INTO operations(request_id,actor,verb,state,cell_id) VALUES ($1,'builder','delete','ok',$2)",&[&keys["delete"].as_str().unwrap(),&cid]).unwrap();
                if outcome == "succeeded" {
                    partial = report.clone();
                    partial["task_id"] = json!(id);
                }
            }
            complete(partial.clone()).unwrap();
            complete(partial).unwrap();
            let after = call(member, "GET", &[&id], None, json!({})).unwrap();
            assert_eq!(after["state"], outcome);
            assert_eq!(
                after["cleanup"],
                if outcome == "unconfirmed" {
                    "unconfirmed"
                } else {
                    "verified"
                }
            );
        }
    }
    // Identical creation times still paginate deterministically. A foreign
    // cursor must reveal no ordering information about another owner.
    writer.0.lock().unwrap().execute("INSERT INTO tasks(task_id,owner_id,agent,runner,project,revision,plan_sha256,resources,expires_at,state,created_at)
        SELECT md5(i::text),'older','agent','runner','project','revision','hash','{}',now(),'cancelled',now()
        FROM generate_series(1,101) AS i",&[]).unwrap();
    let older = Access::Member("older");
    let first = call(older, "GET", &[], None, json!({})).unwrap();
    assert_eq!(first["tasks"].as_array().unwrap().len(), 100);
    let cursor = first["next_before"].as_str().unwrap();
    let next = call(older, "GET", &["before", cursor], None, json!({})).unwrap();
    assert_eq!(next["tasks"].as_array().unwrap().len(), 1);
    assert!(next.get("next_before").is_none());
    assert_ne!(next["tasks"][0]["task_id"], cursor);
    assert_eq!(
        call(older, "GET", &["before", &task], None, json!({})).unwrap()["tasks"],
        json!([])
    );
    g.expires_at = 1;
    assert_eq!(
        writer.task(Access::Agent(&g), "GET", &[], None, json!({})),
        Err(Error::Denied)
    );
    extended::exercise(writer);
}

/// A grant whose digest covers `suffix`, the manifest text after `artifacts`.
fn plan_grant(agent: &str, runner: &str, suffix: &str) -> Option<Grant> {
    let manifest = format!(
        r#"{{"revision":"{}","sha256":"{}","runner":"{runner}","steps":["web.sh"],"artifacts":["out.txt"]{suffix}}}"#,
        "2".repeat(40),
        "3".repeat(64)
    );
    let mut plan: Value = serde_json::from_str(&manifest).unwrap();
    plan["project"] = json!("demo");
    plan["plan_sha256"] = json!(hash(manifest.as_bytes()));
    parse(json!({"owner":"nick","agent":agent,"expires_at":4102444800_i64,"plan":plan})).ok()
}
fn port_grant(agent: &str, runner: &str, port: u16) -> Grant {
    let g = plan_grant(agent, runner, &format!(r#","service_port":{port}"#)).unwrap();
    assert!(g.valid());
    g
}
fn service_grant() -> Grant {
    port_grant("svc-agent", "svc-runner", 8080)
}

#[test]
fn service_permission_is_part_of_the_digest() {
    let mut g = service_grant();
    g.plan.service_port = None;
    assert!(!g.valid());
    g.plan.service_port = Some(8081);
    assert!(!g.valid());
}

#[test]
fn a_plan_pins_one_unprivileged_port_and_old_digests_are_unchanged() {
    // Plans reviewed before the port was configurable keep their identity.
    let offline = plan_grant("svc-agent", "svc-runner", "").unwrap();
    assert!(offline.valid());
    assert_eq!(offline.plan.service(), None);
    assert!(json!(&offline.plan).get("service_port").is_none());
    assert_eq!(
        offline.plan.plan_sha256,
        "333a9ffd1b46db41b10efa5af1b6542dbb1f4868b6bc979705fb8a0a544ed6ed"
    );
    assert_eq!(
        service_grant().plan.plan_sha256,
        "84bb41352b95963005db3968a536191a76f839e799574f564777aa9d6ac4e54b"
    );
    let mut digests = std::collections::BTreeSet::from([offline.plan.plan_sha256]);
    for port in [1024, 1025, 8080, 8081, 65534, 65535] {
        let g = port_grant("svc-agent", "svc-runner", port);
        assert_eq!(g.plan.service(), Some(port));
        assert_eq!(json!(&g.plan)["service_port"], port);
        assert!(digests.insert(g.plan.plan_sha256));
    }
    // A correct digest cannot approve a privileged port.
    for port in [0, 1, 80, 443, 1023] {
        let g = plan_grant(
            "svc-agent",
            "svc-runner",
            &format!(r#","service_port":{port}"#),
        )
        .unwrap();
        assert!(!g.valid());
        assert_eq!(g.plan.service(), None);
    }
    // Exactly one integer: nothing else is even a plan.
    for bad in [
        "65536",
        "-1",
        "8080.0",
        "\"8080\"",
        "[8080]",
        "[8080,9090]",
        "null,\"service_port\":8080",
        "true",
    ] {
        let suffix = format!(r#","service_port":{bad}"#);
        assert!(plan_grant("svc-agent", "svc-runner", &suffix).is_none_or(|g| !g.valid()));
    }
}
/// Every table the inventory reads, plus the audit trails a write would touch.
fn fingerprint(writer: &Writer) -> String {
    let mut db = writer.0.lock().unwrap();
    [
        "tasks",
        "operations",
        "ownership",
        "assignments",
        "task_events",
        "activity",
    ]
    .iter()
    .map(|table| {
        db.query_one(
            &format!(
                "SELECT md5(coalesce(string_agg(x::text,'|' ORDER BY x::text),'')) FROM {table} x"
            ),
            &[],
        )
        .unwrap()
        .get::<_, String>(0)
    })
    .collect()
}
fn listed(writer: &Writer, grants: &[Arc<Grant>]) -> Value {
    let before = fingerprint(writer);
    let result = writer.services(grants).unwrap();
    assert_eq!(before, fingerprint(writer));
    let object = result.as_object().unwrap();
    assert_eq!(object.len(), 2);
    let observed = object["observed_at"].as_i64().unwrap();
    for service in object["services"].as_array().unwrap() {
        let fields: Vec<&String> = service.as_object().unwrap().keys().collect();
        assert_eq!(fields, ["access", "cell_id", "expires_at", "host", "port"]);
        assert!(service["expires_at"].as_i64().unwrap() > observed);
    }
    object["services"].clone()
}
/// 257 submitters, each with a distinct runner and one live service.
fn test_service_overflow(writer: &Writer) {
    let template = service_grant();
    let grants: Vec<Arc<Grant>> = (1..=257)
        .map(|i| {
            let mut g = service_grant();
            g.owner = "bulk".into();
            g.agent = format!("bulk-agent-{i}");
            g.plan.runner = format!("bulk-runner-{i}");
            Arc::new(g)
        })
        .collect();
    {
        let mut db = writer.0.lock().unwrap();
        db.batch_execute(&format!(
            "INSERT INTO tasks(task_id,owner_id,agent,runner,project,revision,plan_sha256,resources,expires_at,deadline,claim_id,run_key,cooperative,state,step)
             SELECT md5('bulk-task'||i),'bulk','bulk-agent-'||i,'bulk-runner-'||i,'demo','{}','{}','{{\"ttl\":120}}',
             now()+interval '1 hour',now()+interval '300 seconds',gen_random_uuid(),md5('bulk-run'||i),true,'running','web.sh'
             FROM generate_series(1,257) AS i;
             INSERT INTO operations(request_id,actor,host,cell_id,verb,state)
             SELECT md5('bulk-run'||i),'bulk-runner-'||i,'host','c-'||md5('bulk-cell'||i),'run','ok' FROM generate_series(1,257) AS i;
             INSERT INTO ownership(request_id,actor,host,cell_id)
             SELECT md5('bulk-run'||i),'bulk-runner-'||i,'host','c-'||md5('bulk-cell'||i) FROM generate_series(1,257) AS i;
             INSERT INTO assignments(name,host,id)
             SELECT 'job-'||left(md5('bulk-run'||i),12),'host','c-'||md5('bulk-cell'||i) FROM generate_series(1,257) AS i;",
            template.plan.revision, template.plan.plan_sha256
        ))
        .unwrap();
    }
    let full = listed(writer, &grants[..256]);
    let cells: Vec<&str> = full
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["cell_id"].as_str().unwrap())
        .collect();
    assert_eq!(cells.len(), 256);
    assert!(cells.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(
        full.as_array()
            .unwrap()
            .iter()
            .all(|s| s["access"] == "unused")
    );
    let mut reversed = grants[..256].to_vec();
    reversed.reverse();
    assert_eq!(listed(writer, &reversed), full);
    // One entry too many is a failure, never a truncated list.
    assert_eq!(writer.services(&grants), Err(Error::Unavailable));
}
pub(crate) fn test_task_service(writer: &Writer) {
    let g = service_grant();
    let held = [Arc::new(service_grant())];
    let services = || listed(writer, &held);
    assert_eq!(services(), json!([]));
    assert_eq!(listed(writer, &[]), json!([]));
    assert_eq!(
        writer.task(
            Access::Worker(&g),
            "POST",
            &["claim"],
            None,
            json!({"plan_sha256":g.plan.plan_sha256})
        ),
        Err(Error::Denied)
    );
    let task = "1234567890abcdef".repeat(2);
    let detail =
        |grant: &Grant, id: &str| writer.task(Access::Agent(grant), "GET", &[id], None, json!({}));
    let registration = |id: &str| detail(&g, id).unwrap().get("service").cloned();
    let status = |expires: i64, access: &str| {
        Some(json!({"port":8080,"expires_at":expires,"access":access}))
    };
    let run = "7890abcdef123456".repeat(2);
    let cid = format!("c-{}", "9f".repeat(16));
    let spec = cells_core::compute::Launch::parse(
        &format!("job-{}", &run[..12]),
        &[
            "--class",
            "nano",
            "--ttl",
            "120",
            "--image",
            "busybox",
            "--network",
            "private",
        ],
    )
    .unwrap();
    let refused = |grant: &Grant| {
        writer.task_service(
            grant,
            &task,
            |_| true,
            |_, _| panic!("unauthorized request reached the guest"),
        )
    };
    assert_eq!(refused(&g), Err(Error::Unknown));
    assert!(!writer.private_launch(&g, &run, &spec).unwrap());
    let mutate = |sql: &str| writer.0.lock().unwrap().execute(sql, &[&task]).unwrap();
    {
        let mut db = writer.0.lock().unwrap();
        db.execute("INSERT INTO tasks(task_id,owner_id,agent,runner,project,revision,plan_sha256,resources,expires_at,deadline,claim_id,run_key,cooperative,state)
         VALUES($1,'nick','svc-agent','svc-runner','demo',$2,$3,$4::text::jsonb,now()+interval '1 hour',now()+interval '300 seconds',gen_random_uuid(),$5,true,'running')",
         &[&task,&g.plan.revision,&g.plan.plan_sha256,&json!({"class":"nano","image":"busybox","ttl":120}).to_string(),&run]).unwrap();
        db.execute("INSERT INTO operations(request_id,actor,host,cell_id,verb,state) VALUES ($1,'svc-runner','host',$2,'run','ok')",&[&run,&cid]).unwrap();
        db.execute("INSERT INTO ownership(request_id,actor,host,cell_id) VALUES ($1,'svc-runner','host',$2)",&[&run,&cid]).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ('job-7890abcdef12','host',$1)",
            &[&cid],
        )
        .unwrap();
    }
    assert!(writer.private_launch(&g, &run, &spec).unwrap());
    let mut enlarged = spec.clone();
    enlarged.lease_seconds += 1;
    assert!(!writer.private_launch(&g, &run, &enlarged).unwrap());
    assert_eq!(refused(&g), Err(Error::Unknown));
    assert_eq!(services(), json!([]));
    assert_eq!(registration(&task), None);
    mutate("UPDATE tasks SET step='web.sh' WHERE task_id=$1");
    let epoch = |sql: &str| -> i64 {
        writer
            .0
            .lock()
            .unwrap()
            .query_one(
                &format!("SELECT floor(extract(epoch FROM ({sql})))::bigint"),
                &[],
            )
            .unwrap()
            .get(0)
    };
    let entry = |expires: i64, access: &str| json!([{"cell_id":cid,"host":"host","port":8080,"expires_at":expires,"access":access}]);
    // The lease, 120 seconds after the run began, ends before the task
    // deadline, the task expiry and the grant.
    let lease = epoch(&format!(
        "SELECT started_at+interval '120 seconds' FROM operations WHERE request_id='{run}'"
    ));
    assert_eq!(services(), entry(lease, "unused"));
    let before = fingerprint(writer);
    assert_eq!(registration(&task), status(lease, "unused"));
    assert_eq!(before, fingerprint(writer));
    let member = Access::Member(&g.owner);
    let get = |a, path: &[&str]| writer.task(a, "GET", path, None, json!({}));
    assert!(get(member, &[&task]).unwrap().get("service").is_none());
    assert_eq!(get(Access::Worker(&g), &[&task]), Err(Error::Denied));
    for access in [member, Access::Agent(&g)] {
        let list = get(access, &[]).unwrap();
        assert!(list.get("service").is_none());
        assert!(
            list["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|t| t.get("service").is_none())
        );
    }
    // A queued sibling under this same grant cannot inherit the live service.
    let sibling = "ab".repeat(16);
    let submit = |id: &str| {
        let body = json!({
            "task_id":id, "plan_sha256":g.plan.plan_sha256,
            "resources":{"class":"nano","image":"busybox","ttl":120}
        });
        writer
            .task(Access::Agent(&g), "POST", &[], Some(id), body)
            .unwrap()
    };
    assert_eq!(submit(&sibling)["state"], "queued");
    assert_eq!(registration(&sibling), None);
    // Even a replay of submission on the running task is not a GET.
    assert!(submit(&task).get("service").is_none());
    {
        // Neither read waits for the mutation session.
        let _guard = writer.0.lock().unwrap();
        assert_eq!(registration(&task), status(lease, "unused"));
        assert_eq!(
            writer.services(&held).unwrap()["services"],
            entry(lease, "unused")
        );
    }
    let variant = |change: fn(&mut Grant)| {
        let mut other = service_grant();
        change(&mut other);
        Arc::new(other)
    };
    let ordinary: Grant = parse(
        json!({"owner":"nick","agent":"codex","expires_at":4102444800_i64,"plan":{
            "project":"demo","runner":"builder","revision":"a".repeat(40),"sha256":"b".repeat(64),
            "steps":["test.sh","test.sh"],"artifacts":["report.txt"],"plan_sha256":"c".repeat(64)
        }}),
    )
    .unwrap();
    let strangers = [
        Arc::new(ordinary),
        variant(|o| o.owner = "bob".into()),
        variant(|o| o.agent = "another".into()),
        variant(|o| o.plan.runner = "other-runner".into()),
        variant(|o| o.plan.plan_sha256 = "e".repeat(64)),
        variant(|o| o.plan.service_port = None),
        variant(|o| o.expires_at = 1),
    ];
    for stranger in &strangers {
        assert_eq!(listed(writer, std::slice::from_ref(stranger)), json!([]));
    }
    let [
        ordinary,
        wrong_owner,
        wrong_agent,
        wrong_runner,
        wrong_plan,
        offline,
        expired,
    ] = &strangers;
    for stranger in [ordinary, wrong_owner, wrong_agent, wrong_plan] {
        assert_eq!(detail(stranger, &task), Err(Error::Unknown));
    }
    assert_eq!(detail(expired, &task), Err(Error::Denied));
    // Wrong runner or withdrawn service permission with the same task scope.
    for other in [wrong_runner, offline] {
        assert!(detail(other, &task).unwrap().get("service").is_none());
    }
    // Other submitters neither hide nor duplicate the authorized entry.
    let mut roster = strangers[..3].to_vec();
    roster.push(held[0].clone());
    assert_eq!(listed(writer, &roster), entry(lease, "unused"));
    // An expired or unscoped grant of the same submitter is ignored, but two
    // live service grants for one submitter are refused.
    roster.push(offline.clone());
    roster.push(expired.clone());
    assert_eq!(listed(writer, &roster), entry(lease, "unused"));
    roster.push(wrong_runner.clone());
    assert_eq!(writer.services(&roster), Err(Error::Unavailable));
    // Each remaining bound limits the advertised expiry on its own.
    let soon = epoch("SELECT now()") + 40;
    let mut brief = service_grant();
    brief.expires_at = soon;
    assert_eq!(
        detail(&brief, &task).unwrap().get("service").cloned(),
        status(soon, "unused")
    );
    assert_eq!(listed(writer, &[Arc::new(brief)]), entry(soon, "unused"));
    for (column, restore) in [
        ("deadline", "now()+interval '300 seconds'"),
        ("expires_at", "now()+interval '1 hour'"),
    ] {
        mutate(&format!(
            "UPDATE tasks SET {column}=now()+interval '50 seconds' WHERE task_id=$1"
        ));
        let bound = epoch(&format!(
            "SELECT {column} FROM tasks WHERE task_id='{task}'"
        ));
        assert!(bound < lease);
        assert_eq!(services(), entry(bound, "unused"));
        assert_eq!(registration(&task), status(bound, "unused"));
        mutate(&format!(
            "UPDATE tasks SET {column}={restore} WHERE task_id=$1"
        ));
    }
    // A target that is not a worker alias fails the listing instead of leaking.
    let rehost = |name: &str| {
        let mut db = writer.0.lock().unwrap();
        for table in ["operations", "ownership"] {
            db.execute(
                &format!("UPDATE {table} SET host=$2 WHERE cell_id=$1"),
                &[&cid, &name],
            )
            .unwrap();
        }
        db.execute("UPDATE assignments SET host=$2 WHERE id=$1", &[&cid, &name])
            .unwrap();
    };
    rehost("Not A Host");
    let reconciled = detail(&g, &task).unwrap();
    assert_eq!(reconciled["task_id"], task);
    assert!(reconciled.get("service").is_none());
    assert_eq!(writer.services(&held), Err(Error::Unavailable));
    rehost("host");
    assert_eq!(services(), entry(lease, "unused"));
    let mut other = service_grant();
    other.agent = "another".into();
    assert_eq!(refused(&other), Err(Error::Unknown));
    other.agent = g.agent.clone();
    other.plan.service_port = None;
    assert_eq!(refused(&other), Err(Error::Denied));
    other.plan.service_port = Some(8080);
    other.expires_at = 1;
    assert_eq!(refused(&other), Err(Error::Unknown));
    for (flag, inverse) in [
        ("cooperative=false", "cooperative=true"),
        ("cancel_requested=true", "cancel_requested=false"),
        ("deadline=now()", "deadline=now()+interval '300 seconds'"),
        ("expires_at=now()", "expires_at=now()+interval '1 hour'"),
        ("state='succeeded'", "state='running'"),
    ] {
        mutate(&format!("UPDATE tasks SET {flag} WHERE task_id=$1"));
        assert_eq!(refused(&g), Err(Error::Unknown));
        assert_eq!(services(), json!([]));
        assert_eq!(registration(&task), None);
        mutate(&format!("UPDATE tasks SET {inverse} WHERE task_id=$1"));
    }
    // Check a genuine lease expiry independently of the task deadline.
    for (invalidate, restore) in [
        (
            "UPDATE ownership SET released_at=now() WHERE cell_id=$1",
            "UPDATE ownership SET released_at=NULL WHERE cell_id=$1",
        ),
        (
            "UPDATE assignments SET host='other' WHERE id=$1",
            "UPDATE assignments SET host='host' WHERE id=$1",
        ),
        (
            "UPDATE assignments SET name='unrelated' WHERE id=$1",
            "UPDATE assignments SET name='job-7890abcdef12' WHERE id=$1",
        ),
    ] {
        let apply = |sql: &str| writer.0.lock().unwrap().execute(sql, &[&cid]).unwrap();
        assert_eq!(apply(invalidate), 1);
        assert_eq!(refused(&g), Err(Error::Unknown));
        assert_eq!(services(), json!([]));
        assert_eq!(registration(&task), None);
        assert_eq!(apply(restore), 1);
    }
    mutate("UPDATE tasks SET created_at=now()-interval '10 minutes' WHERE task_id=$1");
    let age_run = |sql: &str| writer.0.lock().unwrap().execute(sql, &[&run]).unwrap();
    age_run("UPDATE operations SET started_at=now()-interval '3 minutes' WHERE request_id=$1");
    assert_eq!(refused(&g), Err(Error::Unknown));
    assert_eq!(services(), json!([]));
    assert_eq!(registration(&task), None);
    age_run("UPDATE operations SET started_at=now() WHERE request_id=$1");
    let lease = epoch(&format!(
        "SELECT started_at+interval '120 seconds' FROM operations WHERE request_id='{run}'"
    ));
    assert_eq!(
        writer.task_service(&g, &task, |_| false, |_, _| panic!("busy worker contacted")),
        Err(Error::ServiceBusy)
    );
    assert_eq!(services(), entry(lease, "unused"));
    assert_eq!(registration(&task), status(lease, "unused"));
    let result = writer
        .task_service(
            &g,
            &task,
            |_| true,
            |host, args| {
                assert_eq!(host, "host");
                assert_eq!(args, ["fetch", &format!("{cid}@1"), "8080"]);
                Ok(json!({"id":cid,"body":"test","extra":"hidden"}))
            },
        )
        .unwrap();
    assert_eq!(
        result,
        json!({"task_id":task,"plan_sha256":g.plan.plan_sha256,"port":8080,"untrusted_text":"test"})
    );
    assert_eq!(refused(&g), Err(Error::Conflict));
    assert_eq!(registration(&task), status(lease, "consumed"));
    assert_eq!(services(), entry(lease, "consumed"));
    assert_eq!(
        writer.task_service(&g, &task, |_| false, |_, _| panic!("duplicate dispatched")),
        Err(Error::Conflict)
    );
    // A different task tests the post-flight fence and unlocked dispatch.
    let next = "abcdef1234567890".repeat(2);
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE tasks SET task_id=$2 WHERE task_id=$1",
            &[&task, &next],
        )
        .unwrap();
    assert_eq!(
        writer.task_service(
            &g,
            &next,
            |_| true,
            |_, _| {
                writer
                    .0
                    .try_lock()
                    .unwrap()
                    .execute(
                        "UPDATE tasks SET cancel_requested=true WHERE task_id=$1",
                        &[&next],
                    )
                    .unwrap();
                Ok(json!({"id":cid,"body":"discard"}))
            }
        ),
        Err(Error::Unknown)
    );
    // A consumed read on a cancelled task is not listed at all.
    assert_eq!(registration(&next), None);
    assert_eq!(services(), json!([]));
    let mut db = writer.0.lock().unwrap();
    let states:Vec<String>=db.query("SELECT state FROM operations WHERE actor='svc-agent' AND verb='task-service' ORDER BY seq",&[]).unwrap().into_iter().map(|r|r.get(0)).collect();
    assert_eq!(states, ["ok", "unconfirmed"]);
    drop(db);
    let mut current = next;
    for (index, response) in [
        Err(json!({"error":"lost reply"})),
        Ok(json!({"id":"other","body":"discard"})),
        Ok(json!({"id":cid,"body":"x".repeat(4097)})),
        Ok(json!({"id":cid,"body":"a\0b"})),
    ]
    .into_iter()
    .enumerate()
    {
        let fresh = format!("{:032x}", index + 600);
        writer
            .0
            .lock()
            .unwrap()
            .execute(
                "UPDATE tasks SET task_id=$2,cancel_requested=false WHERE task_id=$1",
                &[&current, &fresh],
            )
            .unwrap();
        assert_eq!(services(), entry(lease, "unused"));
        assert_eq!(
            writer.task_service(&g, &fresh, |_| true, |_, _| response),
            Err(Error::Unavailable)
        );
        // A failed or unconfirmed read spent the key as well.
        assert_eq!(registration(&fresh), status(lease, "consumed"));
        assert_eq!(services(), entry(lease, "consumed"));
        assert_eq!(
            writer.task_service(&g, &fresh, |_| true, |_, _| panic!("failed read repeated")),
            Err(Error::Conflict)
        );
        current = fresh;
    }
    // A dispatch that never recorded an outcome is consumed too.
    let pending = format!("{:032x}", 700);
    {
        let mut db = writer.0.lock().unwrap();
        db.execute(
            "UPDATE tasks SET task_id=$2 WHERE task_id=$1",
            &[&current, &pending],
        )
        .unwrap();
    }
    assert_eq!(services(), entry(lease, "unused"));
    // Commit the dispatch after opening the task reader's snapshot. Only the
    // next read may observe the new ledger key.
    let prior = writer
        .1
        .snapshot(|tx| {
            writer.0.lock().unwrap().execute(
                "INSERT INTO operations(request_id,verb,host,cell_id,state,actor)
             VALUES ($1,'task-service','host',$2,'dispatched','svc-agent')",
                &[&super::service::key(&pending), &cid],
            )?;
            dispatch(tx, Access::Agent(&g), "GET", &[&pending], None, json!({}))
        })
        .unwrap();
    assert_eq!(prior.get("service").cloned(), status(lease, "unused"));
    assert_eq!(services(), entry(lease, "consumed"));
    assert_eq!(registration(&pending), status(lease, "consumed"));
    test_service_ports(writer, &held[0], &services()[0]);
    test_service_overflow(writer);
    peers::exercise(writer);
}

/// Another reviewed plan pins another port. `existing` is the consumed 8080
/// entry of `held`, which must neither change nor lend its port.
fn test_service_ports(writer: &Writer, held: &Arc<Grant>, existing: &Value) {
    let (agent, runner) = ("port-agent", "port-runner");
    let g = port_grant(agent, runner, 65535);
    let task = "5eed".repeat(8);
    let run = "fedcba9876543210".repeat(2);
    let cid = format!("c-{}", "1a".repeat(16));
    let resources = json!({"class":"nano","image":"busybox","ttl":120}).to_string();
    {
        let mut db = writer.0.lock().unwrap();
        db.execute("INSERT INTO tasks(task_id,owner_id,agent,runner,project,revision,plan_sha256,resources,expires_at,deadline,claim_id,run_key,cooperative,state,step)
         VALUES($1,'nick',$2,$3,'demo',$4,$5,$6::text::jsonb,now()+interval '1 hour',now()+interval '300 seconds',gen_random_uuid(),$7,true,'running','web.sh')",
         &[&task,&agent,&runner,&g.plan.revision,&g.plan.plan_sha256,&resources,&run]).unwrap();
        db.execute("INSERT INTO operations(request_id,actor,host,cell_id,verb,state) VALUES ($1,$2,'host',$3,'run','ok')",&[&run,&runner,&cid]).unwrap();
        db.execute(
            "INSERT INTO ownership(request_id,actor,host,cell_id) VALUES ($1,$2,'host',$3)",
            &[&run, &runner, &cid],
        )
        .unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,'host',$2)",
            &[&format!("job-{}", &run[..12]), &cid],
        )
        .unwrap();
    }
    let lease: i64 = writer
        .0
        .lock()
        .unwrap()
        .query_one(
            "SELECT floor(extract(epoch FROM started_at+interval '120 seconds'))::bigint
             FROM operations WHERE request_id=$1",
            &[&run],
        )
        .unwrap()
        .get(0);
    let entry = |port: u16, access: &str| json!({"cell_id":cid,"host":"host","port":port,"expires_at":lease,"access":access});
    let hint = |grant: &Grant, id: &str| {
        writer
            .task(Access::Agent(grant), "GET", &[id], None, json!({}))
            .map(|t| t.get("service").cloned())
    };
    let refused = |grant: &Grant, id: &str| {
        writer.task_service(
            grant,
            id,
            |_| true,
            |_, _| panic!("unauthorized request reached the guest"),
        )
    };
    let spec = cells_core::compute::Launch::parse(
        &format!("job-{}", &run[..12]),
        &[
            "--class",
            "nano",
            "--ttl",
            "120",
            "--image",
            "busybox",
            "--network",
            "private",
        ],
    )
    .unwrap();
    let before = fingerprint(writer);
    // A mixed listing reports each plan's own port, in either grant order.
    let own = Arc::new(port_grant(agent, runner, 65535));
    let mixed = json!([entry(65535, "unused"), existing]);
    assert_eq!(existing["port"], 8080);
    assert_eq!(listed(writer, &[held.clone(), own.clone()]), mixed);
    assert_eq!(listed(writer, &[own.clone(), held.clone()]), mixed);
    assert_eq!(
        listed(writer, std::slice::from_ref(&own)),
        json!([entry(65535, "unused")])
    );
    assert_eq!(
        listed(writer, std::slice::from_ref(held)),
        json!([existing])
    );
    assert_eq!(
        hint(&g, &task),
        Ok(Some(
            json!({"port":65535,"expires_at":lease,"access":"unused"})
        ))
    );
    assert!(writer.private_launch(&g, &run, &spec).unwrap());
    // The port belongs to the digest. The same submitter and runner under
    // any other reviewed port hold a different plan, so no task and no cell.
    for port in [8080, 1024, 65534] {
        let other = port_grant(agent, runner, port);
        assert_ne!(other.plan.plan_sha256, g.plan.plan_sha256);
        assert_eq!(refused(&other, &task), Err(Error::Unknown));
        assert_eq!(hint(&other, &task), Err(Error::Unknown));
        assert_eq!(listed(writer, &[Arc::new(other)]), json!([]));
        assert!(
            !writer
                .private_launch(&port_grant(agent, runner, port), &run, &spec)
                .unwrap()
        );
    }
    // The 8080 submitter cannot read this task, nor this one that task.
    assert_eq!(refused(held, &task), Err(Error::Unknown));
    assert_eq!(hint(held, &task), Err(Error::Unknown));
    // A privileged or absent port is no service, even beside the right digest.
    for port in [None, Some(0), Some(80), Some(1023)] {
        let mut low = port_grant(agent, runner, 65535);
        low.plan.service_port = port;
        assert!(!low.valid());
        assert_eq!(refused(&low, &task), Err(Error::Denied));
        assert_eq!(hint(&low, &task), Ok(None));
        assert!(!writer.private_launch(&low, &run, &spec).unwrap());
        assert_eq!(
            listed(writer, &[Arc::new(low), held.clone()]),
            json!([existing])
        );
    }
    let mut expired = port_grant(agent, runner, 65535);
    expired.expires_at = 1;
    assert_eq!(refused(&expired, &task), Err(Error::Unknown));
    assert_eq!(listed(writer, &[Arc::new(expired)]), json!([]));
    assert_eq!(refused(&g, "not-a-task"), Err(Error::Denied));
    // No refusal, hint or listing above spent the read or wrote anything.
    assert_eq!(before, fingerprint(writer));
    assert_eq!(
        writer.task_service(&g, &task, |_| false, |_, _| panic!("busy worker contacted")),
        Err(Error::ServiceBusy)
    );
    assert_eq!(before, fingerprint(writer));
    // Only the approved port is dispatched. Nothing else in the worker's
    // reply, including a port it names itself, reaches the caller.
    let result = writer
        .task_service(
            &g,
            &task,
            |_| true,
            |host, args| {
                assert_eq!(host, "host");
                assert_eq!(args, ["fetch", &format!("{cid}@1"), "65535"]);
                Ok(json!({"id":cid,"body":"pinned","port":8080,"headers":"hidden"}))
            },
        )
        .unwrap();
    assert_eq!(
        result,
        json!({"task_id":task,"plan_sha256":g.plan.plan_sha256,"port":65535,"untrusted_text":"pinned"})
    );
    assert_eq!(refused(&g, &task), Err(Error::Conflict));
    assert_eq!(
        refused(&port_grant(agent, runner, 8080), &task),
        Err(Error::Unknown)
    );
    assert_eq!(
        hint(&g, &task),
        Ok(Some(
            json!({"port":65535,"expires_at":lease,"access":"consumed"})
        ))
    );
    assert_eq!(
        listed(writer, &[held.clone(), own.clone()]),
        json!([entry(65535, "consumed"), existing])
    );
    // The lowest port, with a reply for another cell: spent, and no text.
    let low = Arc::new(port_grant(agent, runner, 1024));
    let next = "10ca1".repeat(6) + "ab";
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE tasks SET task_id=$2,plan_sha256=$3 WHERE task_id=$1",
            &[&task, &next, &low.plan.plan_sha256],
        )
        .unwrap();
    assert_eq!(refused(&g, &next), Err(Error::Unknown));
    assert_eq!(listed(writer, std::slice::from_ref(&own)), json!([]));
    assert_eq!(
        listed(writer, std::slice::from_ref(&low)),
        json!([entry(1024, "unused")])
    );
    assert_eq!(
        writer.task_service(
            &low,
            &next,
            |_| true,
            |_, args| {
                assert_eq!(args[2], "1024");
                Ok(json!({"id":"c-other","body":"secret"}))
            }
        ),
        Err(Error::Unavailable)
    );
    assert_eq!(refused(&low, &next), Err(Error::Conflict));
    assert_eq!(
        listed(writer, &[low, held.clone()]),
        json!([entry(1024, "consumed"), existing])
    );
    let mut db = writer.0.lock().unwrap();
    let rows = db
        .query(
            "SELECT state,host,cell_id FROM operations WHERE actor=$1 AND verb='task-service' ORDER BY seq",
            &[&agent],
        )
        .unwrap();
    let states: Vec<(String, String, String)> = rows
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    let row = |state: &str| (state.to_owned(), "host".to_owned(), cid.clone());
    assert_eq!(states, [row("ok"), row("unconfirmed")]);
}
