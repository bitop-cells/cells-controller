use super::*;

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
}
