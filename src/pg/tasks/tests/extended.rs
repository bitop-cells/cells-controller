use super::*;
use cells_core::compute::Launch;

fn grant(suffix: &str) -> Grant {
    let manifest = format!(
        r#"{{"revision":"{}","sha256":"{}","runner":"long-runner","steps":["test.sh"],"artifacts":["out.txt"]{suffix}}}"#,
        "2".repeat(40),
        "3".repeat(64)
    );
    let mut plan: Value = serde_json::from_str(&manifest).unwrap();
    plan["project"] = json!("long-project");
    plan["plan_sha256"] = json!(hash(manifest.as_bytes()));
    parse(json!({"owner":"owner","agent":"long-agent","expires_at":4102444800_i64,"plan":plan}))
        .unwrap()
}

fn extended() -> Grant {
    grant(r#","max_lease_seconds":7200"#)
}

#[test]
fn lease_cap_requires_its_own_offline_manifest() {
    let old = grant("");
    assert!(old.valid());
    assert!(json!(&old.plan).get("max_lease_seconds").is_none());
    let mut long = extended();
    assert!(long.valid());
    assert_ne!(long.plan.plan_sha256, old.plan.plan_sha256);
    long.plan.max_lease_seconds = None;
    assert!(!long.valid());
    for bad in [
        r#","max_lease_seconds":3600"#,
        r#","max_lease_seconds":7201"#,
        r#","service_port":8080,"max_lease_seconds":7200"#,
        r#","service_port":9000,"max_lease_seconds":7200"#,
    ] {
        assert!(!grant(bad).valid());
    }
}

fn submit(writer: &Writer, g: &Grant, task: &str, ttl: u32) -> Result<Value> {
    writer.task(
        Access::Agent(g),
        "POST",
        &[],
        Some(task),
        json!({"task_id":task,"plan_sha256":g.plan.plan_sha256,
            "resources":{"class":"nano","image":"busybox","ttl":ttl}}),
    )
}
fn claim(writer: &Writer, g: &Grant) -> Result<Value> {
    writer.task(
        Access::Worker(g),
        "POST",
        &["claim"],
        None,
        json!({"plan_sha256":g.plan.plan_sha256,"cooperative":true,"extended_lease":true}),
    )
}

pub(super) fn exercise(writer: &Writer) {
    let g = extended();
    let old = grant("");
    let mut shorter = extended();
    // Enough time for 7200 seconds but no start allowance.
    shorter.expires_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 7229;
    let first = "11ab".repeat(8);
    let second = "11ac".repeat(8);
    let task = "11ad".repeat(8);
    let check = |id: &str| {
        writer
            .task(Access::Agent(&g), "GET", &[id], None, json!({}))
            .unwrap()
    };
    assert_eq!(submit(writer, &old, &first, 3601), Err(Error::Denied));
    assert_eq!(
        submit(writer, &service_grant(), &first, 7200),
        Err(Error::Denied)
    );
    assert_eq!(submit(writer, &g, &first, 7201), Err(Error::Denied));
    assert_eq!(submit(writer, &shorter, &first, 7200), Err(Error::Denied));
    assert_eq!(claim(writer, &old), Err(Error::Denied));
    for id in [&first, &second] {
        assert_eq!(submit(writer, &g, id, 7200).unwrap()["state"], "queued");
    }
    assert_eq!(submit(writer, &g, &task, 3601).unwrap()["state"], "queued");
    for flag in ["cooperative", "extended_lease"] {
        let mut b = json!({"plan_sha256":g.plan.plan_sha256});
        b[flag] = json!(true);
        assert_eq!(
            writer.task(Access::Worker(&g), "POST", &["claim"], None, b),
            Err(Error::Denied)
        );
    }
    // Periodic maintenance respects the original grant, even with no worker.
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE tasks SET expires_at=now()+interval '7215 seconds' WHERE task_id=$1",
            &[&first],
        )
        .unwrap();
    writer.maintain_tasks().unwrap();
    assert_eq!(check(&first)["state"], "cancelled");
    assert_eq!(check(&second)["state"], "queued");
    // A grant shortened after admission retires just the task that no longer
    // fits. The worker claims the next task on the same request.
    let claimed = claim(writer, &shorter).unwrap()["task"].clone();
    assert_eq!(claimed["task_id"], task);
    assert_eq!(claimed["resources"]["ttl"], 3601);
    assert_eq!(claim(writer, &g).unwrap()["task"], Value::Null);
    let retired = check(&second);
    assert_eq!(retired["state"], "cancelled");
    assert_eq!(retired["cleanup"], "not_needed");
    assert_eq!(retired["events"].as_array().unwrap().len(), 2);
    assert_eq!(submit(writer, &shorter, &second, 7200).unwrap(), retired);

    let run = "11ae".repeat(8);
    let delete = "11af".repeat(8);
    let spec = Launch::parse(
        &format!("job-{}", &run[..12]),
        &["--class", "nano", "--ttl", "3601"],
    )
    .unwrap();
    let allowed = |grant: &Grant| writer.extended_launch(grant, &run, &spec).unwrap();
    assert!(!allowed(&g));
    writer
        .task(
            Access::Worker(&shorter),
            "POST",
            &[&task, "journal"],
            None,
            json!({"claim_id":claimed["claim_id"],"run":run,"delete":delete}),
        )
        .unwrap();
    assert!(allowed(&shorter));
    assert!(!allowed(&old));
    assert!(!writer.private_launch(&g, &run, &spec).unwrap());
    let alternate_key = format!("{}{}", &run[..12], "0".repeat(20));
    assert!(!writer.extended_launch(&g, &alternate_key, &spec).unwrap());
    for change in [
        |g: &mut Grant| g.owner = "other".into(),
        |g: &mut Grant| g.agent = "other".into(),
        |g: &mut Grant| g.plan.runner = "other".into(),
        |g: &mut Grant| g.plan.plan_sha256 = "a".repeat(64),
        |g: &mut Grant| g.plan.service_port = Some(8080),
        |g: &mut Grant| g.plan.service_port = Some(9000),
        |g: &mut Grant| g.plan.max_lease_seconds = None,
    ] {
        let mut other = extended();
        change(&mut other);
        assert!(!allowed(&other));
    }
    for change in [
        |s: &mut Launch| s.network = "private".into(),
        |s: &mut Launch| s.network = "packages".into(),
        |s: &mut Launch| s.lease_seconds = 3600,
        |s: &mut Launch| s.lease_seconds = 7200,
        |s: &mut Launch| s.name = "unrelated".into(),
        |s: &mut Launch| s.resources.memory_mib = 1024,
        |s: &mut Launch| s.image = "ubuntu:24.04".into(),
    ] {
        let mut other = spec.clone();
        change(&mut other);
        assert!(!writer.extended_launch(&g, &run, &other).unwrap());
    }
    shorter.expires_at -= 4000;
    assert!(!allowed(&shorter));
    for column in ["expires_at", "deadline"] {
        let change = |seconds: i32| {
            writer.0.lock().unwrap().execute(
            &format!("UPDATE tasks SET {column}=now()+$2::int*interval '1 second' WHERE task_id=$1"),
            &[&task,&seconds]).unwrap()
        };
        change(3600);
        assert!(!allowed(&g));
        change(3700);
        assert!(allowed(&g));
    }
    let stop = writer
        .task(
            Access::Agent(&g),
            "POST",
            &[&task, "cancel"],
            Some(&task),
            json!({"allow_running":true}),
        )
        .unwrap();
    assert_eq!(stop["cancel_requested"], true);
    assert!(!allowed(&g));
    // The same journal and cancellation fence apply all the way to cleanup.
    // An absent receipt must leave this task unconfirmed.
    writer
        .task(
            Access::Worker(&g),
            "POST",
            &[&task, "finish"],
            None,
            json!({"claim_id":claimed["claim_id"],"report":null}),
        )
        .unwrap();
    assert_eq!(check(&task)["cleanup"], "unconfirmed");
    assert!(!allowed(&g));
}
