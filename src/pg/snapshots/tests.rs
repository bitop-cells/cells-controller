use super::*;
use crate::pg::{Launch, claim, finish};
use cells_core::snapshot::{Image, MIB, RETENTION};

pub(in crate::pg) fn test_snapshots(writer: &Writer) {
    let policy = Policy {
        version: 1,
        runner: "s46a4-runner".into(),
        owner: "s46a4-owner".into(),
        host: "s46a4-host".into(),
        snapshot_id: format!("s-46a4{}", "a".repeat(28)),
    };
    let initial = Save {
        snapshot_id: policy.snapshot_id.clone(),
        cell_id: format!("c-46a4{}", "c".repeat(28)),
        generation: 1,
        revision: 1,
        expires_at: 1_900_000_000,
    };
    let actor = policy.runner.as_str();
    let host = policy.host.as_str();
    let cid = initial.cell_id.as_str();
    let key = |n: u32| format!("46a4ce110001{n:020x}");
    let name = format!("sandbox-{}", &key(0)[..12]);
    {
        let mut db = writer.0.lock().unwrap();
        let launch = Some(Launch {
            network: "none",
            name: &name,
        });
        claim(&mut db, &key(0), actor, 1, "run", None, None, launch).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &host, &cid],
        )
        .unwrap();
        finish(&mut db, &key(0), Some(host), Some(cid), "ok", false, None).unwrap();
    }
    let transition = |n, verb: &str| {
        let mut db = writer.0.lock().unwrap();
        let id = key(n);
        claim(&mut db, &id, actor, 1, verb, Some(host), Some(cid), None).unwrap();
        finish(&mut db, &id, Some(host), Some(cid), "ok", false, None).unwrap();
    };
    assert!(
        writer.snapshot_source(&policy, &initial).is_none(),
        "running Cell"
    );
    transition(1, "stop");
    let stale = writer.snapshot_source(&policy, &initial).unwrap();
    assert_eq!(stale.name(), name);
    for other in [
        Policy {
            runner: "s46a4-other".into(),
            ..policy.clone()
        },
        Policy {
            host: "s46a4-away".into(),
            ..policy.clone()
        },
    ] {
        assert!(other.valid());
        assert!(writer.snapshot_source(&other, &initial).is_none());
    }

    // A restart invalidates the lookup even once the Cell is stopped again.
    for (n, verb) in [(2, "start"), (4, "stop")] {
        transition(n, verb);
        let request = key(n + 1);
        let change = Mutation::Save(&stale, &initial);
        let ack = writer.change_snapshot(&policy, change, &request, || panic!("stale source"));
        assert!(ack.is_none());
        let mut db = writer.0.lock().unwrap();
        assert!(
            db.query_opt("SELECT 1 FROM operations WHERE request_id=$1", &[&request])
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(writer.runner_admission(actor, 1).unwrap().used, 1);

    let save = Save {
        generation: 2,
        ..initial.clone()
    };
    let source = writer.snapshot_source(&policy, &save).unwrap();
    let change = || Mutation::Save(&source, &save);
    let lost = key(6);
    let bad = key(7);
    let good = key(8);
    let created_at = save.expires_at - 1;
    let saved = Slot {
        snapshot_id: save.snapshot_id.clone(),
        revision: save.revision + 1,
        source: Some(Image {
            cell_id: save.cell_id.clone(),
            generation: save.generation,
            sha256: "46a4".repeat(16),
            size_mib: MIB,
            created_at,
            expires_at: created_at + RETENTION,
        }),
        last_request_id: Some(good.clone()),
    };
    // The same well-formed receipt only confirms the request that produced it.
    for (request, receipt, expected) in [
        (&lost, None, None),
        (&bad, Some(&saved), None),
        (&good, Some(&saved), Some(&saved)),
    ] {
        let mut sent = false;
        let ack = writer.change_snapshot(&policy, change(), request, || {
            sent = true;
            let mut db = writer.0.try_lock().unwrap();
            let row = db
                .query_one(
                    "SELECT state FROM operations WHERE request_id=$1",
                    &[request],
                )
                .unwrap();
            assert_eq!(row.get::<_, String>(0), "dispatched");
            receipt.cloned()
        });
        assert!(sent);
        assert_eq!(ack.as_ref(), expected);
        let replay = writer.change_snapshot(&policy, change(), request, || panic!("replayed save"));
        assert!(replay.is_none());
    }

    transition(9, "delete");
    {
        let mut db = writer.0.lock().unwrap();
        assert_eq!(
            db.execute(
                "DELETE FROM assignments WHERE id=$1 AND host=$2",
                &[&cid, &host],
            )
            .unwrap(),
            1
        );
    }
    assert!(writer.snapshot_source(&policy, &save).is_none());
    let admit = |prefix: &str| {
        let token = format!("{prefix}{}", "0".repeat(20));
        let name = format!("sandbox-{prefix}");
        let mut db = writer.0.lock().unwrap();
        claim(
            &mut db,
            &token,
            actor,
            1,
            "run",
            Some(host),
            None,
            Some(Launch {
                network: "none",
                name: &name,
            }),
        )
        .unwrap();
        token
    };
    let release_unsent = |token: &str| {
        finish(
            &mut writer.0.lock().unwrap(),
            token,
            Some(host),
            None,
            "unconfirmed",
            true,
            None,
        )
        .unwrap();
    };
    let cloned = admit("46a4ce110002");
    let mut altered = saved.clone();
    altered.source.as_mut().unwrap().sha256 = "aa".repeat(32);
    assert!(altered.valid() && !writer.bind_snapshot_launch(&policy, &altered, &cloned));
    let mut other = policy.clone();
    other.owner = "another".into();
    assert!(!writer.bind_snapshot_launch(&other, &saved, &cloned));
    assert!(writer.bind_snapshot_launch(&policy, &saved, &cloned));
    assert!(!writer.bind_snapshot_launch(&policy, &saved, &cloned));
    release_unsent(&cloned);
    let select = Select {
        snapshot_id: saved.snapshot_id.clone(),
        revision: saved.revision,
    };
    let delete = key(10);
    let empty = Slot {
        snapshot_id: select.snapshot_id.clone(),
        revision: select.revision + 1,
        source: None,
        last_request_id: Some(delete.clone()),
    };
    let ack = writer.change_snapshot(&policy, Mutation::Delete(&select), &delete, || {
        Some(empty.clone())
    });
    assert_eq!(ack, Some(empty));
    let stale = admit("46a4ce110003");
    assert!(!writer.bind_snapshot_launch(&policy, &saved, &stale));
    release_unsent(&stale);
    assert_eq!(writer.runner_admission(actor, 1).unwrap().used, 0);

    let mut db = writer.0.lock().unwrap();
    for (request, verb, cell, state) in [
        (&lost, "snapshot-save", Some(cid), "unconfirmed"),
        (&bad, "snapshot-save", Some(cid), "unconfirmed"),
        (&good, "snapshot-save", Some(cid), "ok"),
        (&delete, "snapshot-delete", None, "ok"),
    ] {
        let row = db
            .query_one(
                "SELECT actor,verb,host,cell_id,state,finished_at IS NOT NULL,
                        ARRAY(SELECT state FROM activity WHERE request_id=$1 ORDER BY cursor)
                 FROM operations WHERE request_id=$1",
                &[request],
            )
            .unwrap();
        assert_eq!(row.get::<_, String>(0), actor);
        assert_eq!(row.get::<_, String>(1), verb);
        assert_eq!(row.get::<_, String>(2), host);
        assert_eq!(row.get::<_, Option<String>>(3).as_deref(), cell);
        assert_eq!(row.get::<_, String>(4), state);
        assert!(row.get::<_, bool>(5));
        assert_eq!(row.get::<_, Vec<String>>(6), ["dispatched", state]);
    }
}
