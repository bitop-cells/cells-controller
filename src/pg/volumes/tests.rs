use super::*;
use crate::pg::{Launch, claim, finish_refused_transition};
use cells_core::volume::MIB;

pub(in crate::pg) fn test_volumes(writer: &Writer) {
    let policy = Policy {
        version: 1,
        runner: "volume-runner".into(),
        owner: "alice".into(),
        host: "volume-host".into(),
        volume_id: format!("v-{}", "4".repeat(32)),
    };
    let c = Change {
        volume_id: policy.volume_id.clone(),
        cell_id: format!("c-{:032x}", 0x458100),
        generation: 1,
        revision: 1,
        expires_at: 1_900_000_000,
    };
    let actor = policy.runner.as_str();
    let host = policy.host.as_str();
    let cid = c.cell_id.as_str();
    // The first 12 characters and the launch name deliberately collide.
    let key = |n: u32| format!("45ccee440011{n:020x}");
    let name = format!("sandbox-{}", &key(0)[..12]);
    let launch = Some(Launch {
        network: "none",
        name: &name,
    });
    {
        let mut db = writer.0.lock().unwrap();
        claim(&mut db, &key(0), actor, 1, "run", None, None, launch).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &host, &cid],
        )
        .unwrap();
        finish(&mut db, &key(0), Some(host), Some(cid), "ok", false, None).unwrap();
    }
    assert!(writer.volume_target(&policy, &c).is_none(), "running Cell");
    {
        let mut db = writer.0.lock().unwrap();
        claim(
            &mut db,
            &key(1),
            actor,
            1,
            "stop",
            Some(host),
            Some(cid),
            None,
        )
        .unwrap();
        finish(&mut db, &key(1), Some(host), Some(cid), "ok", false, None).unwrap();
    }
    let target = writer.volume_target(&policy, &c).unwrap();
    for other in [
        Policy {
            runner: "other".into(),
            ..policy.clone()
        },
        Policy {
            host: "different".into(),
            ..policy.clone()
        },
    ] {
        assert!(writer.volume_target(&other, &c).is_none());
    }
    assert!(
        writer
            .volume_target(
                &policy,
                &Change {
                    generation: 2,
                    ..c.clone()
                }
            )
            .is_none()
    );
    {
        let mut db = writer.0.lock().unwrap();
        assert_eq!(
            claim(&mut db, &key(2), actor, 1, "run", None, None, launch).unwrap_err()["error"],
            "quota exceeded"
        );
        claim(
            &mut db,
            &key(3),
            actor,
            1,
            "start",
            Some(host),
            Some(cid),
            None,
        )
        .unwrap();
        finish_refused_transition(&mut db, &key(3), "start").unwrap();
        // A duplicate launch can be refused before dispatch even for an
        // operator. It must keep its audit evidence without becoming a
        // second possible source of this Cell's filesystem or network.
        for (n, who, op) in [
            (8, "operator", "clone"),
            (9, "operator", "run"),
            (10, "other-runner", "create"),
        ] {
            let denied = key(n);
            claim(&mut db, &denied, who, 1, op, None, None, launch).unwrap();
            finish(
                &mut db,
                &denied,
                Some(host),
                None,
                "unconfirmed",
                true,
                None,
            )
            .unwrap();
            let row = db
                .query_one(
                    "SELECT verb,launch_name,network,NOT EXISTS (
                    SELECT FROM ownership WHERE request_id=$1 AND released_at IS NULL)
                 FROM operations WHERE request_id=$1",
                    &[&denied],
                )
                .unwrap();
            assert_eq!(row.get::<_, String>(0), format!("{op}-refused"));
            assert_eq!(row.get::<_, String>(1), name);
            assert_eq!(row.get::<_, String>(2), "none");
            assert!(row.get::<_, bool>(3));
            assert!(claim(&mut db, &denied, who, 1, op, None, None, launch).is_err());
        }
        assert!(
            claim(
                &mut db,
                &key(3),
                actor,
                1,
                "start",
                Some(host),
                Some(cid),
                None
            )
            .is_err()
        );
    }
    assert!(
        writer.volume_target(&policy, &c).is_some(),
        "proven non-dispatch cannot shadow a stopped Cell"
    );
    let attached = Volume {
        volume_id: c.volume_id.clone(),
        revision: 2,
        clean: true,
        size_mib: MIB,
        attached_to: Some(c.cell_id.clone()),
        last_request_id: Some(key(4)),
    };
    let ack = writer.change_volume(&policy, &target, Action::Attach, &c, &key(4), || {
        assert!(writer.0.try_lock().is_ok());
        Some(attached.clone())
    });
    assert_eq!(ack, Some(attached.clone()));
    assert!(
        writer
            .change_volume(&policy, &target, Action::Attach, &c, &key(4), || panic!(
                "replayed"
            ))
            .is_none()
    );
    let detach = Change {
        revision: 2,
        ..c.clone()
    };
    assert!(
        writer
            .change_volume(&policy, &target, Action::Detach, &detach, &key(5), || Some(
                attached
            ))
            .is_none()
    );
    {
        let mut db = writer.0.lock().unwrap();
        for (n, verb, state) in [
            (2, "run-refused", "unconfirmed"),
            (3, "start-unsent", "unconfirmed"),
            (4, "volume-attach", "ok"),
            (5, "volume-detach", "unconfirmed"),
        ] {
            let row = db
                .query_one(
                    "SELECT verb,state,launch_name,network FROM operations WHERE request_id=$1",
                    &[&key(n)],
                )
                .unwrap();
            assert_eq!(row.get::<_, String>(0), verb);
            assert_eq!(row.get::<_, String>(1), state);
            if n == 2 {
                assert_eq!(row.get::<_, String>(2), name);
                assert_eq!(row.get::<_, String>(3), "none");
            }
        }
        // An ambiguous start is different. Even the earlier valid target
        // cannot dispatch while the ledger has no proof of a stopped Cell.
        claim(
            &mut db,
            &key(6),
            actor,
            1,
            "start",
            Some(host),
            Some(cid),
            None,
        )
        .unwrap();
        finish(
            &mut db,
            &key(6),
            Some(host),
            Some(cid),
            "unconfirmed",
            false,
            None,
        )
        .unwrap();
    }
    assert!(writer.volume_target(&policy, &c).is_none());
    assert!(
        writer
            .change_volume(
                &policy,
                &target,
                Action::Detach,
                &detach,
                &key(7),
                || panic!("stale target")
            )
            .is_none()
    );
}
