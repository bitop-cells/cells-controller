use super::*;
use crate::pg::{Launch, claim, finish};
use cells_core::secret::WORKLOAD;
use serde_json::json;
use std::{
    sync::Barrier,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

// Launch names include only the first 12 digits of the operation key.
fn key(cell: u16, op: u16) -> String {
    format!("48a0ce11{cell:04x}{op:020x}")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn run(writer: &Writer, policy: &Policy, cell: u16) -> Approval {
    let id = key(cell, 0);
    let name = format!("sandbox-{}", &id[..12]);
    let cid = format!("c-48a{cell:029x}");
    let host = policy.host.as_str();
    {
        let mut db = writer.0.lock().unwrap();
        let launch = Some(Launch {
            network: "none",
            name: &name,
        });
        claim(&mut db, &id, &policy.runner, 3, "run", None, None, launch).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &host, &cid],
        )
        .unwrap();
        finish(&mut db, &id, Some(host), Some(&cid), "ok", false, None).unwrap();
    }
    let now = now();
    Approval {
        approval_id: key(cell, 1),
        runner: policy.runner.clone(),
        workload: policy.workload.clone(),
        cell_id: cid,
        generation: 1,
        expires_at: now + 300,
        valid_until: now + 40,
    }
}

pub(in crate::pg) fn test_secrets(writer: &Writer) {
    let policy = Policy {
        version: 1,
        runner: "s48a-runner".into(),
        owner: "s48a-owner".into(),
        host: "s48a-host".into(),
        workload: WORKLOAD.into(),
    };
    let check = |a: &Approval, state: &str, request: Option<&str>| {
        assert_eq!(
            writer.secret_result(&policy, &a.approval_id).unwrap(),
            Some(json!({"approval": a, "state": state, "request_id": request}))
        );
    };
    let a = run(writer, &policy, 1);
    let b = run(writer, &policy, 2);
    let target = writer.secret_target(&policy, &a).unwrap();
    let other_target = writer.secret_target(&policy, &b).unwrap();
    let outsider = Policy {
        runner: "s48a-other".into(),
        ..policy.clone()
    };
    let other_owner = Policy {
        owner: "s48a-other-owner".into(),
        ..policy.clone()
    };
    let away = Policy {
        host: "s48a-away".into(),
        ..policy.clone()
    };
    let wrong_runner = Approval {
        runner: outsider.runner.clone(),
        ..a.clone()
    };
    let restarted = Approval {
        generation: 2,
        ..a.clone()
    };
    let expired = Approval {
        valid_until: now() - 1,
        ..a.clone()
    };
    assert!(writer.secret_target(&policy, &wrong_runner).is_none());
    assert!(writer.secret_target(&outsider, &wrong_runner).is_none());
    assert!(writer.secret_target(&away, &a).is_none());
    assert!(writer.secret_target(&policy, &restarted).is_none());
    assert!(!writer.approve_secret(&policy, &wrong_runner, &target));
    assert!(!writer.approve_secret(&policy, &expired, &target));
    assert!(!writer.approve_secret(&policy, &a, &other_target));
    assert!(
        writer
            .secret_result(&policy, &a.approval_id)
            .unwrap()
            .is_none()
    );
    assert!(!writer.consume_secret(&policy, &a, &target, &key(1, 2)));

    assert!(writer.approve_secret(&policy, &a, &target));
    check(&a, "approved", None);
    let replacement = |n| Approval {
        approval_id: key(1, n),
        ..a.clone()
    };
    assert!(!writer.approve_secret(&policy, &a, &target));
    assert!(!writer.approve_secret(&policy, &replacement(3), &target));
    for (n, wrong) in [(4, &outsider), (6, &other_owner), (8, &away)] {
        assert!(
            writer
                .secret_result(wrong, &a.approval_id)
                .unwrap()
                .is_none()
        );
        assert!(!writer.consume_secret(wrong, &a, &target, &key(1, n)));
        assert!(!writer.revoke_secret(wrong, &a, &key(1, n + 1)));
    }

    // Both Cells are live on the same host. Neither swapping the target nor
    // changing the metadata to match the other Cell can redirect the grant.
    let redirected = Approval {
        cell_id: b.cell_id.clone(),
        ..a.clone()
    };
    let drifted = Approval {
        expires_at: a.expires_at + 1,
        ..a.clone()
    };
    let extended = Approval {
        valid_until: a.valid_until + 1,
        ..a.clone()
    };
    assert!(!writer.consume_secret(&policy, &a, &other_target, &key(1, 10)));
    assert!(!writer.consume_secret(&policy, &redirected, &other_target, &key(1, 11)));
    assert!(!writer.consume_secret(&policy, &drifted, &target, &key(1, 12)));
    assert!(!writer.consume_secret(&policy, &extended, &target, &key(1, 13)));
    assert!(!writer.consume_secret(&policy, &a, &target, "48a"));
    assert!(!writer.consume_secret(&policy, &a, &target, &a.approval_id));
    assert!(!writer.consume_secret(&policy, &a, &target, &key(2, 0)));
    assert!(!writer.confirm_secret(&policy, &a, &key(1, 14)));

    // Lose the assignment after lookup and issuance, then restore it. A
    // refused dispatch must leave the original approval available.
    let move_assignment = |from: &str, to: &str| {
        let mut db = writer.0.lock().unwrap();
        assert_eq!(
            db.execute(
                "UPDATE assignments SET host=$1 WHERE id=$2 AND host=$3",
                &[&to, &a.cell_id, &from],
            )
            .unwrap(),
            1
        );
    };
    move_assignment(&policy.host, &away.host);
    assert!(writer.secret_target(&policy, &a).is_none());
    assert!(!writer.consume_secret(&policy, &a, &target, &key(1, 15)));
    move_assignment(&away.host, &policy.host);
    assert!(writer.secret_target(&policy, &a).is_some());
    check(&a, "approved", None);

    let first = key(1, 16);
    let second = key(1, 17);
    let start = Barrier::new(2);
    let consume = |request: &str| {
        start.wait();
        writer.consume_secret(&policy, &a, &target, request)
    };
    let winners = thread::scope(|scope| {
        let left = scope.spawn(|| consume(&first));
        let right = scope.spawn(|| consume(&second));
        (left.join().unwrap(), right.join().unwrap())
    });
    let (winner, loser) = match winners {
        (true, false) => (&first, &second),
        (false, true) => (&second, &first),
        _ => panic!("expected exactly one successful consume, got {winners:?}"),
    };

    // The worker answer was lost. Neither a retry nor a different request
    // can spend it again, and only the winning request can confirm it.
    check(&a, "unconfirmed", Some(winner));
    assert!(!writer.consume_secret(&policy, &a, &target, winner));
    assert!(!writer.consume_secret(&policy, &a, &target, &key(1, 18)));
    assert!(!writer.revoke_secret(&policy, &a, &key(1, 19)));
    assert!(!writer.confirm_secret(&policy, &a, loser));
    assert!(!writer.confirm_secret(&other_owner, &a, winner));
    assert!(!writer.confirm_secret(&policy, &drifted, winner));
    check(&a, "unconfirmed", Some(winner));
    assert!(writer.confirm_secret(&policy, &a, winner));
    check(&a, "verified", Some(winner));
    assert!(!writer.consume_secret(&policy, &a, &target, winner));
    assert!(!writer.consume_secret(&policy, &a, &target, &key(1, 20)));
    assert!(!writer.revoke_secret(&policy, &a, &key(1, 21)));
    assert!(!writer.approve_secret(&policy, &replacement(22), &target));

    assert!(writer.approve_secret(&policy, &b, &other_target));
    assert!(!writer.revoke_secret(&policy, &b, winner));
    check(&b, "approved", None);
    assert!(writer.revoke_secret(&policy, &b, &key(2, 2)));
    check(&b, "revoked", None);
    assert!(!writer.consume_secret(&policy, &b, &other_target, &key(2, 3)));
    let reissue = Approval {
        approval_id: key(2, 4),
        ..b.clone()
    };
    assert!(!writer.approve_secret(&policy, &reissue, &other_target));
    check(&b, "revoked", None);
    check(&a, "verified", Some(winner));

    // Let an issued approval expire with its lease still live. Only this
    // fixture needs a short window, and no private grant rows are modified.
    let fresh = run(writer, &policy, 3);
    let expiring = Approval {
        valid_until: now() + 2,
        ..fresh.clone()
    };
    let target = writer.secret_target(&policy, &expiring).unwrap();
    assert!(writer.approve_secret(&policy, &expiring, &target));
    check(&expiring, "approved", None);
    let deadline = UNIX_EPOCH + Duration::from_secs(expiring.valid_until);
    if let Ok(remaining) = deadline.duration_since(SystemTime::now()) {
        thread::sleep(remaining);
    }
    check(&expiring, "expired", None);
    assert!(!writer.consume_secret(&policy, &expiring, &target, &key(3, 2)));
    let renewed = Approval {
        approval_id: key(3, 3),
        ..fresh
    };
    assert!(!writer.approve_secret(&policy, &renewed, &target));
    check(&expiring, "expired", None);

    let other = Policy {
        runner: "s48a-racing".into(),
        ..policy.clone()
    };
    let race = run(writer, &other, 4);
    let target = writer.secret_target(&other, &race).unwrap();
    assert!(writer.approve_secret(&other, &race, &target));
    let start = Barrier::new(2);
    let (spent, revoked) = thread::scope(|scope| {
        let consume = scope.spawn(|| {
            start.wait();
            writer.consume_secret(&other, &race, &target, &key(4, 2))
        });
        start.wait();
        let revoke = writer.revoke_secret(&other, &race, &key(4, 3));
        (consume.join().unwrap(), revoke)
    });
    assert_ne!(spent, revoked);
    assert!(!writer.consume_secret(&other, &race, &target, &key(4, 4)));
    let state = writer
        .secret_result(&other, &race.approval_id)
        .unwrap()
        .unwrap();
    if spent {
        assert_eq!(state["state"], "unconfirmed");
        assert_eq!(state["request_id"], key(4, 2));
    } else {
        assert_eq!(state["state"], "revoked");
        assert!(state["request_id"].is_null());
    }
}
