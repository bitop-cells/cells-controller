use super::*;
use crate::pg::{Launch, claim, finish};
use std::sync::Barrier;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

const RUNNER: &str = "r50af-runner";
const HOST: &str = "r50af-host";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// Sandbox names use only the first 12 digits of the launch key.
fn request(cell: u16, op: u16) -> String {
    format!("50afce11{cell:04x}{op:020x}")
}

fn run(writer: &Writer, cell: u16, expires_at: u64) -> (Pair, Target, Receipt) {
    let pair = Pair {
        version: 1,
        owner: "r50af-owner".into(),
        runner: RUNNER.into(),
        host: HOST.into(),
        sender: format!("50afa{cell:059x}"),
        recipient: format!("50afb{cell:059x}"),
    };
    let id = request(cell, 0);
    let name = format!("sandbox-{}", &id[..12]);
    let cid = format!("c-50af{cell:028x}");
    let launch = Some(Launch {
        network: "none",
        name: &name,
    });
    {
        let mut db = writer.0.lock().unwrap();
        claim(&mut db, &id, RUNNER, 3, "run", None, None, launch).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &HOST, &cid],
        )
        .unwrap();
        finish(&mut db, &id, Some(HOST), Some(&cid), "ok", false, None).unwrap();
    }
    let target = writer.handoff_target(&pair, &cid).unwrap();
    assert_eq!(target.cell(), cid);
    assert_eq!(target.name(), name);
    let binding = request(cell, 1);
    let bound = writer
        .bind_handoff(&pair, &binding, &target, expires_at)
        .unwrap();
    assert_eq!(bound.request_id, binding);
    assert_eq!(bound.role, Role::Owner);
    assert_eq!(bound.revision, 1);
    charged(writer, &target);
    (pair, target, bound)
}

fn charged(writer: &Writer, target: &Target) {
    assert_eq!(writer.runner_admission(RUNNER, 3).unwrap().used, 1);
    let row = writer
        .0
        .lock()
        .unwrap()
        .query_one(
            "SELECT actor FROM ownership WHERE request_id=$1 AND cell_id=$2
             AND host=$3 AND released_at IS NULL",
            &[&target.launch.launch_key, &target.cell(), &HOST],
        )
        .unwrap();
    assert_eq!(row.get::<_, String>(0), RUNNER);
}

fn release(writer: &Writer, cell: u16, target: &Target) {
    charged(writer, target);
    let id = request(cell, 0xffff);
    let cid = target.cell();
    let mut db = writer.0.lock().unwrap();
    claim(
        &mut db,
        &id,
        RUNNER,
        3,
        "delete",
        Some(HOST),
        Some(cid),
        None,
    )
    .unwrap();
    finish(&mut db, &id, Some(HOST), Some(cid), "ok", false, None).unwrap();
    assert_eq!(
        db.execute(
            "DELETE FROM assignments WHERE host=$1 AND id=$2",
            &[&HOST, &cid],
        )
        .unwrap(),
        1
    );
    drop(db);
    assert_eq!(writer.runner_admission(RUNNER, 3).unwrap().used, 0);
}

fn rejected<T: std::fmt::Debug>(result: Result<T>) {
    assert!(
        matches!(
            result,
            Err(Error::Denied | Error::Conflict | Error::Unknown)
        ),
        "expected refusal, got {result:?}"
    );
}

pub(in crate::pg) fn test_handoff(writer: &Writer) {
    use Operation::{Accept, Cancel, Exec, Offer, Revoke};
    use Role::{Owner, Recipient, Sender};

    let (pair, target, bound) = run(writer, 1, now() + 300);
    let apply = |n, role, revision, operation| {
        let change = Change {
            role,
            binding_id: bound.request_id.clone(),
            revision,
            request_id: request(1, n),
            operation,
        };
        let live = (!matches!(change.operation, Revoke)).then_some(&target);
        writer.handoff_apply(&pair, &change, live)
    };
    let status = |role, state, revision| {
        let s = writer.handoff_status(&pair, role).unwrap();
        assert_eq!(s.state, state);
        assert_eq!(s.revision, revision);
        charged(writer, &target);
        s
    };
    let recover = |role, receipt: &Receipt| {
        assert_eq!(receipt.role, role);
        assert_eq!(
            &writer
                .handoff_result(&pair, role, &receipt.request_id)
                .unwrap(),
            receipt
        );
    };
    let digest = "50af".repeat(16);
    let exec = || Exec {
        command_sha256: digest.clone(),
    };
    let offer = || Offer { until: now() + 60 };
    let accept = |id: &str| Accept {
        offer_id: id.into(),
    };
    let cancel = |id: &str| Cancel {
        offer_id: id.into(),
    };

    recover(Owner, &bound);
    assert!(!status(Sender, State::Sender, 1).blocked);
    rejected(apply(2, Recipient, 1, exec()));
    rejected(apply(3, Recipient, 1, offer()));
    rejected(apply(4, Sender, 1, Offer { until: now() - 1 }));
    rejected(apply(5, Sender, 1, Offer { until: now() + 180 }));

    // While offered, neither agent can execute. Only the sender can withdraw.
    let first = apply(6, Sender, 1, offer()).unwrap();
    assert_eq!(first.revision, 2);
    let id = first.request_id.as_str();
    assert_eq!(
        status(Recipient, State::Offered, 2).offer_id.as_deref(),
        Some(id)
    );
    rejected(apply(7, Sender, 2, exec()));
    rejected(apply(8, Recipient, 2, exec()));
    rejected(apply(9, Sender, 2, accept(id)));
    rejected(apply(10, Recipient, 2, cancel(id)));
    assert_eq!(apply(11, Sender, 2, cancel(id)).unwrap().revision, 3);
    assert_eq!(status(Sender, State::Sender, 3).offer_id, None);

    // Simulate a stalled worker, then confirm a nonzero exit without moving authority.
    let pending = apply(12, Sender, 3, exec()).unwrap();
    assert_eq!(pending.action, Action::Exec);
    assert_eq!(pending.outcome, Outcome::Unconfirmed);
    assert_eq!(pending.command_sha256.as_ref(), Some(&digest));
    assert_eq!(pending.exit_code, None);
    assert_eq!(pending.revision, 3);
    assert!(status(Sender, State::Sender, 3).blocked);
    recover(Sender, &pending);
    rejected(writer.handoff_result(&pair, Recipient, &pending.request_id));
    rejected(apply(13, Sender, 3, exec()));
    rejected(apply(14, Sender, 3, offer()));
    let confirmed = writer.confirm_handoff(&pair, &pending, 17).unwrap();
    assert_eq!(confirmed.request_id, pending.request_id);
    assert_eq!(confirmed.revision, 3);
    assert_eq!(confirmed.command_sha256, pending.command_sha256);
    assert_eq!(confirmed.exit_code, Some(17));
    assert_ne!(confirmed.outcome, pending.outcome);
    assert!(!status(Sender, State::Sender, 3).blocked);
    recover(Sender, &confirmed);

    let second = apply(15, Sender, 3, offer()).unwrap();
    assert_eq!(second.revision, 4);
    rejected(apply(16, Recipient, 4, accept(id)));
    rejected(apply(17, Sender, 4, cancel(id)));
    let gate = Barrier::new(2);
    let race = |n| {
        gate.wait();
        apply(n, Recipient, 4, accept(&second.request_id))
    };
    let results = thread::scope(|scope| {
        let a = scope.spawn(|| race(18));
        let b = scope.spawn(|| race(19));
        (a.join().unwrap(), b.join().unwrap())
    });
    let (accepted, winner, loser) = match results {
        (Ok(r), Err(_)) => (r, 18, 19),
        (Err(_), Ok(r)) => (r, 19, 18),
        other => panic!("expected exactly one acceptance, got {other:?}"),
    };
    assert_eq!(accepted.request_id, request(1, winner));
    assert_eq!(accepted.revision, 5);
    assert_eq!(status(Recipient, State::Recipient, 5).offer_id, None);
    recover(Recipient, &accepted);
    // Even if the loser saw a busy writer, its request can never claim the offer.
    rejected(apply(loser, Recipient, 4, accept(&second.request_id)));
    rejected(writer.handoff_result(&pair, Recipient, &request(1, loser)));
    rejected(writer.handoff_result(&pair, Sender, &accepted.request_id));

    // Reuse the sender's preflight target with both stale and current revisions.
    rejected(apply(20, Sender, 3, exec()));
    rejected(apply(21, Sender, 5, exec()));
    rejected(apply(22, Recipient, 4, exec()));
    let stalled = apply(23, Recipient, 5, exec()).unwrap();
    assert_eq!(stalled.outcome, Outcome::Unconfirmed);
    assert_eq!(stalled.revision, 5);
    assert!(status(Recipient, State::Recipient, 5).blocked);
    rejected(apply(24, Recipient, 5, exec()));
    let revoked = apply(25, Owner, 5, Revoke).unwrap();
    assert_eq!(revoked.revision, 6);
    status(Owner, State::Revoked, 6);
    rejected(apply(26, Sender, 6, exec()));
    rejected(apply(27, Recipient, 6, exec()));
    recover(Owner, &revoked);
    recover(Recipient, &stalled);

    release(writer, 1, &target);
    recover(Owner, &bound);
    recover(Sender, &confirmed);
    recover(Recipient, &accepted);
    recover(Recipient, &stalled);
    recover(Owner, &revoked);
    rejected(writer.handoff_result(&pair, Sender, &stalled.request_id));

    // The offer must fit the lease. A renamed assignment invalidates a cached target.
    let (pair, target, bound) = run(writer, 2, now() + 60);
    let mut change = Change {
        role: Sender,
        binding_id: bound.request_id,
        revision: 1,
        request_id: request(2, 2),
        operation: Offer { until: now() + 90 },
    };
    rejected(writer.handoff_apply(&pair, &change, Some(&target)));
    assert_eq!(
        writer
            .0
            .lock()
            .unwrap()
            .execute(
                "UPDATE assignments SET name='sandbox-50afdeadbeef' WHERE id=$1 AND host=$2",
                &[&target.cell(), &HOST],
            )
            .unwrap(),
        1
    );
    rejected(writer.handoff_target(&pair, target.cell()));
    assert!(writer.handoff_status(&pair, Sender).unwrap().blocked);
    change.request_id = request(2, 3);
    change.operation = exec();
    rejected(writer.handoff_apply(&pair, &change, Some(&target)));
    release(writer, 2, &target);

    // A real worker response belongs to the admitted revision, even if
    // the owner withdrew access while the guest was still working.
    let (pair, target, bound) = run(writer, 3, now() + 250);
    let change = Change {
        role: Sender,
        binding_id: bound.request_id.clone(),
        revision: 1,
        request_id: request(3, 2),
        operation: exec(),
    };
    let pending = writer.handoff_apply(&pair, &change, Some(&target)).unwrap();
    let revoke = Change {
        role: Owner,
        binding_id: bound.request_id,
        revision: 1,
        request_id: request(3, 3),
        operation: Revoke,
    };
    writer.handoff_apply(&pair, &revoke, None).unwrap();
    let mut withdrawn = writer.handoff_status(&pair, Sender).unwrap();
    assert_eq!(withdrawn.state, State::Revoked);
    assert_eq!(withdrawn.revision, 2);
    assert!(withdrawn.blocked);
    let original = writer.confirm_handoff(&pair, &pending, 0).unwrap();
    assert_eq!(original.revision, 1);
    assert_eq!(original.outcome, Outcome::Confirmed);
    withdrawn.blocked = false;
    assert_eq!(writer.handoff_status(&pair, Sender).unwrap(), withdrawn);
    rejected(writer.cancel_unsent_handoff(&pair, &pending));
    rejected(writer.confirm_handoff(&pair, &pending, 1));
    assert_eq!(
        writer
            .handoff_result(&pair, Sender, &change.request_id)
            .unwrap(),
        original
    );
    release(writer, 3, &target);

    // Reject the receipt write after the operations update. The transaction
    // rolls back both, then records uncertainty without unlocking the Cell.
    let (pair, target, bound) = run(writer, 4, now() + 250);
    let mut change = Change {
        role: Sender,
        binding_id: bound.request_id,
        revision: 1,
        request_id: request(4, 2),
        operation: exec(),
    };
    let pending = writer.handoff_apply(&pair, &change, Some(&target)).unwrap();
    writer
        .0
        .lock()
        .unwrap()
        .batch_execute(
            "ALTER TABLE handoff_receipts ADD CONSTRAINT fail_confirmation
         CHECK (body::jsonb->>'outcome' <> 'confirmed') NOT VALID",
        )
        .unwrap();
    let failure = writer.confirm_handoff(&pair, &pending, 0);
    {
        let mut db = writer.0.lock().unwrap();
        db.batch_execute("ALTER TABLE handoff_receipts DROP CONSTRAINT fail_confirmation")
            .unwrap();
        assert_eq!(failure, Err(Error::Unavailable));
        let row = db
            .query_one(
                "SELECT state FROM operations WHERE request_id=$1 AND finished_at IS NOT NULL",
                &[&pending.request_id],
            )
            .unwrap();
        assert_eq!(row.get::<_, String>(0), "unconfirmed");
    }
    assert_eq!(
        writer
            .handoff_result(&pair, Sender, &change.request_id)
            .unwrap(),
        pending
    );
    assert!(writer.handoff_status(&pair, Sender).unwrap().blocked);
    change.request_id = request(4, 3);
    change.operation = offer();
    rejected(writer.handoff_apply(&pair, &change, Some(&target)));
    release(writer, 4, &target);
}
