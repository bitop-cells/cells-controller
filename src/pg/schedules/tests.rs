use super::*;
use crate::pg::{Launch, claim, finish, history};
use std::sync::Barrier;
use std::thread;

const RUNNER: &str = "r53ad-runner";
const HOST: &str = "r53ad-host";
const CELL: &str = "c-53ad53ad53ad53ad53ad53ad53ad53ad";

fn request(n: u16) -> String {
    format!("53adce110001{n:020x}")
}

// Move the whole timeline together, preserving the delay of any earlier admission.
fn open_window(writer: &Writer, b: &Binding, number: u64) {
    writer
        .schedule_tx(|tx| {
            let (mut s, _) = load(tx, b)?;
            let interval = s.plan.interval_seconds;
            let start = clock(tx)? - number * interval;
            s.started_at = Some(start);
            for run in &mut s.runs {
                let due = start + run.number * interval;
                run.admitted_at = run.admitted_at.map(|at| due + (at - run.due_at));
                run.due_at = due;
            }
            save(tx, &s)
        })
        .unwrap();
}

fn operation(writer: &Writer, request: &str, verb: &str, states: &[&str]) {
    let mut db = writer.0.lock().unwrap();
    let rows = history(&mut db, 0, Some(request)).unwrap();
    let op = &rows[0];
    let last = *states.last().unwrap();
    assert_eq!(op["request_id"], request);
    assert_eq!(op["actor"], RUNNER);
    assert_eq!(op["verb"], verb);
    assert_eq!(op["host"], HOST);
    assert_eq!(op["id"], CELL);
    assert_eq!(op["state"], last);
    assert_eq!(op["finished_at"].is_null(), last == "dispatched");

    let events = db
        .query(
            "SELECT actor,verb,host,cell_id,state FROM activity
             WHERE request_id=$1 ORDER BY cursor",
            &[&request],
        )
        .unwrap();
    assert_eq!(events.len(), states.len());
    for (row, &state) in events.iter().zip(states) {
        assert_eq!(row.get::<_, &str>(0), RUNNER);
        assert_eq!(row.get::<_, &str>(1), verb);
        assert_eq!(row.get::<_, &str>(2), HOST);
        assert_eq!(row.get::<_, &str>(3), CELL);
        assert_eq!(row.get::<_, &str>(4), state);
    }
}

pub(in crate::pg) fn test_schedules(writer: &Writer, _dir: &std::path::Path) {
    use Error::{Conflict, Denied, Invalid};
    use RunState::*;

    let launch = request(0);
    let name = format!("sandbox-{}", &launch[..12]);
    let ledger: String = {
        let mut db = writer.0.lock().unwrap();
        let spec = Launch {
            name: &name,
            network: "none",
        };
        claim(&mut db, &launch, RUNNER, 1, "run", None, None, Some(spec)).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &HOST, &CELL],
        )
        .unwrap();
        finish(&mut db, &launch, Some(HOST), Some(CELL), "ok", false, None).unwrap();
        db.query_one("SELECT ledger_id FROM schedule_ledger", &[])
            .unwrap()
            .get(0)
    };
    let expires_at = writer.schedule_tx(clock).unwrap() + 3600;
    let binding = |id, count| Binding {
        plan: Plan {
            schedule_id: request(id),
            cell_id: CELL.into(),
            generation: 1,
            expires_at,
            workload: "probe".into(),
            command_sha256: "53ad".repeat(16),
            interval_seconds: 60,
            count,
        },
        runner: RUNNER.into(),
        owner: "r53ad-owner".into(),
        host: HOST.into(),
        pins: [0x53; 32],
    };
    let enroll = |b: &Binding| writer.enroll_schedule(&ledger, Some(b));
    let begin = |b: &Binding, start: &str| {
        enroll(b).unwrap();
        let s = writer.start_schedule(b, start).unwrap();
        assert_eq!(s.start_request_id.as_deref(), Some(start));
    };
    let status = |b: &Binding, state, runs: &[RunState]| {
        let s = writer.schedule_status(b).unwrap();
        assert_eq!(s.state, state);
        assert_eq!(s.runs.iter().map(|r| r.state).collect::<Vec<_>>(), runs);
        assert_eq!(writer.runner_admission(RUNNER, 1).unwrap().used, 1);
        s
    };
    let retire = || {
        writer.enroll_schedule(&ledger, None).unwrap();
        writer.require_no_schedule().unwrap();
    };

    // A restart must match the ledger, live generation and pinned approval.
    let first = binding(10, 2);
    let next = binding(20, 2);
    writer.require_no_schedule().unwrap();
    assert_eq!(writer.enroll_schedule(&launch, Some(&first)), Err(Denied));
    let mut stale = first.clone();
    stale.plan.generation += 1;
    assert_eq!(enroll(&stale), Err(Denied));
    enroll(&first).unwrap();
    assert!(writer.require_no_schedule().is_err());
    assert_eq!(writer.schedule_target(&stale), Err(Denied));
    let mut changed = first.clone();
    changed.pins[0] ^= 1;
    assert_eq!(enroll(&changed), Err(Denied));
    assert_eq!(writer.schedule_status(&changed), Err(Denied));
    assert_eq!(writer.start_schedule(&changed, &request(11)), Err(Denied));
    status(&first, State::Approved, &[]);
    assert_eq!(writer.schedule_target(&first).unwrap(), name);
    assert_eq!(writer.start_schedule(&first, &launch), Err(Conflict));
    assert_eq!(
        writer.start_schedule(&first, &first.plan.schedule_id),
        Err(Invalid)
    );

    let first_start = request(11);
    let active = writer.start_schedule(&first, &first_start).unwrap();
    assert!(writer.require_no_schedule().is_err());
    assert_eq!(writer.start_schedule(&first, &first_start), Err(Conflict));
    assert_eq!(writer.start_schedule(&first, &request(12)), Err(Conflict));
    assert_eq!(writer.schedule_due(&first).unwrap(), None);
    assert_eq!(writer.admit_schedule(&first, 1, || true), Err(Conflict));
    assert_eq!(enroll(&next), Err(Conflict));
    assert_eq!(writer.enroll_schedule(&launch, None), Err(Denied));
    enroll(&first).unwrap();
    assert_eq!(status(&first, State::Active, &[Pending, Pending]), active);

    // Only explicit withdrawal can retire an active plan. The ID stays spent.
    retire();
    assert_eq!(writer.schedule_status(&first), Err(Denied));
    assert_eq!(enroll(&first), Err(Conflict));
    let row = writer
        .0
        .lock()
        .unwrap()
        .query_one(
            "SELECT receipt FROM runner_schedules WHERE schedule_id=$1 AND retired_at IS NOT NULL",
            &[&first.plan.schedule_id],
        )
        .unwrap();
    let retired = Status::parse(row.get(0)).unwrap();
    assert_eq!(retired.state, State::Blocked);
    assert_eq!(retired.runs[0].state, Blocked);
    assert_eq!(retired.runs[1].state, Cancelled);

    // A worker that already observed a due run still loses to cancellation.
    let start = request(21);
    let cancel = request(22);
    begin(&next, &start);
    open_window(writer, &next, 1);
    let due = writer.schedule_due(&next).unwrap().unwrap();
    assert_eq!(
        writer.cancel_schedule(&next, &first_start, &cancel),
        Err(Conflict)
    );
    assert_eq!(writer.cancel_schedule(&next, &start, &start), Err(Conflict));
    let cancelled = writer.cancel_schedule(&next, &start, &cancel).unwrap();
    assert_eq!(cancelled.cancel_request_id.as_ref(), Some(&cancel));
    assert_eq!(
        writer.admit_schedule(&next, due.number, || true),
        Err(Conflict)
    );
    assert_eq!(status(&next, State::Cancelled, &[Cancelled; 2]), cancelled);
    operation(writer, &start, "schedule-start", &["ok"]);
    operation(writer, &cancel, "schedule-cancel", &["ok"]);
    retire();

    // Skip both elapsed windows. Recheck the assignment at actual dequeue.
    let b = binding(30, 4);
    begin(&b, &request(31));
    open_window(writer, &b, 3);
    assert_eq!(writer.admit_schedule(&b, 1, || true), Err(Conflict));
    assert_eq!(writer.schedule_due(&b).unwrap().unwrap().number, 3);
    let pending = status(&b, State::Active, &[Missed, Missed, Pending, Pending]);
    assert_eq!(writer.schedule_target(&b).unwrap(), name);
    let rename = |name: &str| {
        writer
            .schedule_tx(|tx| {
                let changed = tx.execute(
                    "UPDATE assignments SET name=$1 WHERE id=$2 AND host=$3",
                    &[&name, &CELL, &HOST],
                )?;
                check(changed == 1)
            })
            .unwrap();
    };
    rename("sandbox-53adbad00001");
    assert_eq!(writer.schedule_target(&b), Err(Denied));
    assert_eq!(writer.admit_schedule(&b, 3, || true), Err(Denied));
    rename(&name);

    // Failing the final freshness check rolls back the receipt, claim and audit.
    let mut checked = false;
    let result = writer.admit_schedule(&b, 3, || {
        checked = true;
        false
    });
    assert!(checked);
    assert_eq!(result, Err(Conflict));
    assert_eq!(writer.schedule_status(&b).unwrap(), pending);
    let row = writer
        .0
        .lock()
        .unwrap()
        .query_one(
            "SELECT NOT EXISTS (SELECT FROM operations WHERE actor=$1 AND verb='exec')
                AND NOT EXISTS (SELECT FROM activity WHERE actor=$1 AND verb='exec')
                AND NOT EXISTS (SELECT FROM scheduled_checks WHERE schedule_id=$2)",
            &[&RUNNER, &b.plan.schedule_id],
        )
        .unwrap();
    assert!(row.get::<_, bool>(0));

    // A confirmed nonzero result consumes just its own slot.
    let failed = writer.admit_schedule(&b, 3, || true).unwrap();
    writer.finish_schedule(&b, &failed, Some(17)).unwrap();
    let s = status(&b, State::Active, &[Missed, Missed, Failed, Pending]);
    assert_eq!(s.runs[2].exit_code, Some(17));
    assert_eq!(writer.schedule_due(&b).unwrap(), None);
    open_window(writer, &b, 4);
    let passed = writer.admit_schedule(&b, 4, || true).unwrap();
    writer.finish_schedule(&b, &passed, Some(0)).unwrap();
    let done = status(&b, State::Completed, &[Missed, Missed, Failed, Passed]);
    assert_eq!(done.runs[3].exit_code, Some(0));
    assert_eq!(writer.schedule_due(&b).unwrap(), None);
    operation(writer, &failed, "exec", &["dispatched", "ok"]);
    operation(writer, &passed, "exec", &["dispatched", "ok"]);
    retire();

    // Request cancellation at the last freshness check, while admission holds
    // the writer. The scope joins the canceller only after admission commits.
    let b = binding(40, 2);
    let start = request(41);
    begin(&b, &start);
    open_window(writer, &b, 1);
    let admitted = thread::scope(|scope| {
        writer
            .admit_schedule(&b, 1, || {
                scope.spawn(|| {
                    writer.cancel_schedule(&b, &start, &request(42)).unwrap();
                });
                true
            })
            .unwrap()
    });
    let cancelled = status(&b, State::Cancelled, &[Running, Cancelled]);
    assert_eq!(cancelled.runs[0].operation_id.as_ref(), Some(&admitted));
    writer.finish_schedule(&b, &admitted, Some(0)).unwrap();
    status(&b, State::Cancelled, &[Passed, Cancelled]);
    assert_eq!(
        writer.finish_schedule(&b, &admitted, Some(1)),
        Err(Conflict)
    );
    operation(writer, &admitted, "exec", &["dispatched", "ok"]);
    retire();

    // Competing dequeues share one writer and can dispatch the slot only once.
    let b = binding(50, 2);
    begin(&b, &request(51));
    open_window(writer, &b, 1);
    let gate = Barrier::new(2);
    let race = || {
        gate.wait();
        writer.admit_schedule(&b, 1, || true)
    };
    let results = thread::scope(|scope| {
        let a = scope.spawn(race);
        let b = scope.spawn(race);
        (a.join().unwrap(), b.join().unwrap())
    });
    let lost = match results {
        (Ok(id), Err(Conflict)) | (Err(Conflict), Ok(id)) => id,
        other => panic!("expected one admission, got {other:?}"),
    };
    let running = status(&b, State::Active, &[Running, Pending]);
    assert_eq!(running.runs[0].operation_id.as_ref(), Some(&lost));
    operation(writer, &lost, "exec", &["dispatched"]);

    // Startup cannot infer a lost worker answer or reopen the remaining slots.
    open_window(writer, &b, 2);
    assert_eq!(writer.schedule_due(&b).unwrap(), None);
    enroll(&b).unwrap();
    let blocked = status(&b, State::Blocked, &[Unconfirmed, Cancelled]);
    assert_eq!(blocked.runs[0].operation_id.as_ref(), Some(&lost));
    assert_eq!(writer.finish_schedule(&b, &lost, Some(0)), Err(Conflict));
    enroll(&b).unwrap();
    assert_eq!(writer.schedule_due(&b).unwrap(), None);
    assert_eq!(writer.admit_schedule(&b, 1, || true), Err(Conflict));
    assert_eq!(writer.admit_schedule(&b, 2, || true), Err(Conflict));
    assert_eq!(writer.start_schedule(&b, &request(52)), Err(Conflict));
    assert_eq!(writer.schedule_status(&b).unwrap(), blocked);
    retire();
    assert_eq!(enroll(&b), Err(Conflict));

    // Delete after preflight. Keep the receipt and history, release only the Cell.
    let b = binding(60, 2);
    begin(&b, &request(61));
    open_window(writer, &b, 1);
    assert_eq!(writer.schedule_target(&b).unwrap(), name);
    let due = writer.schedule_due(&b).unwrap().unwrap();
    assert_eq!(writer.runner_admission(RUNNER, 1).unwrap().used, 1);
    {
        let delete = request(62);
        let mut db = writer.0.lock().unwrap();
        claim(
            &mut db,
            &delete,
            RUNNER,
            1,
            "delete",
            Some(HOST),
            Some(CELL),
            None,
        )
        .unwrap();
        finish(&mut db, &delete, Some(HOST), Some(CELL), "ok", false, None).unwrap();
        assert_eq!(
            db.execute(
                "DELETE FROM assignments WHERE id=$1 AND host=$2",
                &[&CELL, &HOST],
            )
            .unwrap(),
            1
        );
    }
    assert_eq!(writer.runner_admission(RUNNER, 1).unwrap().used, 0);
    assert_eq!(writer.schedule_target(&b), Err(Denied));
    assert_eq!(writer.admit_schedule(&b, due.number, || true), Err(Denied));
    writer.block_schedule(&b, due.number).unwrap();
    assert_eq!(writer.schedule_status(&b).unwrap().state, State::Blocked);
    retire();
    operation(writer, &lost, "exec", &["dispatched", "unconfirmed"]);
}
