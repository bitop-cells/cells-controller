use super::{Binding, Team};
use crate::pg::{Launch, Ledger, Writer, claim, claim_with_cost, finish};
use postgres::{Client, NoTls};
use serde_json::Value;
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

const TEAM: &str = "budget-race";
const RUNNERS: [&str; 2] = ["budget-race-a", "budget-race-b"];
const HOST: &str = "budget-race-host";
const CELL: &str = "c-47ca0000000000000000000000000001";

fn key(n: u32) -> String {
    format!("47ca{n:028x}")
}

fn connect(dir: &Path) -> Client {
    postgres::Config::new()
        .host_path(dir)
        .user("cells")
        .dbname("postgres")
        .options("-c lock_timeout=5000 -c statement_timeout=8000")
        .connect(NoTls)
        .unwrap()
}

fn short_timeout(dir: &Path) -> Client {
    let mut db = connect(dir);
    db.batch_execute("SET lock_timeout='250ms'").unwrap();
    db
}

// Sequence allocations are visible even for blocked or rolled-back inserts.
fn last_value(db: &mut impl postgres::GenericClient, table: &str, column: &str) -> i64 {
    db.query_one(
        "SELECT pg_sequence_last_value(pg_get_serial_sequence($1,$2)::regclass)",
        &[&table, &column],
    )
    .unwrap()
    .get(0)
}

fn reserve(db: &mut Client, runner: &str, id: &str) -> Result<(), Value> {
    let nano = cells_core::compute::Launch::parse(runner, &["--class", "nano"]).unwrap();
    claim_with_cost(
        db,
        id,
        runner,
        2,
        "run",
        Some(HOST),
        None,
        Launch::of(&["run", runner, "--class", "nano"]),
        Ok(nano.cost()),
    )
}

// Permit reads but force the charge insert to fail. A storage failure must
// roll back even the intent, so this same key can compete in the race.
fn rollback_claim(db: &mut Client, dir: &Path, id: &str) {
    let mut other = short_timeout(dir);
    let mut tx = db.transaction().unwrap();
    tx.batch_execute("LOCK TABLE team_charges IN SHARE MODE")
        .unwrap();
    let err = reserve(&mut other, RUNNERS[0], id).unwrap_err();
    tx.rollback().unwrap();
    assert_eq!(err["error"], "unable to record intent");
    let row = db
        .query_one(
            "SELECT EXISTS(SELECT FROM operations WHERE request_id=$1)
                 OR EXISTS(SELECT FROM activity WHERE request_id=$1)
                 OR EXISTS(SELECT FROM ownership WHERE request_id=$1)
                 OR EXISTS(SELECT FROM team_charges WHERE request_id=$1)",
            &[&id],
        )
        .unwrap();
    assert!(!row.get::<_, bool>(0), "partial claim survived rollback");
}

fn rollback_release(db: &mut Client, dir: &Path, id: &str) {
    let mut other = short_timeout(dir);
    let mut tx = db.transaction().unwrap();
    // Let finish write the terminal event, then block only the release.
    tx.query_one(
        "SELECT FROM ownership WHERE request_id=$1 AND released_at IS NULL
         AND cell_id IS NULL FOR UPDATE",
        &[&id],
    )
    .unwrap();
    let cursor = last_value(&mut tx, "activity", "cursor");
    let err = finish(&mut other, id, Some(HOST), None, "unconfirmed", true, None).unwrap_err();
    tx.rollback().unwrap();
    assert_eq!(err["error"], "outcome unconfirmed");
    assert_eq!(err["request_id"], id);
    assert_eq!(last_value(db, "activity", "cursor"), cursor + 1);

    // query_one also rejects any extra activity row for this request.
    let row = db
        .query_one(
            "SELECT p.verb='run' AND p.state='dispatched' AND p.finished_at IS NULL,
                    a.verb=p.verb AND a.state=p.state AND a.cursor=$2,
                    o.released_at IS NULL AND c.team=$3
             FROM operations p JOIN activity a USING (request_id)
             JOIN ownership o USING (request_id) JOIN team_charges c USING (request_id)
             WHERE request_id=$1",
            &[&id, &cursor, &TEAM],
        )
        .unwrap();
    assert!(row.get::<_, bool>(0), "terminal state persisted");
    assert!(row.get::<_, bool>(1), "dispatch event changed");
    assert!(row.get::<_, bool>(2), "active charge lost");
}

fn race(db: &mut Client, dir: &Path) -> [(&'static str, String); 2] {
    let a = (RUNNERS[0], key(1));
    let b = (RUNNERS[1], key(2));
    rollback_claim(db, dir, &a.1);

    let mut left = connect(dir);
    let mut right = connect(dir);
    let [left_pid, right_pid] = [&mut left, &mut right].map(|db| {
        db.query_one("SELECT pg_backend_pid()", &[])
            .unwrap()
            .get::<_, i32>(0)
    });
    let mut tx = db.transaction().unwrap();
    tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
        .unwrap();
    let before = last_value(&mut tx, "operations", "seq");
    let results = thread::scope(|scope| {
        let first = scope.spawn(|| reserve(&mut left, a.0, &a.1));
        let second = scope.spawn(|| reserve(&mut right, b.0, &b.1));
        // Both sessions must reach this transaction's accounting lock.
        let deadline = Instant::now() + Duration::from_secs(3);
        while tx
            .query_one(
                "SELECT count(DISTINCT waiting.pid) FROM pg_locks held JOIN pg_locks waiting
                 USING (locktype, database, classid, objid, objsubid)
                 WHERE held.pid=pg_backend_pid() AND held.locktype='advisory'
                   AND held.granted AND NOT waiting.granted AND waiting.pid IN ($1,$2)",
                &[&left_pid, &right_pid],
            )
            .unwrap()
            .get::<_, i64>(0)
            < 2
        {
            assert!(Instant::now() < deadline, "expected two competing claims");
            thread::sleep(Duration::from_millis(10));
        }
        // Waiting in the AFTER INSERT trigger would already have consumed seq.
        assert_eq!(last_value(&mut tx, "operations", "seq"), before);
        tx.rollback().unwrap();
        (first.join().unwrap(), second.join().unwrap())
    });
    assert_eq!(last_value(db, "operations", "seq"), before + 2);
    let (winner, loser, refusal) = match results {
        (Ok(()), Err(e)) => (a, b, e),
        (Err(e), Ok(())) => (b, a, e),
        other => panic!("expected one successful claim and one refusal, got {other:?}"),
    };
    assert_eq!(refusal["error"], "quota exceeded");
    assert_eq!(refusal["request_id"], loser.1.as_str());
    [winner, loser]
}

pub(crate) fn test_races(w: &Writer, dir: &Path) {
    let policy = [Team {
        team: TEAM.into(),
        cells: 1,
        vcpu: 1,
        memory_mib: 768,
        scratch_gib: 1,
        runners: RUNNERS
            .into_iter()
            .map(|runner| Binding {
                runner: runner.into(),
                owner: format!("{runner}-owner"),
            })
            .collect(),
    }];
    w.configure_budgets(Some(&policy)).unwrap();
    let mut ledger = Ledger(connect(dir));
    let db = &mut ledger.0;
    let [(winner, won), (loser, lost)] = race(db, dir);

    // Check charges separately from ownership so a stray row on either side fails.
    let charge = db
        .query_one(
            "SELECT request_id,team,vcpu=1 AND memory_mib=768 AND scratch_gib=1
             FROM team_charges WHERE request_id IN ($1,$2)",
            &[&won, &lost],
        )
        .unwrap();
    assert_eq!(charge.get::<_, &str>(0), won.as_str());
    assert_eq!(charge.get::<_, &str>(1), TEAM);
    assert!(charge.get::<_, bool>(2));
    let refused = db
        .query_one(
            "SELECT actor,verb,state,finished_at IS NOT NULL FROM operations WHERE request_id=$1",
            &[&lost],
        )
        .unwrap();
    assert_eq!(refused.get::<_, &str>(0), loser);
    assert_eq!(refused.get::<_, &str>(1), "run-refused");
    assert_eq!(refused.get::<_, &str>(2), "unconfirmed");
    assert!(refused.get::<_, bool>(3));

    let still_full = |db: &mut Client, n, state: &str| {
        let owner = db
            .query_one(
                "SELECT request_id,o.actor,p.state,o.cell_id,o.released_at IS NULL
                 FROM ownership o JOIN operations p USING (request_id)
                 WHERE request_id IN ($1,$2)",
                &[&won, &lost],
            )
            .unwrap();
        assert_eq!(owner.get::<_, &str>(0), won.as_str());
        assert_eq!(owner.get::<_, &str>(1), winner);
        assert_eq!(owner.get::<_, &str>(2), state);
        assert_eq!(
            owner.get::<_, Option<&str>>(3),
            (state == "ok").then_some(CELL)
        );
        assert!(owner.get::<_, bool>(4));
        w.configure_budgets(Some(&policy)).unwrap();
        assert!(w.configure_budgets(Some(&[])).is_err());
        assert_eq!(
            reserve(db, loser, &key(n)).unwrap_err()["error"],
            "quota exceeded"
        );
    };
    still_full(db, 3, "dispatched");
    finish(db, &won, Some(HOST), None, "unconfirmed", false, None).unwrap();
    ledger.observe(HOST, &[]).unwrap();
    let db = &mut ledger.0;
    still_full(db, 4, "unconfirmed");

    // A late confirmation identifies the Cell. Only a verified deletion
    // releases it, and the original refusal remains spent even with room.
    finish(db, &won, Some(HOST), Some(CELL), "ok", false, None).unwrap();
    let delete = key(5);
    claim(db, &delete, winner, 2, "delete", None, Some(CELL), None).unwrap();
    let pending_delete = |ledger: &mut Ledger, n, state: &str| {
        ledger
            .0
            .query_one(
                "SELECT FROM operations d JOIN ownership o USING (cell_id)
                 WHERE d.request_id=$1 AND d.verb='delete' AND d.host IS NULL AND d.state=$2
                   AND o.request_id=$3 AND o.host=$4",
                &[&delete, &state, &won, &HOST],
            )
            .unwrap();
        // Each empty inventory must actually remove a confirmed assignment.
        ledger.reserve(winner, HOST).unwrap();
        ledger.confirm(winner, HOST, CELL).unwrap();
        ledger.observe(HOST, &[]).unwrap();
        assert!(ledger.destination(CELL).unwrap().is_none());
        still_full(&mut ledger.0, n, "ok");
    };
    pending_delete(&mut ledger, 6, "dispatched");
    let db = &mut ledger.0;
    finish(db, &delete, None, Some(CELL), "unconfirmed", false, None).unwrap();
    pending_delete(&mut ledger, 7, "unconfirmed");
    let db = &mut ledger.0;
    finish(db, &delete, Some(HOST), Some(CELL), "ok", false, None).unwrap();
    assert_eq!(
        reserve(db, loser, &lost).unwrap_err()["error"],
        "request already recorded; check events"
    );
    let fresh = key(8);
    reserve(db, loser, &fresh).unwrap();

    // The unsent launch still blocks its teammate until release commits.
    rollback_release(db, dir, &fresh);
    assert_eq!(
        reserve(db, winner, &key(9)).unwrap_err()["error"],
        "quota exceeded"
    );
    finish(db, &fresh, Some(HOST), None, "unconfirmed", true, None).unwrap();
    w.configure_budgets(Some(&[])).unwrap();
    let ids: Vec<_> = (1..=9).map(key).collect();
    let history = db
        .query(
            "SELECT request_id,o.actor,c.team,o.released_at IS NOT NULL,
                    c.vcpu=1 AND c.memory_mib=768 AND c.scratch_gib=1
             FROM team_charges c FULL JOIN ownership o USING (request_id)
             WHERE request_id=ANY($1::text[]) ORDER BY request_id",
            &[&ids],
        )
        .unwrap();
    assert_eq!(history.len(), 2);
    for (row, (id, actor)) in history.iter().zip([(&won, winner), (&fresh, loser)]) {
        assert_eq!(row.get::<_, &str>(0), id.as_str());
        assert_eq!(row.get::<_, &str>(1), actor);
        assert_eq!(row.get::<_, &str>(2), TEAM);
        assert!(row.get::<_, bool>(3));
        assert!(row.get::<_, bool>(4));
    }
}
