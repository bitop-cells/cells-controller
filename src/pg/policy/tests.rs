use super::*;
use crate::pg::{Ledger, WorkspaceAgent, claim, finish, refuse_active_policy};
use cells_core::member::policy::Change;
use postgres::{Client, NoTls};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

const NAME: &str = "policy-runner";
const OWNER: &str = "policy-owner";
const HOST: &str = "policy-host";
const CELL: &str = "c-f9010000000000000000000000000001";

fn key(n: u32) -> String {
    format!("f941{n:028x}")
}
fn proposal(row: &Runner, n: u32, quota: u16, paused: bool) -> Claim {
    let t = now().unwrap();
    Claim {
        principal: "policy-admin".into(),
        request_id: key(n),
        login: "d".repeat(64),
        issued_at: t,
        ends_at: t + 5,
        command: Command::Apply {
            change: Change {
                observed_at: t,
                runner: row.clone(),
                quota,
                paused,
            },
        },
    }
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
fn queued(tx: &mut Transaction<'_>, n: i64) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while tx
        .query_one(
            "SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND NOT granted",
            &[],
        )
        .unwrap()
        .get::<_, i64>(0)
        < n
    {
        assert!(Instant::now() < deadline, "expected competing claims");
        thread::sleep(Duration::from_millis(10));
    }
}

// A third connection holds the audit lock until both operations are queued
// in known order. Neither side can rely on a process-local mutex for safety.
fn ordered<A: Send, B: Send>(
    dir: &Path,
    first: impl FnOnce() -> A + Send,
    second: impl FnOnce() -> B + Send,
) -> (A, B) {
    let mut guard = connect(dir);
    let mut tx = guard.transaction().unwrap();
    tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
        .unwrap();
    thread::scope(|scope| {
        let a = scope.spawn(first);
        queued(&mut tx, 1);
        let b = scope.spawn(second);
        queued(&mut tx, 2);
        tx.commit().unwrap();
        (a.join().unwrap(), b.join().unwrap())
    })
}

fn race(w: &Writer, dir: &Path, base: &[Runner], admin_first: bool) {
    let before = w.runner_policies(base).unwrap();
    let n = if admin_first { 40 } else { 50 };
    let pause = proposal(&before.runners[0], n, 2, true);
    let mut other = connect(dir);
    let write = || w.change_policy(base, &pause);
    let reserve = || {
        claim(
            &mut other,
            &key(n + 1),
            NAME,
            3,
            "run",
            Some(HOST),
            None,
            None,
        )
    };
    if admin_first {
        let (result, launch) = ordered(dir, write, reserve);
        assert!(result.unwrap().runners[0].paused);
        assert_eq!(launch.unwrap_err()["error"], "launches paused");
    } else {
        let (launch, result) = ordered(dir, reserve, write);
        launch.unwrap();
        assert_eq!(result, Err(Error::Conflict));
    }
}

fn confirmation_expires_while_waiting(w: &Writer, dir: &Path, base: &[Runner]) {
    let before = w.runner_policies(base).unwrap();
    let mut guard = connect(dir);
    let mut tx = guard.transaction().unwrap();
    tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
        .unwrap();
    let mut c = proposal(&before.runners[0], 300, 2, false);
    c.ends_at = c.issued_at + 1;
    thread::scope(|scope| {
        let write = scope.spawn(|| w.change_policy(base, &c));
        queued(&mut tx, 1);
        // The timer starts only once a real second connection is blocked.
        thread::sleep(Duration::from_millis(1050));
        tx.commit().unwrap();
        assert_eq!(write.join().unwrap(), Err(Error::Conflict));
    });
    let after = w.runner_policies(base).unwrap();
    assert_eq!(after.runners, before.runners);
    assert_eq!(after.history, before.history);
}

// An empty complete inventory releases a confirmed, expired launch. The
// administrator either records the old count first or must review again.
fn inventory_race(
    w: &Writer,
    ledger: &mut Ledger,
    dir: &Path,
    mut runner: Runner,
    admin_first: bool,
) {
    let n = if admin_first { 200 } else { 210 };
    runner.name = format!("expiry-{n}");
    let host = format!("expiry-worker-{n}");
    let cell = format!("c-{n:032x}");
    claim(
        &mut ledger.0,
        &key(n),
        &runner.name,
        3,
        "run",
        Some(&host),
        None,
        None,
    )
    .unwrap();
    finish(
        &mut ledger.0,
        &key(n),
        Some(&host),
        Some(&cell),
        "ok",
        false,
        None,
    )
    .unwrap();
    ledger
        .observe(&host, &[("temporary".into(), cell.clone())])
        .unwrap();
    // A correlated stale-generation refusal did not begin a deletion. It
    // costs no quota, never releases the existing guest on its own and
    // must not mask independent expiry from a later complete inventory.
    let refused = key(n + 3);
    claim(
        &mut ledger.0,
        &refused,
        &runner.name,
        3,
        "delete",
        Some(&host),
        Some(&cell),
        None,
    )
    .unwrap();
    crate::pg::finish_refused_transition(&mut ledger.0, &refused, "delete").unwrap();
    assert!(crate::pg::finish_refused_transition(&mut ledger.0, &refused, "delete").is_err());
    assert!(
        claim(
            &mut ledger.0,
            &refused,
            &runner.name,
            3,
            "delete",
            Some(&host),
            Some(&cell),
            None
        )
        .is_err()
    );
    let base = [runner];
    let view = || w.runner_policies(&base).unwrap();
    let before = view();
    assert_eq!(before.runners[0].used, 1);
    let policy = proposal(&before.runners[0], n + 1, 2, false);
    let write = || w.change_policy(&base, &policy);
    let expire = || ledger.observe(&host, &[]);
    if admin_first {
        let (result, released) = ordered(dir, write, expire);
        released.unwrap();
        let accepted = result.unwrap();
        assert_eq!(accepted.history[0].used, 1);
        assert_eq!(accepted.history[0].runner, base[0].name);
        assert_eq!(accepted.runners[0].used, 1);
        let after = view();
        assert_eq!(after.runners[0].used, 0);
        assert_eq!(after.history, accepted.history);
        w.change_policy(&base, &proposal(&after.runners[0], n + 2, 3, false))
            .unwrap();
    } else {
        let (released, result) = ordered(dir, expire, write);
        released.unwrap();
        assert_eq!(result, Err(Error::Conflict));
        assert_eq!(view().history, before.history);
        assert_eq!(view().runners[0], base[0]);
    }
}

pub(crate) fn test_policies(w: &Writer, ledger: &mut Ledger, dir: &Path) {
    let base = [Runner {
        name: NAME.into(),
        owner: OWNER.into(),
        network: "none".into(),
        maximum: 3,
        quota: 3,
        paused: false,
        revision: 0,
        used: 0,
    }];
    let view = || w.runner_policies(&base).unwrap();
    let row = || view().runners.remove(0);
    let submit = |c: &Claim| w.change_policy(&base, c);
    let cap = || w.runner_admission(NAME, 3).unwrap();
    let check_workspace = |quota: u16, used: u16| {
        let data = w
            .workspace(
                OWNER,
                &[WorkspaceAgent {
                    name: NAME.into(),
                    quota: 3,
                }],
            )
            .unwrap();
        assert_eq!(data["agents"][0]["quota"], quota);
        assert_eq!(data["agents"][0]["used"], used);
    };
    refuse_active_policy(&mut ledger.0).unwrap();
    assert_eq!(row(), base[0]);
    let first = proposal(&row(), 1, 2, false);
    let accepted = submit(&first).unwrap();
    assert_eq!(accepted.history.len(), 1);
    assert_eq!(accepted.history[0].by, "policy-admin");
    assert_eq!(accepted.history[0].previous_quota, 3);
    assert_eq!(accepted.history[0].quota, 2);
    assert_eq!(cap().quota, 2);
    check_workspace(2, 0);
    assert!(refuse_active_policy(&mut ledger.0).is_err());
    assert_eq!(submit(&first), Err(Error::Conflict));
    assert_eq!(
        submit(&proposal(&row(), 1, 1, false)),
        Err(Error::Conflict),
        "request ids survive a fresh review"
    );
    for (i, qty) in [0, 2, 4].into_iter().enumerate() {
        assert!(submit(&proposal(&row(), 10 + i as u32, qty, false)).is_err());
    }
    let mut stale = proposal(&row(), 14, 1, false);
    stale.ends_at = now().unwrap();
    assert!(submit(&stale).is_err());
    for field in ["owner", "network", "maximum", "name"] {
        let mut changed = base.clone();
        let r = &mut changed[0];
        match field {
            "owner" => r.owner = "other-owner".into(),
            "network" => r.network = "project".into(),
            "maximum" => r.maximum = 4,
            _ => r.name = "other".into(),
        }
        assert_eq!(w.runner_policies(&changed), Err(Error::Conflict));
    }
    assert_eq!(view().history, accepted.history);
    race(w, dir, &base, true);
    assert!(cap().paused);
    assert_eq!(cap().used, 0);
    submit(&proposal(&row(), 42, 2, false)).unwrap();
    race(w, dir, &base, false);
    assert!(!cap().paused);
    assert_eq!(cap().used, 1);
    // One unknown launch and one confirmed allocation with an ambiguous
    // ordinary deletion. Neither disappears when inventory is empty.
    let db = &mut ledger.0;
    finish(db, &key(51), Some(HOST), None, "unconfirmed", false, None).unwrap();
    claim(db, &key(52), NAME, 3, "run", Some(HOST), None, None).unwrap();
    finish(db, &key(52), Some(HOST), Some(CELL), "ok", false, None).unwrap();
    claim(
        db,
        &key(53),
        NAME,
        3,
        "delete",
        Some(HOST),
        Some(CELL),
        None,
    )
    .unwrap();
    finish(
        db,
        &key(53),
        Some(HOST),
        Some(CELL),
        "unconfirmed",
        false,
        None,
    )
    .unwrap();
    ledger.observe(HOST, &[]).unwrap();
    check_workspace(2, 2);
    // A later inventory on a different worker cannot turn a held charge
    // into authority over that worker's guest, or release the first disk.
    let other = "unrelated-host";
    ledger
        .observe(other, &[("replacement".into(), CELL.into())])
        .unwrap();
    assert!(
        !crate::pg::cell_access(&mut ledger.0, NAME, CELL)
            .unwrap()
            .owns
    );
    claim(
        &mut ledger.0,
        &key(56),
        "operator",
        0,
        "delete",
        Some(other),
        Some(CELL),
        None,
    )
    .unwrap();
    finish(
        &mut ledger.0,
        &key(56),
        Some(other),
        Some(CELL),
        "ok",
        false,
        None,
    )
    .unwrap();
    ledger.observe(other, &[]).unwrap();
    check_workspace(2, 2);
    assert_eq!(
        submit(&proposal(&row(), 54, 1, false)),
        Err(Error::Conflict)
    );
    assert!(
        claim(
            &mut ledger.0,
            &key(55),
            NAME,
            3,
            "create",
            Some(HOST),
            None,
            None
        )
        .is_err()
    );
    assert_eq!(cap().used, 2);
    let a = proposal(&row(), 60, 2, true);
    let b = proposal(&row(), 61, 3, false);
    submit(&a).unwrap();
    assert_eq!(submit(&b), Err(Error::Conflict));
    submit(&proposal(&row(), 62, 3, false)).unwrap();
    refuse_active_policy(&mut ledger.0).unwrap();
    assert_eq!(cap().quota, 3);
    check_workspace(3, 2);
    for i in 0..24 {
        submit(&proposal(
            &row(),
            100 + i,
            if i % 2 == 0 { 2 } else { 3 },
            false,
        ))
        .unwrap();
    }
    assert_eq!(view().history.len(), 20);
    assert_eq!(
        ledger
            .0
            .query_one("SELECT count(*) FROM runner_policy_events", &[])
            .unwrap()
            .get::<_, i64>(0),
        29
    );
    assert_eq!(
        ledger
            .0
            .query_one(
                "SELECT count(*) FROM activity WHERE actor='policy-admin'",
                &[]
            )
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    for admin_first in [true, false] {
        inventory_race(w, ledger, dir, base[0].clone(), admin_first);
    }
    confirmation_expires_while_waiting(w, dir, &base);
    refuse_active_policy(&mut ledger.0).unwrap();
}
