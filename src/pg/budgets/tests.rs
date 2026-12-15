use super::*;
use crate::pg::{Ledger, claim, claim_with_cost, finish, operate, refuse_active_budgets};
use crate::router::Router;
use postgres::{Client, NoTls};
use std::path::Path;

const ACTOR: &str = "budget-owner-a";
const HOST: &str = "budget-private";
const CELL: &str = "c-47bb0000000000000000000000000001";

fn key(n: u32) -> String {
    format!("47bb{n:028x}")
}

fn team(name: &str, runner: &str) -> Team {
    Team {
        team: name.into(),
        cells: 2,
        vcpu: 3,
        memory_mib: 2048,
        scratch_gib: 5,
        runners: vec![Binding {
            runner: runner.into(),
            owner: "member-a".into(),
        }],
    }
}

#[test]
fn each_limit_is_inclusive_and_accounts_for_the_vm() {
    let t = team("north", ACTOR);
    let spec = Launch::parse(
        "sample",
        &[
            "--class", "nano", "--memory", "1Gi", "--cpu", "2", "--disk", "4Gi",
        ],
    )
    .unwrap();
    let cost = spec.cost();
    assert_eq!(
        cost,
        Resources {
            vcpu: 2,
            memory_mib: 1280,
            scratch_gib: 4
        }
    );
    let nano = Used {
        cells: 1,
        vcpu: 1,
        memory_mib: 768,
        scratch_gib: 1,
    };
    assert!(t.fits(nano, cost));
    for used in [
        Used { cells: 2, ..nano },
        Used { vcpu: 2, ..nano },
        Used {
            memory_mib: 896,
            ..nano
        },
        Used {
            scratch_gib: 2,
            ..nano
        },
    ] {
        assert!(!t.fits(used, cost), "{used:?}");
    }
    let large = Launch::parse("big", &["--class", "large"]).unwrap();
    assert!(!t.fits(Used::default(), large.cost()));
}

#[test]
fn legacy_clone_cannot_skip_agent_accounting() {
    let dir = tempfile::tempdir().unwrap();
    let router = Router {
        dir: dir.path(),
        hosts: &[],
        send: &|_, _| panic!("unauthorized dispatch"),
        legacy: None,
    };
    let args = ["request", &key(15), "clone", "base", "next"];
    assert_eq!(
        operate(dir.path(), &args, None, &router, None, (ACTOR, 2)).unwrap_err()["error"],
        "operator only"
    );
}

fn legacy_guard(db: &mut Client) {
    let mut tx = db.transaction().unwrap();
    tx.execute(
        "INSERT INTO operations (request_id,actor,verb,state) VALUES ($1,$2,'create','dispatched')",
        &[&key(10), &ACTOR],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO ownership(request_id,actor) VALUES ($1,$2)",
        &[&key(10), &ACTOR],
    )
    .unwrap();
    let err = tx.commit().unwrap_err();
    assert_eq!(err.as_db_error().unwrap().message(), "missing team charge");
    assert!(
        db.query_opt("SELECT FROM operations WHERE request_id=$1", &[&key(10)])
            .unwrap()
            .is_none()
    );
}

#[cfg(feature = "policy")]
fn pause(w: &Writer, paused: bool) {
    use cells_core::member::policy::{Change, Claim, Command, Runner};
    use std::time::{SystemTime, UNIX_EPOCH};
    let base = [Runner {
        name: ACTOR.into(),
        owner: "member-a".into(),
        network: "none".into(),
        maximum: 2,
        quota: 2,
        paused: false,
        used: 0,
        revision: 0,
    }];
    let prior = w.runner_policies(&base).unwrap();
    let issued_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let changed = w
        .change_policy(
            &base,
            &Claim {
                principal: "budget-admin".into(),
                login: "b".repeat(64),
                request_id: key(if paused { 21 } else { 22 }),
                issued_at,
                ends_at: issued_at + 5,
                command: Command::Apply {
                    change: Change {
                        observed_at: prior.observed_at,
                        runner: prior.runners[0].clone(),
                        quota: 2,
                        paused,
                    },
                },
            },
        )
        .unwrap();
    assert_eq!(changed.runners[0].paused, paused);
}

pub(crate) fn test_budgets(w: &Writer, dir: &Path) {
    let mut ledger = Ledger(
        postgres::Config::new()
            .host_path(dir)
            .user("cells")
            .dbname("postgres")
            .connect(NoTls)
            .unwrap(),
    );
    let db = &mut ledger.0;
    let north = team("north", ACTOR);
    let south = team("south", "budget-owner-b");
    let both = [north.clone(), south.clone()];
    let spec = Launch::parse("budget-demo", &["--class", "micro"]).unwrap();
    let add = |db: &mut Client, n: u32, quota: u16, cost| {
        claim_with_cost(
            db,
            &key(n),
            ACTOR,
            quota,
            "create",
            Some(HOST),
            None,
            crate::pg::Launch::of(&["create", "budget-demo", "--class", "micro"]),
            cost,
        )
    };

    refuse_active_budgets(db).unwrap();
    w.configure_budgets(None).unwrap();
    // Admission before enrollment has no team charge. An operator must
    // drain the old reservation before enabling the team.
    add(db, 1, 2, Ok(spec.cost())).unwrap();
    assert!(w.configure_budgets(Some(&both)).is_err());
    finish(db, &key(1), None, None, "unconfirmed", true, None).unwrap();
    w.configure_budgets(Some(&both)).unwrap();
    let revision = current(db).unwrap().0;
    let ledger_id = w.budget_ledger().unwrap();
    assert_eq!(ledger_id.len(), 32);
    assert!(db.execute("DELETE FROM team_budget_ledger", &[]).is_err());
    assert_eq!(w.budget_ledger().unwrap(), ledger_id);
    w.configure_budgets(Some(&both)).unwrap();
    assert_eq!(current(db).unwrap().0, revision);
    assert!(w.configure_budgets(None).is_err());
    assert!(refuse_active_budgets(db).is_err());
    legacy_guard(db);
    #[cfg(feature = "policy")]
    {
        pause(w, true);
        let (cap, fits) = w.preview_admission(ACTOR, 2, &spec).unwrap();
        assert!(cap.paused && fits);
        for (n, cost) in [(23, Ok(spec.cost())), (24, Err("invalid filter"))] {
            assert_eq!(add(db, n, 2, cost).unwrap_err()["error"], "launches paused");
        }
        assert_eq!(north.used(db).unwrap(), Used::default());
        pause(w, false);
    }
    assert_eq!(
        add(db, 2, 2, Err("no matching site")).unwrap_err()["error"],
        "no matching site"
    );
    assert_eq!(
        add(db, 2, 2, Ok(spec.cost())).unwrap_err()["error"],
        "request already recorded; check events"
    );
    assert_eq!(north.used(db).unwrap(), Used::default());

    add(db, 3, 2, Ok(spec.cost())).unwrap();
    let nano = Launch::parse("budget-other", &["--class", "nano"]).unwrap();
    let (cap, fits) = w.preview_admission(ACTOR, 1, &nano).unwrap();
    assert!(cap.blocked() && fits);
    assert_eq!(
        add(db, 4, 1, Ok(nano.cost())).unwrap_err()["error"],
        "quota exceeded"
    );
    let (cap, fits) = w.preview_admission(ACTOR, 2, &spec).unwrap();
    assert!(!cap.blocked() && !fits);
    assert_eq!(
        add(db, 5, 2, Ok(spec.cost())).unwrap_err()["error"],
        "quota exceeded"
    );
    assert_eq!(
        north.used(db).unwrap(),
        Used {
            cells: 1,
            vcpu: 1,
            memory_mib: 1280,
            scratch_gib: 4
        }
    );
    // The other team's changes advance the version without reassigning
    // this charge. A change to the charged team itself is refused.
    w.configure_budgets(Some(std::slice::from_ref(&north)))
        .unwrap();
    {
        let mut tx = db.transaction().unwrap();
        check_history(&mut tx, std::slice::from_ref(&north)).unwrap();
        assert!(check_history(&mut tx, &[]).is_err());
        assert!(
            check_history(
                &mut tx,
                &[Team {
                    cells: 3,
                    ..north.clone()
                }]
            )
            .is_err()
        );
        tx.rollback().unwrap();
    }
    assert!(current(db).unwrap().0 > revision);
    let mut changed_owner = north.clone();
    changed_owner.runners[0].owner = "member-b".into();
    for changed in [
        Team {
            cells: 3,
            ..north.clone()
        },
        changed_owner,
        south,
    ] {
        assert!(w.configure_budgets(Some(&[changed])).is_err());
    }
    assert!(
        db.execute(
            "UPDATE team_charges SET vcpu=2 WHERE request_id=$1",
            &[&key(3)]
        )
        .is_err()
    );
    assert!(
        db.execute(
            "DELETE FROM team_budget_versions WHERE revision=$1",
            &[&revision]
        )
        .is_err()
    );

    // A disconnected deletion followed by an empty host inventory
    // cannot release the budget. A confirmed deletion can.
    finish(db, &key(3), Some(HOST), Some(CELL), "ok", false, None).unwrap();
    ledger.reserve("budget-demo", HOST).unwrap();
    ledger.confirm("budget-demo", HOST, CELL).unwrap();
    let db = &mut ledger.0;
    claim(
        db,
        &key(6),
        ACTOR,
        2,
        "delete",
        Some(HOST),
        Some(CELL),
        None,
    )
    .unwrap();
    finish(
        db,
        &key(6),
        Some(HOST),
        Some(CELL),
        "unconfirmed",
        false,
        None,
    )
    .unwrap();
    ledger.observe(HOST, &[]).unwrap();
    let db = &mut ledger.0;
    assert_eq!(north.used(db).unwrap().cells, 1);
    assert!(!w.preview_admission(ACTOR, 2, &spec).unwrap().1);
    finish(db, &key(6), Some(HOST), Some(CELL), "ok", false, None).unwrap();
    assert!(w.preview_admission(ACTOR, 2, &spec).unwrap().1);
    assert_eq!(north.used(db).unwrap(), Used::default());
    add(db, 7, 2, Ok(spec.cost())).unwrap();
    finish(
        db,
        &key(7),
        Some(HOST),
        Some("c-47bb0000000000000000000000000002"),
        "ok",
        false,
        None,
    )
    .unwrap();
    ledger.observe(HOST, &[]).unwrap();
    assert_eq!(north.used(&mut ledger.0).unwrap(), Used::default());
    w.configure_budgets(Some(&[])).unwrap();
    w.configure_budgets(None).unwrap();
    refuse_active_budgets(&mut ledger.0).unwrap();
}
