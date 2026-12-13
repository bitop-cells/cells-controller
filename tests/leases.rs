use cells_controller::{Action, Error, Simulator};
use cells_core::{CellSpec, Host, Isolation, Resources, State};
use rusqlite::Connection;
use std::{
    cell::Cell as Clock,
    path::Path,
    sync::{Arc, Barrier},
    thread,
};

fn spec() -> CellSpec {
    serde_json::from_str(include_str!("../../cells-core/examples/cell.json")).unwrap()
}
fn fleet() -> Vec<Host> {
    vec![Host {
        id: "host-a".into(),
        accepting: true,
        supports: vec![Isolation::Microvm],
        available: spec().resources,
    }]
}
fn objects(path: &Path) -> Vec<String> {
    let db = Connection::open(path).unwrap();
    let mut stmt = db
        .prepare("SELECT kind FROM objects ORDER BY kind")
        .unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn stopped_keeps_disks_delete_reclaims_everything_even_on_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("state.db");
    let mut sim = Simulator::init(&db, &fleet(), || 100).unwrap();
    let cell = sim.create("key", spec()).unwrap();
    let stopped = sim.change(&cell.id, 1, Action::Stop).unwrap();
    assert_eq!(stopped.state, State::Stopped);
    assert_eq!(objects(&db), ["root", "scratch"]);
    assert_eq!(
        stopped.reserved,
        Resources {
            scratch_gib: 20,
            ..Default::default()
        }
    );
    assert!(matches!(sim.create("other", spec()), Err(Error::Capacity)));
    for _ in 0..2 {
        let deleted = sim.change(&cell.id, 1, Action::Delete).unwrap();
        assert_eq!(deleted.state, State::Deleted);
        assert!(objects(&db).is_empty());
        assert_eq!(deleted.reserved, Resources::default());
        assert_eq!(sim.capacity().unwrap()[0].available, spec().resources);
    }
    let next = sim.create("next", spec()).unwrap();
    assert_ne!(cell.id, next.id);
    assert_eq!(sim.create("key", spec()).unwrap().state, State::Deleted);
    sim.change(&cell.id, 1, Action::Delete).unwrap();
    assert_eq!(sim.get(&next.id).unwrap(), next);
    assert_eq!(objects(&db).len(), 5);
}

#[test]
fn restart_replays_without_extending_or_double_charging() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("state.db");
    let mut sim = Simulator::init(&db, &fleet(), || 100).unwrap();
    let cell = sim.create("key", spec()).unwrap();
    drop(sim);
    let mut sim = Simulator::open(&db, || 200).unwrap();
    assert_eq!(sim.create("key", spec()).unwrap(), cell);
    assert_eq!(cell.expires_at, 7300);
    let mut changed = spec();
    changed.lease_seconds += 1;
    assert!(matches!(sim.create("key", changed), Err(Error::Conflict)));
    assert_eq!(sim.capacity().unwrap()[0].available, Resources::default());
    assert!(Simulator::init(&db, &fleet(), || 300).is_err());
    assert_eq!(sim.get(&cell.id).unwrap(), cell);
}

#[test]
fn offline_delete_revokes_access_holds_capacity_and_survives_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("state.db");
    let mut sim = Simulator::init(&db, &fleet(), || 100).unwrap();
    let cell = sim.create("key", spec()).unwrap();
    sim.set_online(&cell.host, false).unwrap();
    let pending = sim.change(&cell.id, 1, Action::Delete).unwrap();
    assert_eq!(pending.state, State::Deleting);
    assert_eq!(objects(&db), ["network", "root", "scratch", "vm"]);
    drop(sim);
    let mut sim = Simulator::open(&db, || 200).unwrap();
    assert_eq!(sim.capacity().unwrap()[0].available, Resources::default());
    assert_eq!(sim.get(&cell.id).unwrap(), pending);
    sim.set_online(&cell.host, true).unwrap();
    assert_eq!(sim.get(&cell.id).unwrap().state, State::Deleted);
    assert!(objects(&db).is_empty());
    assert_eq!(sim.capacity().unwrap()[0].available, spec().resources);
}

#[test]
fn unverified_residue_blocks_release() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("state.db");
    let mut sim = Simulator::init(&db, &fleet(), || 100).unwrap();
    let cell = sim.create("key", spec()).unwrap();
    let observer = Connection::open(&db).unwrap();
    observer
        .execute("INSERT INTO objects VALUES (?,'orphan')", [&cell.id])
        .unwrap();
    assert_eq!(
        sim.change(&cell.id, 1, Action::Delete).unwrap().state,
        State::Deleting
    );
    assert_eq!(objects(&db), ["orphan"]);
    assert_eq!(sim.capacity().unwrap()[0].available, Resources::default());
    observer
        .execute("DELETE FROM objects WHERE kind='orphan'", [])
        .unwrap();
    assert_eq!(sim.get(&cell.id).unwrap().state, State::Deleted);
}

#[test]
fn start_fences_stale_delete_and_preserves_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("state.db");
    let now = Clock::new(100);
    let mut sim = Simulator::init(&db, &fleet(), || now.get()).unwrap();
    let cell = sim.create("key", spec()).unwrap();
    sim.change(&cell.id, 1, Action::Stop).unwrap();
    now.set(200);
    let restarted = sim.change(&cell.id, 1, Action::Start).unwrap();
    assert_eq!(restarted.generation, 2);
    assert_eq!(restarted.expires_at, cell.expires_at);
    assert!(matches!(
        sim.change(&cell.id, 1, Action::Delete),
        Err(Error::Stale)
    ));
    assert_eq!(sim.get(&cell.id).unwrap(), restarted);
    assert_eq!(
        sim.change(&cell.id, 2, Action::Delete).unwrap().state,
        State::Deleted
    );
}

#[test]
fn expiry_cleans_running_and_stopped_cells() {
    for stop in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("state.db");
        let now = Clock::new(100);
        let mut sim = Simulator::init(&db, &fleet(), || now.get()).unwrap();
        let cell = sim.create("key", spec()).unwrap();
        if stop {
            sim.change(&cell.id, 1, Action::Stop).unwrap();
        }
        now.set(cell.expires_at);
        assert_eq!(sim.get(&cell.id).unwrap().state, State::Deleted);
        assert!(objects(&db).is_empty());
        assert_eq!(sim.capacity().unwrap()[0].available, spec().resources);
    }
}

#[test]
fn rejected_start_does_not_roll_back_expiry() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("state.db");
    let now = Clock::new(100);
    let mut sim = Simulator::init(&db, &fleet(), || now.get()).unwrap();
    let cell = sim.create("key", spec()).unwrap();
    sim.change(&cell.id, 1, Action::Stop).unwrap();
    now.set(cell.expires_at);
    assert!(matches!(
        sim.change(&cell.id, 1, Action::Start),
        Err(Error::State)
    ));
    assert!(objects(&db).is_empty());
}

#[test]
fn one_slot_cannot_be_reserved_twice() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("state.db");
    Simulator::init(&db, &fleet(), || 100).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let workers = ["a", "b"].map(|key| {
        let db = db.clone();
        let barrier = barrier.clone();
        thread::spawn(move || {
            let mut sim = Simulator::open(&db, || 100).unwrap();
            barrier.wait();
            sim.create(key, spec())
        })
    });
    let results = workers.map(|w| w.join().unwrap());
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(Error::Capacity)))
            .count(),
        1
    );
    assert_eq!(objects(&db).len(), 5);
}

// Bounded model check against real SQLite transitions. Each trace starts from
// the same allocation. A failure prints the entire replayable action prefix.
#[test]
fn short_traces_conserve_capacity_and_never_extend_a_lease() {
    use Action::*;
    use State::*;
    for mut trace in 0..4_u32.pow(3) {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("trace.db");
        let now = Clock::new(100);
        let clock = || now.get();
        let mut sim = Simulator::init(&db, &fleet(), clock).unwrap();
        let initial = sim.create("same", spec()).unwrap();
        let (mut state, mut generation) = (Running, 1);
        let mut steps = Vec::new();
        for _ in 0..3 {
            let action = [Some(Stop), Some(Start), Some(Delete), None][trace as usize % 4];
            trace /= 4;
            steps.push(action);
            if let Some(op) = action {
                let result = sim.change(&initial.id, generation, op);
                match (op, state) {
                    (Stop, Running | Stopped) => {
                        result.unwrap();
                        state = Stopped;
                    }
                    (Start, Stopped) => {
                        result.unwrap();
                        state = Running;
                        generation += 1;
                    }
                    (Delete, _) => {
                        result.unwrap();
                        state = Deleted;
                    }
                    _ => assert!(matches!(result, Err(Error::State)), "{steps:?}"),
                }
            } else {
                drop(sim);
                now.set(now.get() + 1);
                sim = Simulator::open(&db, clock).unwrap();
            }
            let cell = sim.create("same", spec()).unwrap();
            assert_eq!(
                (&cell.id, cell.expires_at, cell.state, cell.generation),
                (&initial.id, initial.expires_at, state, generation),
                "{steps:?}"
            );
            let budget = initial.spec.resources;
            let held = match state {
                Running => budget,
                Stopped => Resources {
                    scratch_gib: budget.scratch_gib,
                    ..Resources::default()
                },
                Deleted => Resources::default(),
                Deleting => unreachable!(),
            };
            assert_eq!(cell.reserved, held, "{steps:?}");
            assert_eq!(
                sim.capacity().unwrap()[0].available,
                budget.checked_sub(held).unwrap(),
                "{steps:?}"
            );
        }
    }
}
