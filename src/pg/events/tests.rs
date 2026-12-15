use super::Enrollment;
use crate::pg::{Writer, claim, finish, id};
use postgres::{Client, NoTls, Transaction};
use std::{
    path::Path,
    thread,
    time::{Duration, Instant},
};

const CELL: &str = "c-52c10000000000000000000000000001";

fn key(n: u32) -> String {
    format!("52c1{n:028x}")
}

fn enrollment(n: u8, runner: &str, owner: &str) -> Enrollment {
    Enrollment {
        feed_id: key(100 + u32::from(n)),
        runner: runner.into(),
        owner: owner.into(),
        binding: [n; 32],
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

fn page(
    writer: &Writer,
    feed: &Enrollment,
    after: u64,
    limit: usize,
    more: bool,
    expected: &[(&str, &str, Option<&str>)],
) -> Vec<String> {
    let page = writer
        .read_events(&feed.runner, &feed.owner, &feed.feed_id, after, limit)
        .unwrap()
        .unwrap();
    let cursor = |n| format!("{}.{n}", feed.feed_id);
    assert_eq!(page.cursor, cursor(after + expected.len() as u64));
    assert_eq!(page.more, more);
    assert_eq!(page.events.len(), expected.len());
    for (i, (event, &(action, state, cell))) in page.events.iter().zip(expected).enumerate() {
        assert_eq!(event.cursor, cursor(after + i as u64 + 1));
        assert!(event.at > 0);
        assert!(id(&event.operation_id));
        assert_eq!(event.action, action);
        assert_eq!(event.state, state);
        assert_eq!(event.cell_id.as_deref(), cell);
    }
    page.events.into_iter().map(|e| e.operation_id).collect()
}

fn dispatch(tx: &mut Transaction<'_>, feed: &Enrollment, n: u32, verb: &str) -> i64 {
    tx.query_one(
        "INSERT INTO operations(request_id,actor,verb,cell_id,state)
         VALUES ($1,$2,$3,$4,'dispatched') RETURNING seq",
        &[&key(n), &feed.runner, &verb, &CELL],
    )
    .unwrap()
    .get(0)
}

fn reversed_commits(writer: &Writer, dir: &Path, db: &mut Client, feed: &Enrollment) {
    let mut other = connect(dir);
    let mut slow = other.transaction().unwrap();
    // Bound the wait even if the reader starts taking a conflicting lock.
    slow.batch_execute("SET LOCAL idle_in_transaction_session_timeout='10s'")
        .unwrap();
    let pid: i32 = slow
        .query_one("SELECT pg_backend_pid()", &[])
        .unwrap()
        .get(0);
    let mut fast = db.transaction().unwrap();
    fast.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
        .unwrap();
    thread::scope(|scope| {
        let first = scope.spawn(|| dispatch(&mut slow, feed, 7, "exec"));
        // The slow INSERT has allocated its seq and is blocked in cells_audit.
        let deadline = Instant::now() + Duration::from_secs(3);
        while !fast
            .query_one(
                "SELECT pg_backend_pid() = ANY(pg_blocking_pids($1))",
                &[&pid],
            )
            .unwrap()
            .get::<_, bool>(0)
        {
            assert!(Instant::now() < deadline, "expected a blocked audit insert");
            thread::sleep(Duration::from_millis(10));
        }
        let fast_seq = dispatch(&mut fast, feed, 8, "get");
        fast.commit().unwrap();
        let slow_seq = first.join().unwrap();
        assert!(slow_seq < fast_seq, "expected {slow_seq} < {fast_seq}");
    });

    // Resume from the cursor actually visible while the lower seq is uncommitted.
    let get = ("get", "pending", Some(CELL));
    let exec = ("exec", "pending", Some(CELL));
    let first = page(writer, feed, 0, 1, false, &[get]);
    slow.commit().unwrap();
    let next = page(writer, feed, 1, 1, false, &[exec]);
    assert_ne!(first, next);
    assert_eq!(
        page(writer, feed, 0, 2, false, &[get, exec]),
        [first, next].concat()
    );
}

fn mapping_gap(writer: &Writer, db: &mut Client, feed: &Enrollment) {
    let source: i64 = db
        .query_one(
            "DELETE FROM runner_event_items WHERE feed_id=$1 AND ordinal=2 RETURNING source_cursor",
            &[&feed.feed_id],
        )
        .unwrap()
        .get(0);
    // Later rows can still fill this page. Skipping ordinal 2 would lose it forever.
    let result = writer.read_events(&feed.runner, &feed.owner, &feed.feed_id, 0, 2);
    let resumed = writer.read_events(&feed.runner, &feed.owner, &feed.feed_id, 2, 2);
    assert_eq!(
        db.execute(
            "INSERT INTO runner_event_items(feed_id,ordinal,source_cursor,request_id,phase)
             SELECT $1,2,cursor,request_id,state FROM activity WHERE cursor=$2",
            &[&feed.feed_id, &source],
        )
        .unwrap(),
        1
    );
    assert!(result.is_err(), "read skipped a missing ordinal");
    assert!(resumed.is_err(), "resumed from a missing checkpoint");
}

pub(in crate::pg) fn test_events(writer: &Writer, dir: &Path) {
    let mut db = connect(dir);
    let feeds = [
        enrollment(1, "events-a", "owner-a"),
        enrollment(2, "events-b", "owner-b"),
    ];
    let [a, b] = &feeds;
    let cell = Some(CELL);
    let peer = format!("c-{}", key(202));
    let peer_cell = Some(peer.as_str());
    let denied = |runner: &str, owner: &str, feed: &str, after| {
        assert!(
            writer
                .read_events(runner, owner, feed, after, 1)
                .unwrap()
                .is_none()
        );
    };

    writer.configure_event_feeds(None).unwrap();
    claim(&mut db, &key(1), &a.runner, 0, "get", None, cell, None).unwrap();
    writer.configure_event_feeds(Some(&feeds)).unwrap();
    assert!(writer.configure_event_feeds(None).is_err());
    // A finish alone cannot pull a pre-enrollment dispatch into the feed.
    finish(&mut db, &key(1), None, cell, "ok", false, None).unwrap();
    page(writer, a, 0, 1, false, &[]);

    let mut tx = db.transaction().unwrap();
    dispatch(&mut tx, a, 2, "exec");
    tx.query_one(
        "SELECT FROM runner_event_items WHERE feed_id=$1 AND ordinal=1 AND request_id=$2",
        &[&a.feed_id, &key(2)],
    )
    .unwrap();
    tx.rollback().unwrap();
    page(writer, a, 0, 1, false, &[]);

    claim(&mut db, &key(3), &a.runner, 0, "exec", None, cell, None).unwrap();
    claim(&mut db, &key(4), &b.runner, 0, "put", None, peer_cell, None).unwrap();
    finish(&mut db, &key(3), None, cell, "ok", false, None).unwrap();
    finish(
        &mut db,
        &key(4),
        None,
        peer_cell,
        "unconfirmed",
        false,
        None,
    )
    .unwrap();
    writer.configure_event_feeds(Some(&feeds)).unwrap();
    let mut changed = feeds.clone();
    changed[0].binding = [9; 32];
    assert!(writer.configure_event_feeds(Some(&changed)).is_err());
    denied(&b.runner, &a.owner, &a.feed_id, 0);
    denied(&a.runner, &b.owner, &a.feed_id, 0);
    denied(&a.runner, &a.owner, &b.feed_id, 0);
    denied(&a.runner, &a.owner, &key(999), 0);
    denied(&a.runner, &a.owner, &a.feed_id, 3);

    let pending = ("exec", "pending", cell);
    let ok = ("exec", "ok", cell);
    let first = page(writer, a, 0, 1, true, &[pending]);
    assert_ne!(first[0], key(3));
    assert_eq!(page(writer, a, 1, 1, false, &[ok]), first);
    let put = [
        ("put", "pending", peer_cell),
        ("put", "unconfirmed", peer_cell),
    ];
    let other = page(writer, b, 0, 2, false, &put);
    assert_eq!(other[0], other[1]);
    assert_ne!(other[0], first[0]);
    assert_ne!(other[0], key(4));
    finish(&mut db, &key(3), None, cell, "ok", false, None).unwrap();
    page(writer, a, 2, 1, false, &[]);

    claim(&mut db, &key(5), &a.runner, 1, "run", None, None, None).unwrap();
    // Reconnecting the exact enrollment is safe during a launch. Reuse
    // of a charged runner name under a different owner must roll back.
    writer.configure_event_feeds(Some(&feeds)).unwrap();
    let replacement = enrollment(12, &a.runner, "other-owner");
    assert!(
        writer
            .configure_event_feeds(Some(&[replacement, b.clone()]))
            .is_err()
    );
    page(writer, a, 2, 1, false, &[("run", "pending", None)]);
    finish(&mut db, &key(5), None, None, "unconfirmed", true, None).unwrap();
    let run = [("run", "pending", None), ("run", "refused", None)];
    let refused = page(writer, a, 2, 2, false, &run);
    assert_eq!(refused[0], refused[1]);
    assert_ne!(refused[0], first[0]);
    claim(&mut db, &key(6), &a.runner, 0, "exec", None, cell, None).unwrap();
    assert_ne!(page(writer, a, 4, 1, false, &[pending]), first);
    mapping_gap(writer, &mut db, a);
    assert_eq!(
        page(writer, a, 0, 2, true, &[pending, ok]),
        vec![first[0].clone(); 2]
    );

    let rotated = enrollment(3, &a.runner, "owner-next");
    writer
        .configure_event_feeds(Some(&[rotated.clone(), b.clone()]))
        .unwrap();
    finish(&mut db, &key(6), None, cell, "ok", false, None).unwrap();
    page(writer, &rotated, 0, 1, false, &[]);
    assert!(claim(&mut db, &key(6), &a.runner, 0, "exec", None, cell, None).is_err());
    denied(&a.runner, &a.owner, &a.feed_id, 4);
    denied(&rotated.runner, &rotated.owner, &a.feed_id, 0);
    denied(&a.runner, &a.owner, &rotated.feed_id, 0);
    assert!(writer.configure_event_feeds(Some(&feeds)).is_err());
    page(writer, &rotated, 0, 1, false, &[]);
    assert_eq!(page(writer, b, 0, 2, false, &put), other);
    reversed_commits(writer, dir, &mut db, &rotated);

    writer.configure_event_feeds(Some(&[])).unwrap();
    denied(&rotated.runner, &rotated.owner, &rotated.feed_id, 0);
    denied(&b.runner, &b.owner, &b.feed_id, 0);
    assert!(writer.configure_event_feeds(Some(&[rotated])).is_err());
    writer.configure_event_feeds(None).unwrap();
}
