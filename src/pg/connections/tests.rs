//! Lost opens, withdrawal and automatic release of the membership hold,
//! against the isolated PostgreSQL ledger. A second `Writer` on its own
//! session stands in for a restarted controller.
use super::super::{Launch, Writer, claim, db_error, finish, sandboxes, tasks};
use super::{Error, Held, StreamTarget, held};
use cells_core::project::{
    Member, Project, ProjectChange,
    network::{Endpoint, Policy, Rule},
};
use std::time::{Duration, Instant};

const RUNNER: &str = "hc-runner";
const OTHER: &str = "hc-other";
const OWNER: &str = "hc-owner";
const HOST: &str = "hc-host";
const NAME: &str = "hold";

fn key(n: u64) -> String {
    format!("{:08x}{}", 0x7c00_0000 + n, "e".repeat(24))
}
fn launch_key(n: u64) -> String {
    format!("{:08x}{}", 0x7d00_0000 + n, "f".repeat(24))
}
fn cell(n: u64) -> String {
    format!("c-{}{:08x}", "7e".repeat(12), 0x7e00_0000 + n)
}
fn member(name: &str, n: u64) -> Member {
    Member {
        name: name.into(),
        cell_id: cell(n),
    }
}
fn set(revision: u64, members: Vec<Member>) -> ProjectChange {
    ProjectChange {
        name: NAME.into(),
        revision,
        members,
        delete: false,
    }
}

/// A fresh primary session over the same socket, as after a restart.
fn reconnect(writer: &Writer) -> Writer {
    let row = writer
        .0
        .lock()
        .unwrap()
        .query_one(
            "SELECT current_setting('unix_socket_directories'),current_user::text,current_database()::text",
            &[],
        )
        .unwrap();
    let dirs: String = row.get(0);
    let dir = dirs.split(',').next().unwrap().trim().to_owned();
    let (user, db): (String, String) = (row.get(1), row.get(2));
    let connect = move || {
        postgres::Config::new()
            .host_path(&dir)
            .user(&user)
            .dbname(&db)
            .connect(postgres::NoTls)
            .map_err(db_error)
    };
    let client = connect().unwrap();
    Writer(std::sync::Mutex::new(client), tasks::Readers::new(connect))
}

fn state(w: &Writer, k: &str) -> Option<String> {
    w.0.lock()
        .unwrap()
        .query_opt("SELECT state FROM operations WHERE request_id=$1", &[&k])
        .unwrap()
        .map(|r| r.get(0))
}
fn closed_by(w: &Writer, open: &str) -> Option<String> {
    w.0.lock()
        .unwrap()
        .query_one(
            "SELECT closed_by FROM project_connections WHERE request_id=$1",
            &[&open],
        )
        .unwrap()
        .get(0)
}
fn is_held(w: &Writer) -> bool {
    let mut db = w.0.lock().unwrap();
    let mut tx = db.transaction().unwrap();
    held(&mut tx, RUNNER, OWNER, NAME).unwrap()
}
/// The single listed grant of the namespace, if any.
fn listed(w: &Writer) -> Option<Held> {
    let (at, mut all) = w.connections(RUNNER, OWNER).unwrap();
    assert!(at.abs_diff(w.connection_time().unwrap()) <= 1);
    assert!(all.len() <= 1);
    all.pop()
}
fn target(key: String, p: &Policy, confirmed: bool, current: bool) -> StreamTarget {
    StreamTarget {
        key,
        policy: p.clone(),
        confirmed,
        current,
    }
}
fn tamper(w: &Writer, sql: &str, open: &str) {
    w.0.lock().unwrap().execute(sql, &[&open]).unwrap();
}
fn current(w: &Writer) -> Project {
    w.projects(RUNNER, OWNER)
        .unwrap()
        .into_iter()
        .find(|p| p.name == NAME)
        .unwrap()
}
fn policy(project: &Project, issued_at: u64, expires_at: u64) -> Policy {
    Policy {
        owner: OWNER.into(),
        runner: RUNNER.into(),
        project: project.clone(),
        issued_at,
        expires_at,
        endpoints: project
            .members
            .iter()
            .map(|m| Endpoint {
                cell_id: m.cell_id.clone(),
                host: HOST.into(),
                generation: 1,
                expires_at: expires_at + 600,
            })
            .collect(),
        rules: vec![Rule {
            from: project.members[0].name.clone(),
            to: project.members[1].name.clone(),
            port: 8000,
        }],
    }
}

pub(super) fn hold_recovery(writer: &Writer) {
    for n in [1, 2, 3] {
        let (k, c) = (launch_key(n), cell(n));
        let name = format!("sandbox-{}", &k[..12]);
        let mut db = writer.0.lock().unwrap();
        let rec = Launch {
            network: "project",
            name: &name,
        };
        claim(&mut db, &k, RUNNER, 16, "run", None, None, Some(rec)).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &HOST, &c],
        )
        .unwrap();
        finish(&mut db, &k, Some(HOST), Some(&c), "ok", false, None).unwrap();
    }
    writer
        .change_project(
            RUNNER,
            OWNER,
            &key(0),
            &set(0, vec![member("web", 1), member("api", 2)]),
        )
        .unwrap();
    let project = current(writer);
    assert_eq!(project.revision, 1);
    let now = writer.connection_time().unwrap();
    let p = policy(&project, now - 1, now + 120);
    assert_eq!(writer.project_network_current(RUNNER, OWNER, &p), Ok(true));
    assert_eq!(
        writer.connection_host(RUNNER, OWNER, &project).unwrap(),
        HOST
    );
    let drift = set(1, vec![member("web", 1), member("db", 3)]);
    let targets = |w: &Writer| w.stream_targets(RUNNER, OWNER).unwrap().1;
    assert_eq!(listed(writer), None);

    // A. The open commits its hold, then the reply and the controller are lost.
    writer.reserve_connection(&key(1), &p).unwrap();
    let fresh = reconnect(writer);
    assert_eq!(state(&fresh, &key(1)).as_deref(), Some("dispatched"));
    // The restarted controller lists the receipt as unconfirmed, scoped to
    // its own runner and owner only.
    let lost = Held {
        name: NAME.into(),
        revision: 1,
        rules: p.rules.clone(),
        expires_at: p.expires_at,
        confirmed: false,
    };
    assert_eq!(listed(&fresh), Some(lost));
    assert_eq!(targets(&fresh), [target(key(1), &p, false, false)]);
    assert!(fresh.stream_targets(OTHER, OWNER).unwrap().1.is_empty());
    assert!(fresh.stream_targets(RUNNER, OTHER).unwrap().1.is_empty());
    assert_eq!(fresh.stream_targets(OWNER, OWNER), Err(Error::Denied));
    assert!(fresh.connections(OTHER, OWNER).unwrap().1.is_empty());
    assert!(fresh.connections(RUNNER, "hc-else").unwrap().1.is_empty());
    assert_eq!(fresh.connections(OWNER, OWNER), Err(Error::Denied));
    // A restarted controller neither replays the open nor opens a second one,
    // and a refused open leaves no intent behind.
    assert_eq!(fresh.reserve_connection(&key(1), &p), Err(Error::Recorded));
    assert_eq!(fresh.reserve_connection(&key(2), &p), Err(Error::Conflict));
    assert_eq!(state(&fresh, &key(2)), None);
    assert_eq!(
        fresh.change_project(RUNNER, OWNER, &key(3), &drift),
        Err(Error::Conflict)
    );
    let retire = ProjectChange {
        name: NAME.into(),
        revision: 1,
        members: vec![],
        delete: true,
    };
    assert_eq!(
        fresh.change_project(RUNNER, OWNER, &key(3), &retire),
        Err(Error::Conflict)
    );
    assert_eq!(state(&fresh, &key(3)), None);
    // Only the hold's own runner, owner and revision can withdraw it.
    assert_eq!(
        fresh.reserve_disconnect(&key(4), OTHER, OWNER, NAME, 1),
        Err(Error::Conflict)
    );
    assert_eq!(
        fresh.reserve_disconnect(&key(4), RUNNER, "hc-else", NAME, 1),
        Err(Error::Conflict)
    );
    assert_eq!(
        fresh.reserve_disconnect(&key(4), RUNNER, OWNER, "other", 1),
        Err(Error::Conflict)
    );
    assert_eq!(state(&fresh, &key(4)), None);
    // Withdrawal finds the lost open even though it never finished.
    assert_eq!(
        fresh.reserve_disconnect(&key(5), RUNNER, OWNER, NAME, 1),
        Ok((key(1), HOST.into()))
    );
    // The withdraw reply is lost too: its key cannot be replayed, a new
    // withdrawal targets the same open, and the hold still fences edits.
    let again = reconnect(writer);
    assert_eq!(
        again.reserve_disconnect(&key(5), RUNNER, OWNER, NAME, 1),
        Err(Error::Recorded)
    );
    assert_eq!(
        again.reserve_disconnect(&key(6), RUNNER, OWNER, NAME, 1),
        Ok((key(1), HOST.into()))
    );
    assert!(is_held(&again));
    assert_eq!(
        again.change_project(RUNNER, OWNER, &key(3), &drift),
        Err(Error::Conflict)
    );
    again
        .finish_connection(&key(6), Some(&key(1)), true)
        .unwrap();
    assert_eq!(closed_by(writer, &key(1)), Some(key(6)));
    assert!(!is_held(writer));
    assert_eq!(listed(writer), None);
    // A stale confirmation of the first withdrawal cannot re-close the open,
    // and a finish with the wrong verb or a second finish is refused.
    assert_eq!(
        fresh.finish_connection(&key(5), Some(&key(1)), true),
        Err(Error::Unavailable)
    );
    assert_eq!(state(writer, &key(5)).as_deref(), Some("dispatched"));
    assert_eq!(closed_by(writer, &key(1)), Some(key(6)));
    assert_eq!(
        writer.finish_connection(&key(1), Some(&key(1)), true),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.finish_connection(&key(6), Some(&key(1)), true),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.finish_connection(&key(6), None, true),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.finish_connection(&key(99), None, false),
        Err(Error::Unavailable)
    );
    assert_eq!(state(writer, &key(99)), None);
    // Nothing remains to withdraw, and the refusal records nothing.
    assert_eq!(
        writer.reserve_disconnect(&key(7), RUNNER, OWNER, NAME, 1),
        Err(Error::Conflict)
    );
    assert_eq!(state(writer, &key(7)), None);
    drop((fresh, again));

    // B. Withdrawal survives roster drift under an active hold.
    writer.reserve_connection(&key(8), &p).unwrap();
    writer.finish_connection(&key(8), None, true).unwrap();
    assert!(listed(writer).unwrap().confirmed);
    assert_eq!(targets(writer), [target(key(8), &p, true, true)]);
    // Malformed or misbound rows fail the whole read closed.
    let set_issued = |at: u64| {
        writer.0.lock().unwrap().execute(
            "UPDATE project_connections SET policy=jsonb_set(policy,'{issued_at}',to_jsonb($2::bigint)) WHERE request_id=$1",
            &[&key(8), &(at as i64)],
        ).unwrap();
    };
    set_issued(p.expires_at - 1);
    assert_eq!(writer.connections(RUNNER, OWNER), Err(Error::Unavailable));
    assert_eq!(
        writer.stream_targets(RUNNER, OWNER),
        Err(Error::Unavailable)
    );
    set_issued(p.issued_at);
    for (bad, undo) in [
        (
            "UPDATE project_connections SET policy=jsonb_set(policy,'{runner}','\"hc-other\"') WHERE request_id=$1",
            "UPDATE project_connections SET policy=jsonb_set(policy,'{runner}','\"hc-runner\"') WHERE request_id=$1",
        ),
        (
            "UPDATE project_connections SET host='hc-elsewhere' WHERE request_id=$1",
            "UPDATE project_connections SET host='hc-host' WHERE request_id=$1",
        ),
        (
            "UPDATE project_connections SET expires_at=expires_at+interval '1 second' WHERE request_id=$1",
            "UPDATE project_connections SET expires_at=expires_at-interval '1 second' WHERE request_id=$1",
        ),
        (
            "UPDATE operations SET verb='project-close' WHERE request_id=$1",
            "UPDATE operations SET verb='project-open' WHERE request_id=$1",
        ),
    ] {
        tamper(writer, bad, &key(8));
        assert_eq!(
            writer.connections(RUNNER, OWNER),
            Err(Error::Unavailable),
            "{bad}"
        );
        assert_eq!(
            writer.stream_targets(RUNNER, OWNER),
            Err(Error::Unavailable),
            "{bad}"
        );
        tamper(writer, undo, &key(8));
    }
    // The open key must itself be a valid request ID before it can be sent
    // to a worker, even when the operation otherwise matches the grant.
    tamper(
        writer,
        "INSERT INTO operations(request_id,verb,actor,state)
         SELECT 'bad-open',verb,actor,state FROM operations WHERE request_id=$1",
        &key(8),
    );
    let corrupt = "UPDATE project_connections SET request_id='bad-open' WHERE request_id=$1";
    let repair = "UPDATE project_connections SET request_id=$1 WHERE request_id='bad-open'";
    tamper(writer, corrupt, &key(8));
    assert_eq!(
        writer.stream_targets(RUNNER, OWNER),
        Err(Error::Unavailable)
    );
    tamper(writer, repair, &key(8));
    tamper(
        writer,
        "DELETE FROM operations WHERE request_id=$1",
        "bad-open",
    );

    // Revision drift hides the receipt but leaves an unknown stream target.
    let bump = "UPDATE projects SET revision=revision+$1::text::bigint WHERE actor='hc-runner'";
    tamper(writer, bump, "1");
    assert_eq!(listed(writer), None);
    assert_eq!(targets(writer), [target(key(8), &p, true, false)]);
    tamper(writer, bump, "-1");
    assert!(listed(writer).unwrap().confirmed);
    assert_eq!(targets(writer), [target(key(8), &p, true, true)]);

    // A moved assignment cannot supply counts for the original worker.
    tamper(
        writer,
        "UPDATE assignments SET host='elsewhere' WHERE id=$1",
        &cell(1),
    );
    assert_eq!(targets(writer), [target(key(8), &p, true, false)]);
    tamper(
        writer,
        "UPDATE assignments SET host='hc-host' WHERE id=$1",
        &cell(1),
    );
    assert_eq!(targets(writer), [target(key(8), &p, true, true)]);
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE ownership SET released_at=clock_timestamp() WHERE cell_id=$1",
            &[&cell(2)],
        )
        .unwrap();
    assert_eq!(writer.project_network_current(RUNNER, OWNER, &p), Ok(false));
    assert!(writer.connection_host(RUNNER, OWNER, &project).is_err());
    // Still discoverable after a member release, so it can be withdrawn.
    assert!(listed(writer).unwrap().confirmed);
    assert_eq!(targets(writer), [target(key(8), &p, true, false)]);
    assert_eq!(
        writer.reserve_disconnect(&key(9), RUNNER, OWNER, NAME, 1),
        Ok((key(8), HOST.into()))
    );
    // The worker could not confirm: the hold stays until a confirmed close.
    writer
        .finish_connection(&key(9), Some(&key(8)), false)
        .unwrap();
    assert_eq!(state(writer, &key(9)).as_deref(), Some("unconfirmed"));
    assert!(listed(writer).unwrap().confirmed);
    assert_eq!(
        writer.change_project(RUNNER, OWNER, &key(10), &drift),
        Err(Error::Conflict)
    );
    let (open, _) = writer
        .reserve_disconnect(&key(11), RUNNER, OWNER, NAME, 1)
        .unwrap();
    assert_eq!(open, key(8));
    writer
        .finish_connection(&key(11), Some(&open), true)
        .unwrap();
    assert_eq!(listed(writer), None);
    assert!(targets(writer).is_empty());
    writer
        .change_project(RUNNER, OWNER, &key(10), &drift)
        .unwrap();
    let project = current(writer);
    assert_eq!(project.revision, 2);

    // C. A lost open with a short lifetime releases without any close, once
    // the worker deadline and the clock-skew margin have both passed.
    let now = writer.connection_time().unwrap();
    let p = policy(&project, now - 1, now + 2);
    assert_eq!(writer.project_network_current(RUNNER, OWNER, &p), Ok(true));
    writer.reserve_connection(&key(12), &p).unwrap();
    let after = set(2, vec![member("web", 1), member("api", 3)]);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut in_margin = false;
    let mut hidden_while_held = false;
    loop {
        assert!(Instant::now() < deadline, "hold never released");
        // Listed only before the actual expiry, without the margin.
        let (at, all) = writer.connections(RUNNER, OWNER).unwrap();
        assert_eq!(all.len(), usize::from(at < p.expires_at), "at {at}");
        hidden_while_held |= all.is_empty() && is_held(writer);
        let (at, streams) = writer.stream_targets(RUNNER, OWNER).unwrap();
        assert_eq!(streams.len(), usize::from(at < p.expires_at), "at {at}");
        let before = writer.connection_time().unwrap();
        match writer.change_project(RUNNER, OWNER, &key(13), &after) {
            Err(Error::Conflict) => {
                assert!(before < p.expires_at + 5, "held past margin at {before}");
                assert_eq!(state(writer, &key(13)), None);
                in_margin |= before >= p.expires_at;
            }
            Ok(_) => {
                let at = writer.connection_time().unwrap();
                assert!(at >= p.expires_at + 5, "released early at {at}");
                break;
            }
            Err(e) => panic!("unexpected {e:?}"),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        in_margin,
        "the margin after the worker deadline still holds"
    );
    assert!(hidden_while_held, "expired grants are not listed");
    assert!(!is_held(writer));
    assert_eq!(current(writer).revision, 3);
    // An expired hold is not withdrawable; a late finish of the lost open
    // records its outcome but never restores the hold.
    assert_eq!(
        writer.reserve_disconnect(&key(14), RUNNER, OWNER, NAME, 2),
        Err(Error::Conflict)
    );
    assert_eq!(state(writer, &key(12)).as_deref(), Some("dispatched"));
    writer.finish_connection(&key(12), None, true).unwrap();
    assert!(!is_held(writer));
    assert_eq!(closed_by(writer, &key(12)), None);
}

/// Split holds for the isolated relay pilot. `split` is a live two-member
/// policy whose endpoints sit on distinct hosts. Leaves every hold released
/// and the ledger as the relay check found it.
pub(super) fn relay_recovery(writer: &Writer, split: &Policy) {
    let (runner, owner) = (split.runner.as_str(), split.owner.as_str());
    let (name, revision) = (split.project.name.as_str(), split.project.revision);
    let now = writer.connection_time().unwrap();
    let mut p = split.clone();
    (p.issued_at, p.expires_at) = (now - 1, now + 120);
    for e in &mut p.endpoints {
        e.expires_at = now + 600;
    }
    let (cell_a, cell_b) = (
        p.endpoints[0].cell_id.clone(),
        p.endpoints[1].cell_id.clone(),
    );
    let mut hosts = vec![p.endpoints[0].host.clone(), p.endpoints[1].host.clone()];
    hosts.sort();
    assert_ne!(hosts[0], hosts[1]);
    let key = |n: u64| key(200 + n);
    let sql = |w: &Writer, q: &str, arg: &str| {
        w.0.lock().unwrap().execute(q, &[&arg]).unwrap();
    };
    let release = "UPDATE ownership SET released_at=clock_timestamp() WHERE cell_id=$1";
    let restore = "UPDATE ownership SET released_at=NULL WHERE cell_id=$1";
    let stored = |w: &Writer, open: &str| -> (String, Option<Vec<String>>) {
        let row =
            w.0.lock()
                .unwrap()
                .query_one(
                    "SELECT host,hosts FROM project_connections WHERE request_id=$1",
                    &[&open],
                )
                .unwrap();
        (row.get(0), row.get(1))
    };
    let split_held = |w: &Writer| {
        let mut db = w.0.lock().unwrap();
        let mut tx = db.transaction().unwrap();
        held(&mut tx, runner, owner, name).unwrap()
    };
    let one = |w: &Writer| -> Option<Held> {
        let (_, all) = w.connections(runner, owner).unwrap();
        all.into_iter().find(|h| h.name == name)
    };
    let targets = |w: &Writer| w.stream_targets(runner, owner).unwrap().1;
    let receipt = |confirmed: bool| Held {
        name: name.into(),
        revision,
        rules: p.rules.clone(),
        expires_at: p.expires_at,
        confirmed,
    };
    let retire = ProjectChange {
        name: name.into(),
        revision,
        members: vec![],
        delete: true,
    };
    let count = |w: &Writer| -> i64 {
        w.0.lock()
            .unwrap()
            .query_one(
                "SELECT (SELECT count(*) FROM operations)+(SELECT count(*) FROM project_connections)",
                &[],
            )
            .unwrap()
            .get(0)
    };

    // Each member maps to its own live host; exact membership or nothing.
    let before = count(writer);
    let map = writer.relay_hosts(runner, owner, &p.project).unwrap();
    assert_eq!(map.len(), 2);
    for e in &p.endpoints {
        assert_eq!(map.get(&e.cell_id), Some(&e.host));
    }
    assert_eq!(
        writer.relay_hosts(owner, owner, &p.project),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.relay_hosts("pn-other", owner, &p.project),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.relay_hosts(runner, "pn-other-owner", &p.project),
        Err(Error::Denied)
    );
    let mut stale = p.project.clone();
    stale.revision += 1;
    assert_eq!(
        writer.relay_hosts(runner, owner, &stale),
        Err(Error::Denied)
    );
    let mut stale = p.project.clone();
    stale.members[1].name = "c".into();
    assert_eq!(
        writer.relay_hosts(runner, owner, &stale),
        Err(Error::Denied)
    );
    let mut stale = p.project.clone();
    stale.members.pop();
    assert_eq!(
        writer.relay_hosts(runner, owner, &stale),
        Err(Error::Invalid)
    );
    sql(writer, release, &cell_b);
    assert_eq!(
        writer.relay_hosts(runner, owner, &p.project),
        Err(Error::Denied)
    );
    // A stale member refuses the open and leaves no intent.
    assert_eq!(writer.reserve_relay(&key(0), &p), Err(Error::Conflict));
    sql(writer, restore, &cell_b);
    let moved = "UPDATE assignments SET host='pn-host-c' WHERE id=$1";
    sql(writer, moved, &cell_b);
    assert_eq!(
        writer.relay_hosts(runner, owner, &p.project),
        Err(Error::Denied)
    );
    assert_eq!(writer.reserve_relay(&key(0), &p), Err(Error::Conflict));
    let back = format!(
        "UPDATE assignments SET host='{}' WHERE id=$1",
        p.endpoints[1].host
    );
    sql(writer, &back, &cell_b);
    assert_eq!(writer.relay_hosts(runner, owner, &p.project), Ok(map));

    // A split open needs the split path, and the split path a split policy.
    assert_eq!(writer.reserve_connection(&key(0), &p), Err(Error::Denied));
    let mut same = p.clone();
    same.endpoints[1].host = same.endpoints[0].host.clone();
    assert_eq!(writer.reserve_relay(&key(0), &same), Err(Error::Denied));
    let mut swapped = p.clone();
    swapped.endpoints[0].host = p.endpoints[1].host.clone();
    swapped.endpoints[1].host = p.endpoints[0].host.clone();
    assert_eq!(
        writer.reserve_relay(&key(0), &swapped),
        Err(Error::Conflict)
    );
    let mut generation = p.clone();
    generation.endpoints[1].generation = 2;
    assert_eq!(
        writer.reserve_relay(&key(0), &generation),
        Err(Error::Conflict)
    );
    let mut invalid = p.clone();
    invalid.rules.clear();
    assert_eq!(writer.reserve_relay(&key(0), &invalid), Err(Error::Invalid));
    assert_eq!(writer.reserve_relay("short", &p), Err(Error::Invalid));
    assert_eq!(state(writer, &key(0)), None);
    assert_eq!(count(writer), before, "refusals and reads record nothing");

    // A. The split open commits, then the reply and the controller are lost.
    writer.reserve_relay(&key(1), &p).unwrap();
    let fresh = reconnect(writer);
    assert_eq!(state(&fresh, &key(1)).as_deref(), Some("dispatched"));
    assert_eq!(
        stored(&fresh, &key(1)),
        (String::new(), Some(hosts.clone()))
    );
    assert_eq!(one(&fresh), Some(receipt(false)));
    assert_eq!(targets(&fresh), [target(key(1), &p, false, false)]);
    assert_eq!(fresh.reserve_relay(&key(1), &p), Err(Error::Recorded));
    assert_eq!(fresh.reserve_relay(&key(2), &p), Err(Error::Conflict));
    assert_eq!(state(&fresh, &key(2)), None);
    assert_eq!(
        fresh.change_project(runner, owner, &key(3), &retire),
        Err(Error::Conflict)
    );
    // The single-host close refuses a split row and records nothing.
    assert_eq!(
        fresh.reserve_disconnect(&key(4), runner, owner, name, revision),
        Err(Error::Conflict)
    );
    assert_eq!(state(&fresh, &key(4)), None);
    // Only the hold's own runner, owner, name and revision can withdraw it.
    for (a, o, n, r) in [
        ("pn-other", owner, name, revision),
        (runner, "pn-other-owner", name, revision),
        (runner, owner, "other", revision),
        (runner, owner, name, revision + 1),
    ] {
        assert_eq!(
            fresh.reserve_withdrawal(&key(4), a, o, n, r),
            Err(Error::Conflict)
        );
    }
    assert_eq!(state(&fresh, &key(4)), None);
    assert_eq!(
        fresh.reserve_withdrawal(&key(5), runner, owner, name, revision),
        Ok((key(1), hosts.clone()))
    );
    // The single-host finish cannot release it, even when told it closed.
    assert_eq!(
        fresh.finish_connection(&key(5), Some(&key(1)), true),
        Err(Error::Unavailable)
    );
    assert_eq!(state(&fresh, &key(5)).as_deref(), Some("dispatched"));
    assert_eq!(closed_by(&fresh, &key(1)), None);
    // One of two hosts confirmed: recorded unconfirmed, hold kept.
    fresh
        .finish_withdrawal(&key(5), &key(1), &hosts[..1])
        .unwrap();
    assert_eq!(state(&fresh, &key(5)).as_deref(), Some("unconfirmed"));
    assert_eq!(closed_by(&fresh, &key(1)), None);
    // After another restart the partial close is still open and still fences.
    let again = reconnect(writer);
    assert!(split_held(&again));
    assert_eq!(one(&again), Some(receipt(false)));
    assert_eq!(
        again.change_project(runner, owner, &key(3), &retire),
        Err(Error::Conflict)
    );
    assert_eq!(
        again.reserve_withdrawal(&key(5), runner, owner, name, revision),
        Err(Error::Recorded)
    );
    assert_eq!(
        again.finish_withdrawal(&key(5), &key(1), &hosts),
        Err(Error::Unavailable)
    );
    assert_eq!(
        again.reserve_withdrawal(&key(6), runner, owner, name, revision),
        Ok((key(1), hosts.clone()))
    );
    // A foreign or repeated host is refused outright and records nothing.
    let foreign = [hosts[0].clone(), "pn-host-c".to_owned()];
    let twice = [hosts[0].clone(), hosts[0].clone()];
    for bad in [&foreign[..], &twice[..]] {
        assert_eq!(
            again.finish_withdrawal(&key(6), &key(1), bad),
            Err(Error::Invalid)
        );
    }
    assert_eq!(
        again.finish_withdrawal(&key(99), &key(1), &hosts),
        Err(Error::Unavailable)
    );
    assert_eq!(
        again.finish_withdrawal(&key(1), &key(1), &hosts),
        Err(Error::Unavailable)
    );
    assert_eq!(state(&again, &key(6)).as_deref(), Some("dispatched"));
    assert!(split_held(&again));
    // Every stored host confirmed, in any order, releases the hold once.
    let reversed = [hosts[1].clone(), hosts[0].clone()];
    again
        .finish_withdrawal(&key(6), &key(1), &reversed)
        .unwrap();
    assert_eq!(state(writer, &key(6)).as_deref(), Some("ok"));
    assert_eq!(closed_by(writer, &key(1)), Some(key(6)));
    assert!(!split_held(writer));
    assert_eq!(one(writer), None);
    assert_eq!(
        writer.finish_withdrawal(&key(6), &key(1), &hosts),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.reserve_withdrawal(&key(7), runner, owner, name, revision),
        Err(Error::Conflict)
    );
    assert_eq!(state(writer, &key(7)), None);
    // A late finish of the lost open records it without restoring the hold.
    writer.finish_connection(&key(1), None, true).unwrap();
    assert!(!split_held(writer));
    drop((fresh, again));

    // B. Malformed rows, then withdrawal after drift.
    writer.reserve_relay(&key(8), &p).unwrap();
    writer.finish_connection(&key(8), None, true).unwrap();
    assert_eq!(one(writer), Some(receipt(true)));
    let before = count(writer);
    assert_eq!(targets(writer), [target(key(8), &p, true, true)]);
    assert_eq!(count(writer), before);

    // The fixture's same-host admin project sorts before the earlier split
    // open. An unconfirmed result stays visible alongside the current one.
    let admin = writer
        .projects(runner, owner)
        .unwrap()
        .into_iter()
        .find(|project| project.name == "admin")
        .unwrap();
    let mut q = policy(&admin, p.issued_at, p.expires_at);
    q.runner.clone_from(&p.runner);
    q.owner.clone_from(&p.owner);
    for e in &mut q.endpoints {
        e.host.clone_from(&p.endpoints[0].host);
    }
    writer.reserve_connection(&key(15), &q).unwrap();
    writer.finish_connection(&key(15), None, false).unwrap();
    assert_eq!(
        targets(writer),
        [
            target(key(15), &q, false, false),
            target(key(8), &p, true, true)
        ]
    );
    let (open, _) = writer
        .reserve_disconnect(&key(16), runner, owner, &admin.name, admin.revision)
        .unwrap();
    writer
        .finish_connection(&key(16), Some(&open), true)
        .unwrap();

    writer
        .reserve_withdrawal(&key(9), runner, owner, name, revision)
        .unwrap();
    let raw = serde_json::to_string(&p).unwrap();
    let (h0, h1) = (&hosts[0], &hosts[1]);
    let good = format!(
        "UPDATE project_connections SET host='',hosts=ARRAY['{h0}','{h1}'],
         policy='{raw}'::jsonb,expires_at=to_timestamp({}) WHERE request_id=$1",
        p.expires_at
    );
    let local = &p.endpoints[0].host;
    // A stale generation leaves a well-formed target with unknown status.
    sql(
        writer,
        "UPDATE project_connections SET policy=jsonb_set(policy,'{endpoints,1,generation}','2')
         WHERE request_id=$1",
        &key(8),
    );
    assert_eq!(targets(writer), [target(key(8), &generation, true, false)]);
    sql(writer, &good, &key(8));
    for bad in [
        format!("UPDATE project_connections SET hosts=ARRAY['{h1}','{h0}'] WHERE request_id=$1"),
        format!("UPDATE project_connections SET hosts=ARRAY['{h0}'] WHERE request_id=$1"),
        format!("UPDATE project_connections SET hosts=ARRAY['{h0}','{h0}','{h1}'] WHERE request_id=$1"),
        format!("UPDATE project_connections SET hosts=ARRAY['{h0}','{h1}','pn-host-c'] WHERE request_id=$1"),
        format!("UPDATE project_connections SET hosts=ARRAY['{h0}','pn-host-c'] WHERE request_id=$1"),
        format!("UPDATE project_connections SET hosts=ARRAY['{h0}',NULL] WHERE request_id=$1"),
        "UPDATE project_connections SET hosts='{}' WHERE request_id=$1".to_owned(),
        // A split row posing as a same-host one, with or without a host.
        "UPDATE project_connections SET hosts=NULL WHERE request_id=$1".to_owned(),
        format!("UPDATE project_connections SET hosts=NULL,host='{h0}' WHERE request_id=$1"),
        format!("UPDATE project_connections SET host='{h0}' WHERE request_id=$1"),
        // The stored policy no longer crosses hosts, or names another host.
        format!(
            "UPDATE project_connections SET policy=jsonb_set(policy,'{{endpoints,1,host}}','\"{local}\"') WHERE request_id=$1"
        ),
        "UPDATE project_connections SET policy=jsonb_set(policy,'{endpoints,1,host}','\"pn-host-c\"') WHERE request_id=$1".to_owned(),
        "UPDATE project_connections SET policy=jsonb_set(policy,'{runner}','\"pn-other\"') WHERE request_id=$1".to_owned(),
        "UPDATE project_connections SET expires_at=expires_at+interval '1 second' WHERE request_id=$1".to_owned(),
    ] {
        sql(writer, &bad, &key(8));
        assert_eq!(
            writer.connections(runner, owner),
            Err(Error::Unavailable),
            "{bad}"
        );
        assert_eq!(
            writer.stream_targets(runner, owner),
            Err(Error::Unavailable),
            "{bad}"
        );
        assert_eq!(
            writer.reserve_withdrawal(&key(10), runner, owner, name, revision),
            Err(Error::Unavailable),
            "{bad}"
        );
        for confirmed in [&hosts[..], &hosts[..1], &[]] {
            assert_eq!(
                writer.finish_withdrawal(&key(9), &key(8), confirmed),
                Err(Error::Unavailable),
                "{bad}"
            );
        }
        assert_eq!(state(writer, &key(10)), None, "{bad}");
        assert_eq!(state(writer, &key(9)).as_deref(), Some("dispatched"));
        assert!(split_held(writer));
        sql(writer, &good, &key(8));
        assert_eq!(one(writer), Some(receipt(true)), "{bad}");
    }
    // A member released and another moved: the stored hosts still answer.
    sql(writer, release, &cell_b);
    assert_eq!(targets(writer), [target(key(8), &p, true, false)]);
    sql(writer, moved, &cell_a);
    assert_eq!(writer.relay_policy_current(runner, owner, &p), Ok(false));
    assert!(writer.relay_hosts(runner, owner, &p.project).is_err());
    assert_eq!(one(writer), Some(receipt(true)));
    assert_eq!(
        writer.reserve_disconnect(&key(10), runner, owner, name, revision),
        Err(Error::Conflict)
    );
    assert_eq!(
        writer.reserve_withdrawal(&key(10), runner, owner, name, revision),
        Ok((key(8), hosts.clone()))
    );
    // No host confirmed, then only the other host: both stay unconfirmed.
    writer.finish_withdrawal(&key(9), &key(8), &[]).unwrap();
    writer
        .finish_withdrawal(&key(10), &key(8), &hosts[1..])
        .unwrap();
    for k in [key(9), key(10)] {
        assert_eq!(state(writer, &k).as_deref(), Some("unconfirmed"));
    }
    assert_eq!(closed_by(writer, &key(8)), None);
    assert_eq!(one(writer), Some(receipt(true)));
    assert_eq!(
        writer.change_project(runner, owner, &key(3), &retire),
        Err(Error::Conflict)
    );
    assert_eq!(
        writer.reserve_withdrawal(&key(11), runner, owner, name, revision),
        Ok((key(8), hosts.clone()))
    );
    writer.finish_withdrawal(&key(11), &key(8), &hosts).unwrap();
    assert_eq!(closed_by(writer, &key(8)), Some(key(11)));
    assert!(!split_held(writer));
    assert_eq!(one(writer), None);
    assert!(targets(writer).is_empty());
    sql(writer, restore, &cell_b);
    let back = format!("UPDATE assignments SET host='{local}' WHERE id=$1");
    sql(writer, &back, &cell_a);
    assert_eq!(writer.relay_policy_current(runner, owner, &p), Ok(true));

    // C. The same calls on a same-host row target exactly its one host.
    let project = current(writer);
    let now = writer.connection_time().unwrap();
    let q = policy(&project, now - 1, now + 120);
    let host = [HOST.to_owned()];
    assert_eq!(writer.reserve_relay(&key(12), &q), Err(Error::Denied));
    writer.reserve_connection(&key(12), &q).unwrap();
    assert_eq!(stored(writer, &key(12)), (HOST.into(), None));
    assert_eq!(
        writer.reserve_withdrawal(&key(13), RUNNER, OWNER, NAME, project.revision),
        Ok((key(12), host.to_vec()))
    );
    writer.finish_withdrawal(&key(13), &key(12), &[]).unwrap();
    assert_eq!(state(writer, &key(13)).as_deref(), Some("unconfirmed"));
    assert!(is_held(writer));
    let elsewhere = "UPDATE project_connections SET host='hc-elsewhere' WHERE request_id=$1";
    sql(writer, elsewhere, &key(12));
    assert_eq!(
        writer.reserve_withdrawal(&key(14), RUNNER, OWNER, NAME, project.revision),
        Err(Error::Unavailable)
    );
    assert_eq!(state(writer, &key(14)), None);
    let home = "UPDATE project_connections SET host='hc-host' WHERE request_id=$1";
    sql(writer, home, &key(12));
    writer
        .reserve_withdrawal(&key(14), RUNNER, OWNER, NAME, project.revision)
        .unwrap();
    assert_eq!(
        writer.finish_withdrawal(&key(14), &key(12), &["hc-elsewhere".to_owned()]),
        Err(Error::Invalid)
    );
    assert!(is_held(writer));
    writer.finish_withdrawal(&key(14), &key(12), &host).unwrap();
    assert_eq!(closed_by(writer, &key(12)), Some(key(14)));
    assert!(!is_held(writer));
    assert_eq!(listed(writer), None);
}

pub(super) fn workspace_streams(writer: &Writer) {
    const WS_OWNER: &str = "ws-st-owner";
    const WS_OTHER_OWNER: &str = "ws-st-other";
    const RUNNER_A: &str = "ws-st-a";
    const RUNNER_B: &str = "ws-st-b";
    const RUNNER_UNLINKED: &str = "ws-st-unlinked";
    const RUNNER_OTHER: &str = "ws-st-other-r";
    const HOST_1: &str = "ws-st-h1";
    const HOST_2: &str = "ws-st-h2";

    let ws_key = |n: u64| format!("{:08x}{}", 0x7e10_0000 + n, "a".repeat(24));
    let ws_launch_key = |n: u64| format!("{:08x}{}", 0x7e20_0000 + n, "b".repeat(24));
    let ws_cell = |n: u64| format!("c-{}{:08x}", "7f".repeat(12), 0x7e30_0000 + n);

    let counts = || -> [i64; 8] {
        let mut db = writer.0.lock().unwrap();
        let tables = [
            "operations",
            "activity",
            "ownership",
            "assignments",
            "projects",
            "project_members",
            "project_changes",
            "project_connections",
        ];
        tables.map(|t| {
            db.query_one(&format!("SELECT count(*) FROM {t}"), &[])
                .unwrap()
                .get(0)
        })
    };

    let launch_cell = |runner: &str, host: &str, n: u64| {
        let (k, c) = (ws_launch_key(n), ws_cell(n));
        let name = format!("sandbox-{}", &k[..12]);
        let mut db = writer.0.lock().unwrap();
        let rec = Launch {
            network: "project",
            name: &name,
        };
        claim(&mut db, &k, runner, 16, "run", None, None, Some(rec)).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &host, &c],
        )
        .unwrap();
        finish(&mut db, &k, Some(host), Some(&c), "ok", false, None).unwrap();
    };

    let make_project =
        |runner: &str, owner: &str, name: &str, k: u64, c1: u64, c2: u64| -> Project {
            writer
                .change_project(
                    runner,
                    owner,
                    &ws_key(k),
                    &ProjectChange {
                        name: name.into(),
                        revision: 0,
                        members: vec![
                            Member {
                                name: "web".into(),
                                cell_id: ws_cell(c1),
                            },
                            Member {
                                name: "api".into(),
                                cell_id: ws_cell(c2),
                            },
                        ],
                        delete: false,
                    },
                )
                .unwrap()
                .into_iter()
                .find(|p| p.name == name)
                .unwrap()
        };

    let make_policy = |runner: &str,
                       owner: &str,
                       project: &Project,
                       hosts: [&str; 2],
                       issued_at: u64,
                       expires_at: u64|
     -> Policy {
        Policy {
            owner: owner.into(),
            runner: runner.into(),
            project: project.clone(),
            issued_at,
            expires_at,
            endpoints: project
                .members
                .iter()
                .map(|m| {
                    let h = if m.name == "web" { hosts[0] } else { hosts[1] };
                    Endpoint {
                        cell_id: m.cell_id.clone(),
                        host: h.into(),
                        generation: 1,
                        expires_at: expires_at + 600,
                    }
                })
                .collect(),
            rules: vec![Rule {
                from: "web".into(),
                to: "api".into(),
                port: 8080,
            }],
        }
    };

    // 1. Empty workspace and input validation: zero writes.
    let before = counts();
    let (at, empty) = writer.workspace_stream_targets(WS_OWNER, &[]).unwrap();
    assert!(at.abs_diff(writer.connection_time().unwrap()) <= 1);
    assert!(empty.is_empty());
    let (at, none) = writer
        .workspace_stream_targets(WS_OWNER, &[RUNNER_B.into(), RUNNER_A.into()])
        .unwrap();
    assert!(at.abs_diff(writer.connection_time().unwrap()) <= 1);
    assert!(none.is_empty());

    assert_eq!(
        writer.workspace_stream_targets("operator", &[]),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.workspace_stream_targets("operator", &[RUNNER_A.into()]),
        Err(Error::Denied)
    );
    assert_eq!(writer.workspace_stream_targets("", &[]), Err(Error::Denied));
    assert_eq!(
        writer.workspace_stream_targets("Bad Owner", &[]),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.workspace_stream_targets(WS_OWNER, &[WS_OWNER.into()]),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.workspace_stream_targets(WS_OWNER, &["operator".into()]),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.workspace_stream_targets(WS_OWNER, &["Bad Runner".into()]),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.workspace_stream_targets(WS_OWNER, &[RUNNER_A.into(), RUNNER_A.into()]),
        Err(Error::Invalid)
    );
    let max_runners: Vec<String> = (0..sandboxes::WORKSPACE_AGENT_LIMIT)
        .map(|i| format!("ws-st-lim-{i:02}"))
        .collect();
    let (_, max_empty) = writer
        .workspace_stream_targets(WS_OWNER, &max_runners)
        .unwrap();
    assert!(max_empty.is_empty());
    let mut too_many = max_runners;
    too_many.push("ws-st-lim-extra".into());
    assert_eq!(
        writer.workspace_stream_targets(WS_OWNER, &too_many),
        Err(Error::Invalid)
    );
    assert_eq!(counts(), before, "empty and rejected reads write nothing");

    // 2. Populate projects and opens across multiple linked runners, an
    // unlinked runner, and another owner (including on the same runner name).
    for (runner, host, cells) in [
        (RUNNER_A, HOST_1, &[1u64, 2, 3, 4, 5, 6, 13, 14][..]),
        (RUNNER_B, HOST_1, &[7, 8, 9]),
        (RUNNER_B, HOST_2, &[10]),
        (RUNNER_UNLINKED, HOST_1, &[11, 12]),
        (RUNNER_OTHER, HOST_1, &[15, 16]),
    ] {
        for &n in cells {
            launch_cell(runner, host, n);
        }
    }
    let p_zeta = make_project(RUNNER_A, WS_OWNER, "zeta", 1, 1, 2);
    let p_alpha = make_project(RUNNER_A, WS_OWNER, "alpha", 2, 3, 4);
    let p_pending = make_project(RUNNER_A, WS_OWNER, "pending", 3, 5, 6);
    let p_beta = make_project(RUNNER_B, WS_OWNER, "beta", 4, 7, 8);
    let p_relay = make_project(RUNNER_B, WS_OWNER, "relay", 5, 9, 10);
    let p_hidden = make_project(RUNNER_UNLINKED, WS_OWNER, "hidden", 6, 11, 12);
    let p_foreign = make_project(RUNNER_A, WS_OTHER_OWNER, "foreign", 7, 13, 14);
    let p_other = make_project(RUNNER_OTHER, WS_OTHER_OWNER, "other", 8, 15, 16);

    let now = writer.connection_time().unwrap();
    let pol_zeta = make_policy(
        RUNNER_A,
        WS_OWNER,
        &p_zeta,
        [HOST_1, HOST_1],
        now - 1,
        now + 120,
    );
    let pol_alpha = make_policy(
        RUNNER_A,
        WS_OWNER,
        &p_alpha,
        [HOST_1, HOST_1],
        now - 1,
        now + 120,
    );
    let pol_pending = make_policy(
        RUNNER_A,
        WS_OWNER,
        &p_pending,
        [HOST_1, HOST_1],
        now - 1,
        now + 120,
    );
    let pol_beta = make_policy(
        RUNNER_B,
        WS_OWNER,
        &p_beta,
        [HOST_1, HOST_1],
        now - 1,
        now + 120,
    );
    let pol_relay = make_policy(
        RUNNER_B,
        WS_OWNER,
        &p_relay,
        [HOST_1, HOST_2],
        now - 1,
        now + 120,
    );
    let pol_hidden = make_policy(
        RUNNER_UNLINKED,
        WS_OWNER,
        &p_hidden,
        [HOST_1, HOST_1],
        now - 1,
        now + 120,
    );
    let pol_foreign = make_policy(
        RUNNER_A,
        WS_OTHER_OWNER,
        &p_foreign,
        [HOST_1, HOST_1],
        now - 1,
        now + 120,
    );
    let pol_other = make_policy(
        RUNNER_OTHER,
        WS_OTHER_OWNER,
        &p_other,
        [HOST_1, HOST_1],
        now - 1,
        now + 120,
    );

    // zeta: confirmed
    writer.reserve_connection(&ws_key(20), &pol_zeta).unwrap();
    writer.finish_connection(&ws_key(20), None, true).unwrap();
    // alpha: unconfirmed
    writer.reserve_connection(&ws_key(21), &pol_alpha).unwrap();
    writer.finish_connection(&ws_key(21), None, false).unwrap();
    // pending: dispatched (never finished)
    writer
        .reserve_connection(&ws_key(22), &pol_pending)
        .unwrap();
    // beta: confirmed same-host
    writer.reserve_connection(&ws_key(23), &pol_beta).unwrap();
    writer.finish_connection(&ws_key(23), None, true).unwrap();
    // relay: confirmed split-host
    writer.reserve_relay(&ws_key(24), &pol_relay).unwrap();
    writer.finish_connection(&ws_key(24), None, true).unwrap();
    // unlinked runner for WS_OWNER
    writer.reserve_connection(&ws_key(25), &pol_hidden).unwrap();
    writer.finish_connection(&ws_key(25), None, true).unwrap();
    // another owner on RUNNER_A and RUNNER_OTHER
    writer
        .reserve_connection(&ws_key(26), &pol_foreign)
        .unwrap();
    writer.finish_connection(&ws_key(26), None, true).unwrap();
    writer.reserve_connection(&ws_key(27), &pol_other).unwrap();
    writer.finish_connection(&ws_key(27), None, true).unwrap();

    // 3. Unsorted runners return one consistent snapshot in (runner, name)
    // order, scoped strictly to owner and linked runners, with zero writes.
    let linked = [RUNNER_B.to_owned(), RUNNER_A.to_owned()];
    let before = counts();
    let (at, list) = writer.workspace_stream_targets(WS_OWNER, &linked).unwrap();
    assert!(at.abs_diff(writer.connection_time().unwrap()) <= 1);
    assert_eq!(
        list,
        [
            target(ws_key(21), &pol_alpha, false, false),
            target(ws_key(22), &pol_pending, false, false),
            target(ws_key(20), &pol_zeta, true, true),
            target(ws_key(23), &pol_beta, true, true),
            target(ws_key(24), &pol_relay, true, true),
        ]
    );
    // Empty runner list stays empty even when this owner has active grants.
    let (_, empty_after) = writer.workspace_stream_targets(WS_OWNER, &[]).unwrap();
    assert!(empty_after.is_empty());
    // Another owner sees only its own grants, including on shared runner name.
    let (_, other_list) = writer
        .workspace_stream_targets(WS_OTHER_OWNER, &[RUNNER_OTHER.into(), RUNNER_A.into()])
        .unwrap();
    assert_eq!(
        other_list,
        [
            target(ws_key(26), &pol_foreign, true, true),
            target(ws_key(27), &pol_other, true, true),
        ]
    );
    // Wrong runner / unlinked runner isolation.
    let (_, unlinked_only) = writer
        .workspace_stream_targets(WS_OWNER, &[RUNNER_UNLINKED.into()])
        .unwrap();
    assert_eq!(unlinked_only, [target(ws_key(25), &pol_hidden, true, true)]);
    assert_eq!(counts(), before, "workspace_stream_targets writes nothing");

    // 4. Confirmed vs current under drift and lifecycle changes.
    // Revision drift on zeta -> confirmed=true, current=false; siblings stay current.
    tamper(
        writer,
        "UPDATE projects SET revision=revision+1 WHERE actor=$1 AND owner='ws-st-owner' AND name='zeta'",
        RUNNER_A,
    );
    let (_, drifted) = writer.workspace_stream_targets(WS_OWNER, &linked).unwrap();
    assert_eq!(
        drifted,
        [
            target(ws_key(21), &pol_alpha, false, false),
            target(ws_key(22), &pol_pending, false, false),
            target(ws_key(20), &pol_zeta, true, false),
            target(ws_key(23), &pol_beta, true, true),
            target(ws_key(24), &pol_relay, true, true),
        ]
    );
    tamper(
        writer,
        "UPDATE projects SET revision=revision-1 WHERE actor=$1 AND owner='ws-st-owner' AND name='zeta'",
        RUNNER_A,
    );

    // Retired project stays visible with confirmed=true, current=false.
    tamper(
        writer,
        "UPDATE projects SET retired_at=clock_timestamp() WHERE actor=$1 AND owner='ws-st-owner' AND name='zeta'",
        RUNNER_A,
    );
    let (_, retired) = writer.workspace_stream_targets(WS_OWNER, &linked).unwrap();
    assert_eq!(retired[2], target(ws_key(20), &pol_zeta, true, false));
    assert!(retired[3].current && retired[4].current);
    tamper(
        writer,
        "UPDATE projects SET retired_at=NULL WHERE actor=$1 AND owner='ws-st-owner' AND name='zeta'",
        RUNNER_A,
    );

    // Lifecycle stop on a member of beta invalidates beta while keeping zeta & relay current.
    {
        let mut db = writer.0.lock().unwrap();
        let stop_key = ws_key(30);
        let c7 = ws_cell(7);
        claim(
            &mut db,
            &stop_key,
            RUNNER_B,
            16,
            "stop",
            Some(HOST_1),
            Some(&c7),
            None,
        )
        .unwrap();
        finish(
            &mut db,
            &stop_key,
            Some(HOST_1),
            Some(&c7),
            "ok",
            false,
            None,
        )
        .unwrap();
    }
    let (_, after_stop) = writer.workspace_stream_targets(WS_OWNER, &linked).unwrap();
    assert_eq!(
        after_stop,
        [
            target(ws_key(21), &pol_alpha, false, false),
            target(ws_key(22), &pol_pending, false, false),
            target(ws_key(20), &pol_zeta, true, true),
            target(ws_key(23), &pol_beta, true, false),
            target(ws_key(24), &pol_relay, true, true),
        ]
    );

    // Moved assignment on a split endpoint invalidates relay, then restores cleanly.
    tamper(
        writer,
        "UPDATE assignments SET host='ws-st-moved' WHERE id=$1",
        &ws_cell(10),
    );
    let (_, moved) = writer.workspace_stream_targets(WS_OWNER, &linked).unwrap();
    assert_eq!(moved[4], target(ws_key(24), &pol_relay, true, false));
    assert!(moved[2].current);
    tamper(
        writer,
        "UPDATE assignments SET host='ws-st-h2' WHERE id=$1",
        &ws_cell(10),
    );
    let (_, restored) = writer.workspace_stream_targets(WS_OWNER, &linked).unwrap();
    assert_eq!(restored[4], target(ws_key(24), &pol_relay, true, true));

    // 5. Withdrawn and expired grants disappear; unconfirmed withdrawal keeps the open.
    let (open_alpha, _) = writer
        .reserve_disconnect(&ws_key(31), RUNNER_A, WS_OWNER, "alpha", p_alpha.revision)
        .unwrap();
    assert_eq!(open_alpha, ws_key(21));
    writer
        .finish_connection(&ws_key(31), Some(&open_alpha), false)
        .unwrap();
    let (_, still_open) = writer.workspace_stream_targets(WS_OWNER, &linked).unwrap();
    assert_eq!(still_open[0], target(ws_key(21), &pol_alpha, false, false));

    let (open_alpha, _) = writer
        .reserve_disconnect(&ws_key(32), RUNNER_A, WS_OWNER, "alpha", p_alpha.revision)
        .unwrap();
    writer
        .finish_connection(&ws_key(32), Some(&open_alpha), true)
        .unwrap();
    let (open_relay, relay_hosts) = writer
        .reserve_withdrawal(&ws_key(33), RUNNER_B, WS_OWNER, "relay", p_relay.revision)
        .unwrap();
    assert_eq!(open_relay, ws_key(24));
    writer
        .finish_withdrawal(&ws_key(33), &open_relay, &relay_hosts)
        .unwrap();

    // Expire pending within the 5-second hold margin: still held, but excluded from streams.
    let expired_at = writer.connection_time().unwrap() - 2;
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE project_connections
             SET expires_at=to_timestamp($2::bigint),
                 policy=jsonb_set(policy,'{expires_at}',to_jsonb($2::bigint))
             WHERE request_id=$1",
            &[&ws_key(22), &(expired_at as i64)],
        )
        .unwrap();
    {
        let mut db = writer.0.lock().unwrap();
        let mut tx = db.transaction().unwrap();
        assert!(held(&mut tx, RUNNER_A, WS_OWNER, "pending").unwrap());
    }
    let before = counts();
    let (_, remaining) = writer.workspace_stream_targets(WS_OWNER, &linked).unwrap();
    assert_eq!(
        remaining,
        [
            target(ws_key(20), &pol_zeta, true, true),
            target(ws_key(23), &pol_beta, true, false),
        ]
    );
    assert_eq!(counts(), before);

    // 6. Corrupt row on one linked runner fails closed without affecting other owners/runners.
    tamper(
        writer,
        "UPDATE operations SET actor='ws-st-b' WHERE request_id=$1",
        &ws_key(20),
    );
    let before = counts();
    assert_eq!(
        writer.workspace_stream_targets(WS_OWNER, &linked),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer
            .workspace_stream_targets(WS_OWNER, &[RUNNER_B.into()])
            .unwrap()
            .1,
        [target(ws_key(23), &pol_beta, true, false)]
    );
    assert_eq!(
        writer
            .workspace_stream_targets(WS_OTHER_OWNER, &[RUNNER_A.into()])
            .unwrap()
            .1,
        [target(ws_key(26), &pol_foreign, true, true)]
    );
    assert_eq!(counts(), before);
    tamper(
        writer,
        "UPDATE operations SET actor='ws-st-a' WHERE request_id=$1",
        &ws_key(20),
    );
    assert_eq!(
        writer
            .workspace_stream_targets(WS_OWNER, &linked)
            .unwrap()
            .1,
        [
            target(ws_key(20), &pol_zeta, true, true),
            target(ws_key(23), &pol_beta, true, false),
        ]
    );
}
