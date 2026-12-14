//! Lost opens, withdrawal and automatic release of the membership hold,
//! against the isolated PostgreSQL ledger. A second `Writer` on its own
//! session stands in for a restarted controller.
use super::super::{Launch, Writer, claim, db_error, finish, tasks};
use super::{Error, Held, held};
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
    // Malformed or misbound rows fail the whole read closed.
    let set_issued = |at: u64| {
        writer.0.lock().unwrap().execute(
            "UPDATE project_connections SET policy=jsonb_set(policy,'{issued_at}',to_jsonb($2::bigint)) WHERE request_id=$1",
            &[&key(8), &(at as i64)],
        ).unwrap();
    };
    set_issued(p.expires_at - 1);
    assert_eq!(writer.connections(RUNNER, OWNER), Err(Error::Unavailable));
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
        tamper(writer, undo, &key(8));
    }
    // A record whose project is not at its revision is not listed.
    let bump = "UPDATE projects SET revision=revision+$1::text::bigint WHERE actor='hc-runner'";
    tamper(writer, bump, "1");
    assert_eq!(listed(writer), None);
    tamper(writer, bump, "-1");
    assert!(listed(writer).unwrap().confirmed);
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
