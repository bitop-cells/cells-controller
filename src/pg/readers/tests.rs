use super::Action::{Issue, Read, Revoke, Status};
use super::Error::{Conflict, Denied, Unknown};
use super::{Binding, Grant, Writer};
use crate::pg::{Launch, claim, finish};
use cells_core::project::{Member, Project, ProjectChange};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

const RUNNER: &str = "r49a-runner";
const OWNER: &str = "r49a-owner";
const HOST: &str = "r49a-host";

// Sandbox names use only the first 12 digits of the launch key.
fn key(cell: u16, op: u16) -> String {
    format!("49a0ce11{cell:04x}{op:020x}")
}

fn run(writer: &Writer, cell: u16, member: &str) -> Member {
    let id = key(cell, 0);
    let name = format!("sandbox-{}", &id[..12]);
    let cid = format!("c-49a{cell:029x}");
    let mut db = writer.0.lock().unwrap();
    let launch = Some(Launch {
        network: "none",
        name: &name,
    });
    claim(&mut db, &id, RUNNER, 3, "run", None, None, launch).unwrap();
    db.execute(
        "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
        &[&name, &HOST, &cid],
    )
    .unwrap();
    finish(&mut db, &id, Some(HOST), Some(&cid), "ok", false, None).unwrap();
    Member {
        name: member.into(),
        cell_id: cid,
    }
}

fn release(writer: &Writer, id: &str, member: &Member) {
    let mut db = writer.0.lock().unwrap();
    let cid = member.cell_id.as_str();
    claim(
        &mut db,
        id,
        RUNNER,
        3,
        "delete",
        Some(HOST),
        Some(cid),
        None,
    )
    .unwrap();
    finish(&mut db, id, Some(HOST), Some(cid), "ok", false, None).unwrap();
}

fn counts(writer: &Writer) -> (i64, i64) {
    let row = writer
        .0
        .lock()
        .unwrap()
        .query_one(
            "SELECT (SELECT count(*) FROM operations), (SELECT count(*) FROM activity)",
            &[],
        )
        .unwrap();
    (row.get(0), row.get(1))
}

fn receipt(g: &Grant, state: &str, issued: &str, revoked: Option<&str>) -> Value {
    json!({"grant":g, "state":state, "issued_by":issued, "revoked_by":revoked})
}

pub(in crate::pg) fn test_readers(writer: &Writer) {
    let web = run(writer, 1, "web");
    let db = run(writer, 2, "db");
    let set = |id: &str, revision| {
        let change = ProjectChange {
            name: "demo".into(),
            revision,
            members: vec![web.clone(), db.clone()],
            delete: false,
        };
        let expected = Project {
            name: change.name.clone(),
            revision: revision + 1,
            members: vec![db.clone(), web.clone()],
        };
        assert_eq!(
            writer.change_project(RUNNER, OWNER, id, &change).unwrap(),
            vec![expected.clone()]
        );
        expected
    };
    let expires_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let reader = |n: u16, project: &Project| {
        let binding = Binding {
            credential_id: format!("49a{n:061x}"),
            runner: RUNNER.into(),
            owner: OWNER.into(),
            project: project.name.clone(),
        };
        let grant = Grant {
            credential_id: binding.credential_id.clone(),
            project: project.clone(),
            expires_at,
        };
        (binding, grant)
    };
    let check = |b: &Binding, g: &Grant, state: &str, issued: &str, revoked: Option<&str>| {
        let before = counts(writer);
        assert_eq!(
            writer.project_reader(b, Status).unwrap(),
            receipt(g, state, issued, revoked)
        );
        let expected = if state == "active" {
            Ok(json!(g))
        } else {
            Err(Denied)
        };
        for _ in 0..2 {
            assert_eq!(writer.project_reader(b, Read), expected);
        }
        assert_eq!(counts(writer), before);
    };

    let create = key(0, 1);
    let issued = key(0, 2);
    let revoked = key(0, 3);
    let next = key(0, 4);
    let original = set(&create, 0);
    let (a, grant) = reader(1, &original);
    let (b, second) = reader(2, &original);
    let mut unsorted = grant.clone();
    unsorted.project.members.reverse();
    let mut swapped = grant.clone();
    swapped.project.members[0].cell_id = web.cell_id.clone();
    swapped.project.members[1].cell_id = db.cell_id.clone();
    assert!(swapped.valid());
    let before = counts(writer);
    for bad in [&unsorted, &swapped] {
        assert_eq!(writer.project_reader(&a, Issue(&issued, bad)), Err(Denied));
    }
    assert_eq!(
        writer.project_reader(&a, Issue(&create, &grant)),
        Err(Conflict)
    );
    assert_eq!(writer.project_reader(&a, Status), Err(Unknown));
    assert_eq!(counts(writer), before);
    assert_eq!(
        writer.project_reader(&a, Issue(&issued, &grant)).unwrap(),
        receipt(&grant, "active", &issued, None)
    );
    let after = counts(writer);
    assert_eq!(after, (before.0 + 1, before.1 + 1));

    // A lost reply is recovered through status. Neither the credential
    // nor the operation key can be used for a second grant.
    assert_eq!(
        writer.project_reader(&a, Issue(&issued, &grant)),
        Err(Conflict)
    );
    assert_eq!(
        writer.project_reader(&a, Issue(&next, &grant)),
        Err(Conflict)
    );
    assert_eq!(
        writer.project_reader(&b, Issue(&issued, &second)),
        Err(Conflict)
    );
    assert_eq!(writer.project_reader(&a, Revoke(&issued)), Err(Conflict));
    for wrong in [
        Binding {
            runner: "r49a-other".into(),
            ..a.clone()
        },
        Binding {
            owner: "r49a-other-owner".into(),
            ..a.clone()
        },
        Binding {
            project: "other".into(),
            ..a.clone()
        },
        b.clone(),
    ] {
        assert_eq!(
            writer.project_reader(&wrong, Issue(&next, &grant)),
            Err(Denied)
        );
        assert_eq!(writer.project_reader(&wrong, Status), Err(Unknown));
        assert_eq!(writer.project_reader(&wrong, Read), Err(Unknown));
        assert_eq!(
            writer.project_reader(&wrong, Revoke(&revoked)),
            Err(Conflict)
        );
    }
    assert_eq!(counts(writer), after);
    check(&a, &grant, "active", &issued, None);

    // Withdrawal alone denies access even with both original members live.
    assert_eq!(
        writer.project_reader(&a, Revoke(&revoked)).unwrap(),
        receipt(&grant, "revoked", &issued, Some(&revoked))
    );
    assert_eq!(writer.project_reader(&a, Revoke(&next)), Err(Conflict));
    assert_eq!(
        writer.project_reader(&a, Issue(&next, &grant)),
        Err(Conflict)
    );
    check(&a, &grant, "revoked", &issued, Some(&revoked));
    assert_eq!(counts(writer), (after.0 + 1, after.1 + 1));

    // Even an edit preserving every member invalidates the prior revision.
    writer.project_reader(&b, Issue(&next, &second)).unwrap();
    check(&b, &second, "active", &next, None);
    let current = set(&key(0, 5), original.revision);
    check(&b, &second, "changed", &next, None);
    let withdraw = key(0, 6);
    writer.project_reader(&b, Revoke(&withdraw)).unwrap();

    // A new revision cannot revive a withdrawn credential, and a fresh
    // credential cannot be issued the obsolete revision.
    let (_, renewed) = reader(2, &current);
    let (_, stale) = reader(3, &original);
    let (c, live) = reader(3, &current);
    let last = key(0, 7);
    assert_eq!(
        writer.project_reader(&b, Issue(&last, &renewed)),
        Err(Conflict)
    );
    check(&b, &second, "revoked", &next, Some(&withdraw));
    assert_eq!(writer.project_reader(&c, Issue(&last, &stale)), Err(Denied));
    writer.project_reader(&c, Issue(&last, &live)).unwrap();
    check(&c, &live, "active", &last, None);

    // Keep the assignment until cleanup to isolate the ownership release.
    // The visible subset still has the same revision and is a valid grant
    // shape, but cannot stand in for the complete recorded membership.
    release(writer, &key(1, 1), &web);
    let remaining = Project {
        members: vec![db.clone()],
        ..current
    };
    assert_eq!(
        writer.projects(RUNNER, OWNER).unwrap(),
        vec![remaining.clone()]
    );
    check(&c, &live, "changed", &last, None);
    let (d, partial) = reader(4, &remaining);
    assert!(partial.valid());
    let before = counts(writer);
    assert_eq!(
        writer.project_reader(&d, Issue(&key(0, 8), &partial)),
        Err(Denied)
    );
    assert_eq!(writer.project_reader(&d, Status), Err(Unknown));
    assert_eq!(counts(writer), before);
    check(&a, &grant, "revoked", &issued, Some(&revoked));

    release(writer, &key(2, 1), &db);
    assert_eq!(writer.runner_admission(RUNNER, 3).unwrap().used, 0);
    assert_eq!(
        writer
            .0
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM assignments WHERE host=$1 AND id IN ($2,$3)",
                &[&HOST, &web.cell_id, &db.cell_id],
            )
            .unwrap(),
        2
    );
}
