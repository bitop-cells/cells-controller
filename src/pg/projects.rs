//! Managed VM grouping for a dedicated service runner and its explicit
//! compute owner. A project only names a set of the runner's own confirmed
//! sandboxes: no worker call, no traffic, DNS, grant, quota or Cell change.
//! Reads use one snapshot; every mutation is one locked primary transaction
//! with one ordinary operations row as its single-use audit key.
use super::{Writer, id, sandboxes};
use cells_core::compute::label as principal;
use cells_core::project::{Member, Project, ProjectChange};
use postgres::Transaction;
use std::collections::{BTreeMap, BTreeSet};

/// Active names per (runner, owner). Also the most members
/// a project can hold: the largest runner quota.
pub const LIMIT: usize = sandboxes::LIMIT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Conflict,
    Recorded,
    Full,
    Unavailable,
    Denied,
}
impl From<postgres::Error> for Error {
    fn from(_: postgres::Error) -> Self {
        Self::Unavailable
    }
}
type Result<T> = std::result::Result<T, Error>;

/// Active projects of one namespace, members filtered to current inventory.
pub(super) fn list(
    tx: &mut Transaction<'_>,
    actor: &str,
    owner: &str,
    cells: &BTreeSet<String>,
) -> Result<Vec<Project>> {
    let mut projects: BTreeMap<String, Project> = BTreeMap::new();
    let limit = i64::try_from(LIMIT + 1).map_err(|_| Error::Unavailable)?;
    let rows = tx.query(
        "SELECT name,revision FROM projects WHERE actor=$1 AND owner=$2
         AND retired_at IS NULL ORDER BY name COLLATE \"C\" LIMIT $3",
        &[&actor, &owner, &limit],
    )?;
    if rows.len() > LIMIT {
        return Err(Error::Unavailable);
    }
    for row in &rows {
        let name: String = row.try_get(0).map_err(|_| Error::Unavailable)?;
        let revision: i64 = row.try_get(1).map_err(|_| Error::Unavailable)?;
        let revision = u64::try_from(revision).map_err(|_| Error::Unavailable)?;
        projects.insert(
            name.clone(),
            Project {
                name,
                revision,
                members: Vec::new(),
            },
        );
    }
    let rows = tx.query(
        "SELECT m.project,m.member,m.cell_id FROM project_members m
         JOIN projects p ON p.actor=m.actor AND p.owner=m.owner AND p.name=m.project
         WHERE m.actor=$1 AND m.owner=$2 AND p.retired_at IS NULL
         ORDER BY m.project COLLATE \"C\", m.member COLLATE \"C\" LIMIT $3",
        &[&actor, &owner, &((LIMIT * LIMIT + 1) as i64)],
    )?;
    if rows.len() > LIMIT * LIMIT {
        return Err(Error::Unavailable);
    }
    let mut seen = BTreeSet::new();
    for row in &rows {
        let project: String = row.try_get(0).map_err(|_| Error::Unavailable)?;
        let name: String = row.try_get(1).map_err(|_| Error::Unavailable)?;
        let cell: String = row.try_get(2).map_err(|_| Error::Unavailable)?;
        if !seen.insert(cell.clone()) {
            return Err(Error::Unavailable);
        }
        // A released, unassigned or reattributed Cell disappears at once.
        if !cells.contains(&cell) {
            continue;
        }
        let entry = projects.get_mut(&project).ok_or(Error::Unavailable)?;
        entry.members.push(Member {
            name,
            cell_id: cell,
        });
    }
    let out: Vec<Project> = projects.into_values().collect();
    if out.iter().any(|p| !p.valid() || p.members.len() > LIMIT) {
        return Err(Error::Unavailable);
    }
    Ok(out)
}

/// A dedicated service runner acting for its explicit compute owner.
pub(super) fn namespace(actor: &str, owner: &str) -> Result<()> {
    if !principal(actor)
        || !principal(owner)
        || actor == "operator"
        || owner == "operator"
        || actor == owner
    {
        return Err(Error::Denied);
    }
    Ok(())
}

// Take the audit lock before locking assignments and ownership, as in
// the delete trigger. Refusals roll back both the key and audit event.
fn record(tx: &mut Transaction<'_>, actor: &str, key: &str, delete: bool) -> Result<()> {
    let verb = if delete {
        "project-delete"
    } else {
        "project-set"
    };
    let inserted = tx.execute(
        "INSERT INTO operations(request_id,verb,actor,state,finished_at)
         VALUES ($1,$2,$3,'ok',clock_timestamp()) ON CONFLICT DO NOTHING",
        &[&key, &verb, &actor],
    )?;
    if inserted != 1 {
        return Err(Error::Recorded);
    }
    Ok(())
}

fn apply(
    tx: &mut Transaction<'_>,
    actor: &str,
    owner: &str,
    change: &ProjectChange,
    revision: i64,
    cells: &BTreeSet<String>,
) -> Result<()> {
    let current = tx
        .query_opt(
            "SELECT revision,retired_at IS NOT NULL FROM projects
             WHERE actor=$1 AND owner=$2 AND name=$3 FOR UPDATE",
            &[&actor, &owner, &change.name],
        )?
        .map(|row| -> Result<(i64, bool)> {
            Ok((
                row.try_get(0).map_err(|_| Error::Unavailable)?,
                row.try_get(1).map_err(|_| Error::Unavailable)?,
            ))
        })
        .transpose()?;
    match current {
        // Reactivation continues the revision so edits from an earlier incarnation cannot apply.
        None | Some((_, true)) if revision == 0 && !change.delete => {
            let used: i64 = tx
                .query_one(
                    "SELECT count(*) FROM projects WHERE actor=$1 AND owner=$2 AND retired_at IS NULL",
                    &[&actor, &owner],
                )?
                .try_get(0)
                .map_err(|_| Error::Unavailable)?;
            if used >= LIMIT as i64 {
                return Err(Error::Full);
            }
            tx.execute(
                "INSERT INTO projects(actor,owner,name,revision) VALUES ($1,$2,$3,1)
                 ON CONFLICT (actor,owner,name) DO UPDATE
                 SET revision=projects.revision+1,retired_at=NULL,updated_at=clock_timestamp()
                 WHERE projects.retired_at IS NOT NULL",
                &[&actor, &owner, &change.name],
            )?;
        }
        Some((current, false)) if revision > 0 && current == revision => {
            tx.execute(
                "UPDATE projects SET revision=revision+1,updated_at=clock_timestamp(),
                 retired_at=CASE WHEN $4 THEN clock_timestamp() END
                 WHERE actor=$1 AND owner=$2 AND name=$3",
                &[&actor, &owner, &change.name, &change.delete],
            )?;
            tx.execute(
                "DELETE FROM project_members WHERE actor=$1 AND owner=$2 AND project=$3",
                &[&actor, &owner, &change.name],
            )?;
        }
        // Stale revision, retired name or reference to an unknown project.
        _ => return Err(Error::Conflict),
    }
    if change.members.is_empty() {
        return Ok(());
    }
    if change.members.iter().any(|m| !cells.contains(&m.cell_id)) {
        return Err(Error::Denied);
    }
    let requested: Vec<&str> = change.members.iter().map(|m| m.cell_id.as_str()).collect();
    // A confirmed Cell belongs to one project. Another namespace keeps its binding.
    if tx
        .query_one(
            "SELECT EXISTS(SELECT FROM project_members WHERE cell_id=ANY($1::text[]))",
            &[&requested],
        )?
        .try_get::<_, bool>(0)
        .map_err(|_| Error::Unavailable)?
    {
        return Err(Error::Conflict);
    }
    for m in &change.members {
        tx.execute(
            "INSERT INTO project_members(actor,owner,project,member,cell_id)
             VALUES ($1,$2,$3,$4,$5)",
            &[&actor, &owner, &change.name, &m.name, &m.cell_id],
        )?;
    }
    Ok(())
}

impl Writer {
    /// The caller has established a dedicated service runner and its
    /// explicit compute owner. One read-only snapshot, no ledger row.
    pub fn projects(&self, actor: &str, owner: &str) -> Result<Vec<Project>> {
        namespace(actor, owner)?;
        self.1
            .snapshot(|tx| {
                let cells = sandboxes::assigned_ids(tx, actor, false)?;
                list(tx, actor, owner, &cells).map_err(|_| super::tasks::Error::Unavailable)
            })
            .map_err(|_| Error::Unavailable)
    }

    /// Create or reopen at zero, replace or retire at the exact current revision.
    /// A committed change consumes its key and a second use conflicts; a
    /// refused change commits nothing. Returns the namespace as committed.
    pub fn change_project(
        &self,
        actor: &str,
        owner: &str,
        key: &str,
        change: &ProjectChange,
    ) -> Result<Vec<Project>> {
        namespace(actor, owner)?;
        if !id(key) || !change.valid() {
            return Err(Error::Invalid);
        }
        let revision = i64::try_from(change.revision).map_err(|_| Error::Invalid)?;
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction()?;
        record(&mut tx, actor, key, change.delete)?;
        if super::connections::held(&mut tx, actor, owner, &change.name)? {
            return Err(Error::Conflict);
        }
        let cells =
            sandboxes::assigned_ids(&mut tx, actor, true).map_err(|_| Error::Unavailable)?;
        apply(&mut tx, actor, owner, change, revision, &cells)?;
        if tx.execute(
            "INSERT INTO project_changes(request_id,actor,owner,name,revision)
             SELECT $1,actor,owner,name,revision FROM projects
             WHERE actor=$2 AND owner=$3 AND name=$4",
            &[&key, &actor, &owner, &change.name],
        )? != 1
        {
            return Err(Error::Unavailable);
        }
        let out = list(&mut tx, actor, owner, &cells)?;
        tx.commit()?;
        Ok(out)
    }
}

#[cfg(test)]
pub(super) fn test_projects(writer: &Writer, ledger: &mut super::Ledger) {
    use super::{claim, finish};
    let (runner, other, owner, moved) = ("pj-runner", "pj-other", "pj-owner", "pj-owner-new");
    let host = "pj-host";
    let key = |n: u64| format!("{:012x}{}", 0x9f000 + n, "c".repeat(20));
    let cell = |n: u64| format!("c-{:032x}", 0x9f000 + n);
    let op = |n: u64| format!("{:032x}", 0x7e000 + n);
    let launch = |actor: &str, n: u64, name: Option<String>, ok: bool| {
        let (k, c) = (key(n), cell(n));
        let name = name.unwrap_or_else(|| format!("sandbox-{}", &k[..12]));
        let mut db = writer.0.lock().unwrap();
        claim(&mut db, &k, actor, 16, "run", None, None, None).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &host, &c],
        )
        .unwrap();
        let status = if ok { "ok" } else { "unconfirmed" };
        finish(&mut db, &k, Some(host), Some(&c), status, false, None).unwrap();
    };
    let member = |name: &str, n: u64| Member {
        name: name.into(),
        cell_id: cell(n),
    };
    let set = |name: &str, revision: u64, members: Vec<Member>| ProjectChange {
        name: name.into(),
        revision,
        members,
        delete: false,
    };
    let retire = |name: &str, revision: u64| ProjectChange {
        name: name.into(),
        revision,
        members: Vec::new(),
        delete: true,
    };
    let project = |name: &str, revision: u64, members: Vec<Member>| Project {
        name: name.into(),
        revision,
        members,
    };
    let scalar = |sql: &str, k: &str| -> i64 {
        writer
            .0
            .lock()
            .unwrap()
            .query_one(sql, &[&k])
            .unwrap()
            .get(0)
    };
    // Ownership, assignments and quota state never change through a project.
    let fleet = || -> Vec<String> {
        let mut db = writer.0.lock().unwrap();
        let mut rows: Vec<String> = db
            .query(
                "SELECT request_id||'|'||actor||'|'||coalesce(cell_id,'')||'|'||
                 coalesce(host,'')||'|'||(released_at IS NULL)::text FROM ownership
                 ORDER BY request_id",
                &[],
            )
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        rows.extend(
            db.query(
                "SELECT name||'|'||host||'|'||coalesce(id,'') FROM assignments ORDER BY name",
                &[],
            )
            .unwrap()
            .iter()
            .map(|r| r.get::<_, String>(0)),
        );
        rows
    };
    let ops = || -> i64 {
        writer
            .0
            .lock()
            .unwrap()
            .query_one("SELECT count(*) FROM operations", &[])
            .unwrap()
            .get(0)
    };

    // Fences on the caller and the change shape, before any database work.
    assert_eq!(writer.projects(runner, owner).unwrap(), vec![]);
    for (a, o) in [
        ("operator", owner),
        (runner, "operator"),
        (runner, runner),
        ("Bad", owner),
    ] {
        assert_eq!(writer.projects(a, o), Err(Error::Denied));
        assert_eq!(
            writer.change_project(a, o, &op(0), &set("web", 0, vec![])),
            Err(Error::Denied)
        );
    }
    for (k, change) in [
        ("short".to_owned(), set("web", 0, vec![])),
        (op(0).to_uppercase(), set("web", 0, vec![])),
        (op(0), set("Web", 0, vec![])),
        (op(0), set("web", 0, vec![member("a", 1), member("a", 2)])),
        (op(0), set("web", 0, vec![member("a", 1), member("b", 1)])),
        (op(0), retire("web", 0)),
        (
            op(0),
            ProjectChange {
                members: vec![member("a", 1)],
                ..retire("web", 1)
            },
        ),
        (op(0), set("web", 1 << 53, vec![])),
    ] {
        assert_eq!(
            writer.change_project(runner, owner, &k, &change),
            Err(Error::Invalid)
        );
    }

    launch(runner, 1, None, true);
    launch(runner, 2, None, true);
    launch(runner, 3, None, true);
    launch(other, 4, None, true);
    // Unconfirmed launches and other names are never this runner's sandboxes.
    launch(runner, 5, None, false);
    launch(runner, 6, Some(format!("job-{}", &key(6)[..12])), true);
    let base = fleet();
    // Same predicates as the sandbox listing.
    let listed: BTreeSet<String> = writer.sandboxes(runner).unwrap()["cells"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(listed, BTreeSet::from([cell(1), cell(2), cell(3)]));

    // Create at revision 0, audited once by an ordinary operation.
    let before = ops();
    let web = writer
        .change_project(
            runner,
            owner,
            &op(1),
            &set("web", 0, vec![member("b", 2), member("a", 1)]),
        )
        .unwrap();
    assert_eq!(
        web,
        vec![project("web", 1, vec![member("a", 1), member("b", 2)])]
    );
    assert_eq!(ops(), before + 1);
    assert_eq!(
        scalar(
            "SELECT count(*) FROM activity WHERE request_id=$1 AND actor='pj-runner'
             AND verb='project-set' AND state='ok' AND host IS NULL AND cell_id IS NULL",
            &op(1)
        ),
        1
    );
    assert_eq!(writer.projects(runner, owner).unwrap(), web);
    assert_eq!(fleet(), base, "a project never changes Cells or quota");

    // Replay: the key is spent and nothing changes, even with the same change.
    assert_eq!(
        writer.change_project(runner, owner, &op(1), &set("web", 0, vec![member("a", 1)])),
        Err(Error::Recorded)
    );
    assert_eq!(
        writer.change_project(runner, owner, &op(1), &set("api", 0, vec![])),
        Err(Error::Recorded)
    );
    assert_eq!(writer.projects(runner, owner).unwrap(), web);
    // A refused change commits nothing, so its key is not recorded.
    assert_eq!(
        writer.change_project(runner, owner, &op(2), &set("web", 0, vec![])),
        Err(Error::Conflict)
    );
    assert_eq!(
        scalar(
            "SELECT count(*) FROM operations WHERE request_id=$1",
            &op(2)
        ),
        0
    );

    // Stale update: only the exact current revision replaces membership.
    for stale in [2, 5] {
        assert_eq!(
            writer.change_project(runner, owner, &op(3), &set("web", stale, vec![])),
            Err(Error::Conflict)
        );
    }
    let web = writer
        .change_project(runner, owner, &op(3), &set("web", 1, vec![member("c", 3)]))
        .unwrap();
    assert_eq!(web, vec![project("web", 2, vec![member("c", 3)])]);
    assert_eq!(
        writer.change_project(runner, owner, &op(4), &set("web", 1, vec![member("a", 1)])),
        Err(Error::Conflict)
    );

    // Fences: no other runner's Cell, no unconfirmed launch, no other name.
    for n in [4, 5, 6, 0x99] {
        assert_eq!(
            writer.change_project(runner, owner, &op(5), &set("api", 0, vec![member("x", n)])),
            Err(Error::Denied)
        );
    }
    // A Cell belongs to one project, even within the namespace.
    assert_eq!(
        writer.change_project(runner, owner, &op(5), &set("api", 0, vec![member("x", 3)])),
        Err(Error::Conflict)
    );
    let both = writer
        .change_project(
            runner,
            owner,
            &op(5),
            &set("api", 0, vec![member("x", 1), member("y", 2)]),
        )
        .unwrap();
    assert_eq!(
        both,
        vec![
            project("api", 1, vec![member("x", 1), member("y", 2)]),
            project("web", 2, vec![member("c", 3)]),
        ]
    );
    // Another runner under the same owner has its own namespace and Cells.
    let theirs = writer
        .change_project(other, owner, &op(6), &set("web", 0, vec![member("a", 4)]))
        .unwrap();
    assert_eq!(theirs, vec![project("web", 1, vec![member("a", 4)])]);
    assert_eq!(
        writer.change_project(other, owner, &op(7), &set("web", 1, vec![member("a", 1)])),
        Err(Error::Denied)
    );
    assert_eq!(writer.projects(runner, owner).unwrap(), both);

    // Owner change: the new namespace starts empty, the old binding stands.
    assert_eq!(writer.projects(runner, moved).unwrap(), vec![]);
    assert_eq!(
        writer.change_project(runner, moved, &op(8), &set("web", 2, vec![])),
        Err(Error::Conflict)
    );
    assert_eq!(
        writer.change_project(runner, moved, &op(8), &retire("web", 2)),
        Err(Error::Conflict)
    );
    assert_eq!(
        writer.change_project(runner, moved, &op(8), &set("web", 0, vec![member("c", 3)])),
        Err(Error::Conflict)
    );
    let fresh = writer
        .change_project(runner, moved, &op(8), &set("web", 0, vec![]))
        .unwrap();
    assert_eq!(fresh, vec![project("web", 1, vec![])]);
    assert_eq!(writer.projects(runner, owner).unwrap(), both);
    assert_eq!(writer.projects(other, owner).unwrap(), theirs);
    assert_eq!(fleet(), base);

    // Release: a verified deletion drops the member at once, revision kept.
    {
        let mut db = writer.0.lock().unwrap();
        let del = op(0x50);
        claim(
            &mut db,
            &del,
            runner,
            8,
            "delete",
            Some(host),
            Some(&cell(1)),
            None,
        )
        .unwrap();
        finish(&mut db, &del, Some(host), Some(&cell(1)), "ok", false, None).unwrap();
    }
    let released = vec![
        project("api", 1, vec![member("y", 2)]),
        project("web", 2, vec![member("c", 3)]),
    ];
    assert_eq!(writer.projects(runner, owner).unwrap(), released);
    // The stale mapping cannot be reinstated, and replacing drops it.
    assert_eq!(
        writer.change_project(runner, owner, &op(9), &set("api", 1, vec![member("x", 1)])),
        Err(Error::Denied)
    );
    assert_eq!(
        scalar(
            "SELECT count(*) FROM project_members WHERE cell_id=$1",
            &cell(1)
        ),
        1
    );
    // Reconciliation that no longer reports a Cell drops it too. A name
    // reserved again under a new ID is never attributed to the old key.
    let mut rest: Vec<(String, String)> = writer
        .0
        .lock()
        .unwrap()
        .query(
            "SELECT name,id FROM assignments WHERE host=$1 AND id<>$2",
            &[&host, &cell(3)],
        )
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    rest.push((format!("sandbox-{}", &key(3)[..12]), cell(0x77)));
    ledger.observe(host, &rest).unwrap();
    assert_eq!(
        writer.projects(runner, owner).unwrap(),
        vec![
            project("api", 1, vec![member("y", 2)]),
            project("web", 2, vec![])
        ]
    );
    // An assignment that moved hosts is no longer this launch.
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE assignments SET host='pj-elsewhere' WHERE id=$1",
            &[&cell(2)],
        )
        .unwrap();
    assert_eq!(
        writer.projects(runner, owner).unwrap(),
        vec![project("api", 1, vec![]), project("web", 2, vec![])]
    );
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE assignments SET host=$2 WHERE id=$1",
            &[&cell(2), &host],
        )
        .unwrap();
    let api = writer
        .change_project(runner, owner, &op(9), &set("api", 1, vec![member("y", 2)]))
        .unwrap();
    assert_eq!(api[0], project("api", 2, vec![member("y", 2)]));
    assert_eq!(
        scalar(
            "SELECT count(*) FROM project_members WHERE cell_id=$1",
            &cell(1)
        ),
        0
    );

    // Deletion retires the grouping only: Cells, ownership and quota stay.
    let fleet_before = fleet();
    assert_eq!(
        writer.change_project(runner, owner, &op(10), &retire("api", 1)),
        Err(Error::Conflict)
    );
    let left = writer
        .change_project(runner, owner, &op(10), &retire("api", 2))
        .unwrap();
    assert_eq!(left, vec![project("web", 2, vec![])]);
    assert_eq!(fleet(), fleet_before);
    assert_eq!(
        scalar(
            "SELECT count(*) FROM activity WHERE request_id=$1 AND verb='project-delete'",
            &op(10)
        ),
        1
    );
    let listed: Vec<String> = writer.sandboxes(runner).unwrap()["cells"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(listed, vec![cell(2)]);
    // A stale edit cannot reactivate a project, nor can the original create key.
    assert_eq!(
        writer.change_project(runner, owner, &op(5), &set("api", 0, vec![])),
        Err(Error::Recorded)
    );
    for change in [set("api", 3, vec![]), retire("api", 3)] {
        assert_eq!(
            writer.change_project(runner, owner, &op(11), &change),
            Err(Error::Conflict)
        );
    }
    // Its Cell is free for another project.
    writer
        .change_project(runner, owner, &op(11), &set("web", 2, vec![member("y", 2)]))
        .unwrap();

    let reopened = writer
        .change_project(runner, owner, &op(30), &set("api", 0, vec![]))
        .unwrap();
    assert_eq!(reopened[0], project("api", 4, vec![]));
    assert_eq!(
        writer.change_project(runner, owner, &op(31), &set("api", 1, vec![])),
        Err(Error::Conflict)
    );
    assert_eq!(
        scalar(
            "SELECT count(*) FROM project_changes WHERE request_id=$1 AND actor='pj-runner' AND owner='pj-owner' AND name='api' AND revision=4",
            &op(30)
        ),
        1
    );

    // Only active names count toward the cap.
    for (i, name) in ["n3", "n4", "n5", "n6", "n7", "n8"].iter().enumerate() {
        writer
            .change_project(runner, owner, &op(12 + i as u64), &set(name, 0, vec![]))
            .unwrap();
    }
    assert_eq!(
        writer.change_project(runner, owner, &op(20), &set("n9", 0, vec![])),
        Err(Error::Full)
    );
    assert_eq!(writer.projects(runner, owner).unwrap().len(), 8);
    writer
        .change_project(runner, owner, &op(31), &retire("api", 4))
        .unwrap();
    writer
        .change_project(runner, owner, &op(32), &set("newname", 0, vec![]))
        .unwrap();
    assert_eq!(writer.projects(runner, owner).unwrap().len(), 8);
    // Another namespace is not affected by this cap.
    writer
        .change_project(runner, moved, &op(20), &set("n9", 0, vec![]))
        .unwrap();

    // A malformed stored row fails the read closed.
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO projects(actor,owner,name,revision) VALUES ('pj-broken',$1,'Bad',1)",
            &[&owner],
        )
        .unwrap();
    assert_eq!(writer.projects("pj-broken", owner), Err(Error::Unavailable));
    assert_eq!(writer.projects(runner, owner).unwrap().len(), 8);
}
