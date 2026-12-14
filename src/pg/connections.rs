//! A durable hold fences membership edits across worker dispatch and
//! controller restarts. Never hold the writer or a transaction across I/O.
use super::{
    Writer, id, project_network,
    projects::{self, Error},
    sandboxes,
};
use cells_core::project::{
    Project,
    network::{Policy, Rule},
};
use postgres::Transaction;
use std::collections::{BTreeMap, BTreeSet};
type Result<T> = std::result::Result<T, Error>;

/// `host` of a split row. Never a valid label, so a reader that knows only
/// same-host rows fails closed instead of treating one worker as the whole grant.
const SPLIT: &str = "";

/// One recorded, unclosed, unexpired grant. `confirmed` means the worker
/// acknowledged the open, not that the grant is live now.
#[derive(Debug, PartialEq, Eq)]
pub struct Held {
    pub name: String,
    pub revision: u64,
    pub rules: Vec<Rule>,
    pub expires_at: u64,
    pub confirmed: bool,
}

/// A held open and its original policy. `confirmed` means the worker
/// acknowledged the open. `current` confirms only that a confirmed open still
/// matches the ledger snapshot. Live stream state still requires a worker
/// observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamTarget {
    pub key: String,
    pub policy: Policy,
    pub confirmed: bool,
    pub current: bool,
}

struct Open<'a> {
    key: &'a str,
    host: &'a str,
    policy: Policy,
    confirmed: bool,
}

pub(super) fn held(tx: &mut Transaction<'_>, actor: &str, owner: &str, name: &str) -> Result<bool> {
    // Include a clock-skew margin after the worker's hard deadline.
    Ok(tx
        .query_one(
            "SELECT EXISTS(SELECT FROM project_connections
        WHERE actor=$1 AND owner=$2 AND name=$3 AND closed_by IS NULL
        AND expires_at + interval '5 seconds' > clock_timestamp())",
            &[&actor, &owner, &name],
        )?
        .try_get(0)?)
}

/// The sorted hosts a stored row targets, or `None` unless the row agrees
/// exactly with its own immutable policy. `hosts` is NULL on a same-host row
/// and names every participating host of a split one.
#[allow(clippy::too_many_arguments)]
fn bound(
    actor: &str,
    owner: &str,
    name: &str,
    revision: u64,
    host: &str,
    hosts: Option<Vec<String>>,
    expires_at: u64,
    p: &Policy,
) -> Option<Vec<String>> {
    if !p.valid()
        || p.runner != actor
        || p.owner != owner
        || p.project.name != name
        || p.project.revision != revision
        || p.expires_at != expires_at
    {
        return None;
    }
    let Some(hosts) = hosts else {
        return (cells_core::compute::label(host) && p.endpoints.iter().all(|e| e.host == host))
            .then(|| vec![host.to_owned()]);
    };
    let exact: BTreeSet<&str> = p.endpoints.iter().map(|e| e.host.as_str()).collect();
    (host == SPLIT
        && exact.len() >= 2
        && project_network::crosses_hosts(p)
        && hosts.iter().map(String::as_str).eq(exact.iter().copied()))
    .then_some(hosts)
}

fn intent(tx: &mut Transaction<'_>, key: &str, actor: &str, verb: &str) -> Result<()> {
    if !id(key) {
        return Err(Error::Invalid);
    }
    if tx.execute(
        "INSERT INTO operations(request_id,verb,actor,state) VALUES($1,$2,$3,'dispatched')
        ON CONFLICT DO NOTHING",
        &[&key, &verb, &actor],
    )? != 1
    {
        return Err(Error::Recorded);
    }
    Ok(())
}

fn verify(tx: &mut Transaction<'_>, host: &str, p: &Policy) -> Result<bool> {
    if host == SPLIT {
        project_network::verify_relay(tx, &p.runner, &p.owner, p)
    } else {
        project_network::verify(tx, &p.runner, &p.owner, host, p)
    }
    .map_err(|_| Error::Unavailable)
}

fn stream_target(tx: &mut Transaction<'_>, open: Open<'_>) -> Result<StreamTarget> {
    if !id(open.key) {
        return Err(Error::Unavailable);
    }
    let current = open.confirmed && verify(tx, open.host, &open.policy)?;
    Ok(StreamTarget {
        key: open.key.to_owned(),
        policy: open.policy,
        confirmed: open.confirmed,
        current,
    })
}

impl Writer {
    pub fn connection_time(&self) -> Result<u64> {
        let t: i64 = self
            .1
            .snapshot(|tx| {
                Ok(tx
                    .query_one(
                        "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                        &[],
                    )?
                    .get(0))
            })
            .map_err(|_| Error::Unavailable)?;
        t.try_into().map_err(|_| Error::Unavailable)
    }

    /// Select a worker only from confirmed project launches. Revalidate
    /// under the writer lock after gathering generation and lease observations.
    pub fn connection_host(&self, actor: &str, owner: &str, project: &Project) -> Result<String> {
        projects::namespace(actor, owner)?;
        if !project.valid() || project.members.len() < 2 {
            return Err(Error::Invalid);
        }
        let ids: Vec<_> = project.members.iter().map(|m| m.cell_id.as_str()).collect();
        let rows = self
            .1
            .snapshot(|tx| {
                let cells = sandboxes::assigned_ids(tx, actor, false)?;
                if !projects::list(tx, actor, owner, &cells)
                    .map_err(|_| super::tasks::Error::Unavailable)?
                    .contains(project)
                {
                    return Ok(Vec::new());
                }
                Ok(tx.query(
                    "SELECT o.host, count(*) FROM ownership o
                JOIN operations p ON p.request_id=o.request_id AND p.network='project'
                WHERE o.actor=$1 AND o.released_at IS NULL AND o.cell_id=ANY($2) GROUP BY o.host",
                    &[&actor, &ids],
                )?)
            })
            .map_err(|_| Error::Unavailable)?;
        if rows.len() > 1 {
            return Err(Error::Conflict);
        }
        let [row] = rows.as_slice() else {
            return Err(Error::Denied);
        };
        let host: String = row.try_get(0)?;
        if row.try_get::<_, i64>(1)? != ids.len() as i64 || !cells_core::compute::label(&host) {
            return Err(Error::Denied);
        }
        Ok(host)
    }

    /// Every member's own live host, for building a relay policy. Read-only;
    /// refuses unless `project` is the exact active membership and each Cell
    /// is the runner's unreleased, assigned project-network launch.
    pub fn relay_hosts(
        &self,
        actor: &str,
        owner: &str,
        project: &Project,
    ) -> Result<BTreeMap<String, String>> {
        projects::namespace(actor, owner)?;
        if !project.valid() || project.members.len() < 2 {
            return Err(Error::Invalid);
        }
        let ids: Vec<_> = project.members.iter().map(|m| m.cell_id.as_str()).collect();
        let rows = self
            .1
            .snapshot(|tx| {
                let cells = sandboxes::assigned_ids(tx, actor, false)?;
                if !projects::list(tx, actor, owner, &cells)
                    .map_err(|_| super::tasks::Error::Unavailable)?
                    .contains(project)
                {
                    return Ok(Vec::new());
                }
                Ok(tx.query(
                    "SELECT o.cell_id, o.host FROM ownership o
                JOIN operations p ON p.request_id=o.request_id AND p.actor=o.actor
                 AND p.network='project' AND p.state='ok' AND p.cell_id=o.cell_id AND p.host=o.host
                JOIN assignments a ON a.id=o.cell_id AND a.host=o.host
                WHERE o.actor=$1 AND o.released_at IS NULL AND o.cell_id=ANY($2)",
                    &[&actor, &ids],
                )?)
            })
            .map_err(|_| Error::Unavailable)?;
        let mut hosts = BTreeMap::new();
        for row in &rows {
            let (cell, host): (String, String) = (row.try_get(0)?, row.try_get(1)?);
            if !cells_core::compute::label(&host) || hosts.insert(cell, host).is_some() {
                return Err(Error::Denied);
            }
        }
        let wanted: BTreeSet<&str> = ids.iter().copied().collect();
        if wanted.len() != ids.len() || !hosts.keys().map(String::as_str).eq(wanted) {
            return Err(Error::Denied);
        }
        Ok(hosts)
    }

    pub fn reserve_connection(&self, key: &str, p: &Policy) -> Result<()> {
        if !p.valid() {
            return Err(Error::Invalid);
        }
        let host = &p.endpoints[0].host;
        if !p.endpoints.iter().all(|e| &e.host == host) {
            return Err(Error::Denied);
        }
        self.reserve(key, p, None)
    }

    /// Record a cross-host open for the isolated relay pilot. Same lock, hold
    /// and transaction as a same-host open, with every endpoint verified
    /// against its own exact host. The participating hosts are stored sorted.
    pub fn reserve_relay(&self, key: &str, p: &Policy) -> Result<()> {
        if !p.valid() {
            return Err(Error::Invalid);
        }
        let hosts: BTreeSet<&str> = p.endpoints.iter().map(|e| e.host.as_str()).collect();
        if hosts.len() < 2 || !project_network::crosses_hosts(p) {
            return Err(Error::Denied);
        }
        let hosts = hosts.into_iter().map(str::to_owned).collect();
        self.reserve(key, p, Some(hosts))
    }

    fn reserve(&self, key: &str, p: &Policy, hosts: Option<Vec<String>>) -> Result<()> {
        let (actor, owner, name) = (&p.runner, &p.owner, &p.project.name);
        let host = if hosts.is_some() {
            SPLIT
        } else {
            p.endpoints[0].host.as_str()
        };
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction()?;
        intent(&mut tx, key, actor, "project-open")?;
        if held(&mut tx, actor, owner, name)? {
            return Err(Error::Conflict);
        }
        sandboxes::assigned_ids(&mut tx, actor, true).map_err(|_| Error::Unavailable)?;
        if !verify(&mut tx, host, p)? {
            return Err(Error::Conflict);
        }
        let raw = serde_json::to_string(p).map_err(|_| Error::Unavailable)?;
        let expiry = i64::try_from(p.expires_at).map_err(|_| Error::Invalid)?;
        tx.execute("INSERT INTO project_connections(request_id,actor,owner,name,revision,host,policy,expires_at,hosts)
          VALUES($1,$2,$3,$4,$5,$6,$7::text::jsonb,to_timestamp($8::bigint),$9)",
            &[&key,actor,owner,name,&(p.project.revision as i64),&host,&raw,&expiry,&hosts])?;
        tx.commit()?;
        Ok(())
    }

    /// Grants a withdrawal can still target, as of one primary clock reading.
    /// No member or approval requirement, so a held grant stays discoverable
    /// after a stop or release. One read-only snapshot; any malformed row
    /// fails the whole read.
    pub fn connections(&self, actor: &str, owner: &str) -> Result<(u64, Vec<Held>)> {
        projects::namespace(actor, owner)?;
        self.read_connections(&[actor], owner, false, |_, open| {
            Ok(Held {
                name: open.policy.project.name,
                revision: open.policy.project.revision,
                rules: open.policy.rules,
                expires_at: open.policy.expires_at,
                confirmed: open.confirmed,
            })
        })
    }

    /// List unclosed, unexpired grants in project name order. Keep unconfirmed
    /// and drifted grants visible with `current = false`, even if the project
    /// has changed revision or retired. Verify in the same read-only snapshot.
    pub fn stream_targets(&self, actor: &str, owner: &str) -> Result<(u64, Vec<StreamTarget>)> {
        projects::namespace(actor, owner)?;
        self.read_connections(&[actor], owner, true, stream_target)
    }

    /// List unclosed, unexpired grants for an authenticated workspace owner
    /// across its specified linked runners in `(runner, name)` order. Uses one
    /// primary, read-only snapshot and one whole-second `observed_at`, keeping
    /// unconfirmed and drifted grants visible with `current = false`.
    pub fn workspace_stream_targets(
        &self,
        owner: &str,
        runners: &[String],
    ) -> Result<(u64, Vec<StreamTarget>)> {
        if !cells_core::compute::label(owner) || owner == "operator" {
            return Err(Error::Denied);
        }
        if runners.len() > sandboxes::WORKSPACE_AGENT_LIMIT {
            return Err(Error::Invalid);
        }
        let mut ordered = BTreeSet::new();
        for runner in runners {
            projects::namespace(runner, owner)?;
            if !ordered.insert(runner.as_str()) {
                return Err(Error::Invalid);
            }
        }
        let actors: Vec<&str> = ordered.into_iter().collect();
        self.read_connections(&actors, owner, true, stream_target)
    }

    fn read_connections<T>(
        &self,
        actors: &[&str],
        owner: &str,
        include_stale: bool,
        map: impl Fn(&mut Transaction<'_>, Open<'_>) -> Result<T>,
    ) -> Result<(u64, Vec<T>)> {
        if actors.len() > sandboxes::WORKSPACE_AGENT_LIMIT {
            return Err(Error::Unavailable);
        }
        let allowed: BTreeSet<&str> = actors.iter().copied().collect();
        if allowed.len() != actors.len() {
            return Err(Error::Unavailable);
        }
        let read = |tx: &mut Transaction<'_>| -> Result<(u64, Vec<T>)> {
            let now: i64 = tx
                .query_one(
                    "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                    &[],
                )?
                .try_get(0)?;
            let observed_at = u64::try_from(now).map_err(|_| Error::Unavailable)?;
            if actors.is_empty() {
                return Ok((observed_at, Vec::new()));
            }
            let max_rows = actors
                .len()
                .checked_mul(projects::LIMIT)
                .ok_or(Error::Unavailable)?;
            let limit = i64::try_from(max_rows.checked_add(1).ok_or(Error::Unavailable)?)
                .map_err(|_| Error::Unavailable)?;
            // Whole-second expiries: expires_at > floor(now) iff > now.
            let rows = tx.query(
                "SELECT c.actor,c.name,c.revision,c.host,c.policy::text,
                 floor(extract(epoch FROM c.expires_at))::bigint,
                 extract(epoch FROM c.expires_at)=floor(extract(epoch FROM c.expires_at)),
                 o.verb,o.actor,o.state,c.hosts,c.request_id
                 FROM project_connections c
                 JOIN projects p ON p.actor=c.actor AND p.owner=c.owner AND p.name=c.name
                  AND ($5 OR (p.retired_at IS NULL AND p.revision=c.revision))
                 JOIN operations o ON o.request_id=c.request_id
                 WHERE c.actor=ANY($1::text[]) AND c.owner=$2 AND c.closed_by IS NULL
                  AND c.expires_at > to_timestamp($3::bigint)
                 ORDER BY c.actor COLLATE \"C\", c.name COLLATE \"C\" LIMIT $4",
                &[&actors, &owner, &now, &limit, &include_stale],
            )?;
            if rows.len() > max_rows {
                return Err(Error::Unavailable);
            }
            let mut out = Vec::with_capacity(rows.len());
            let mut previous: Option<(&str, &str)> = None;
            let mut actor_rows = 0usize;
            for row in &rows {
                let actor: &str = row.try_get(0)?;
                let name: &str = row.try_get(1)?;
                let revision =
                    u64::try_from(row.try_get::<_, i64>(2)?).map_err(|_| Error::Unavailable)?;
                let host: &str = row.try_get(3)?;
                let p: Policy =
                    serde_json::from_str(row.try_get(4)?).map_err(|_| Error::Unavailable)?;
                let expires_at =
                    u64::try_from(row.try_get::<_, i64>(5)?).map_err(|_| Error::Unavailable)?;
                let whole: bool = row.try_get(6)?;
                let (verb, by, state): (&str, &str, &str) =
                    (row.try_get(7)?, row.try_get(8)?, row.try_get(9)?);
                let confirmed = match state {
                    "ok" => true,
                    "dispatched" | "unconfirmed" => false,
                    _ => return Err(Error::Unavailable),
                };
                let hosts: Option<Vec<String>> = row.try_get(10)?;
                if !allowed.contains(actor)
                    || !whole
                    || p.issued_at > observed_at
                    || expires_at <= observed_at
                    || bound(actor, owner, name, revision, host, hosts, expires_at, &p).is_none()
                    || verb != "project-open"
                    || by != actor
                    || previous.is_some_and(|last| last >= (actor, name))
                {
                    return Err(Error::Unavailable);
                }
                actor_rows = if previous.is_some_and(|(last_actor, _)| last_actor == actor) {
                    actor_rows + 1
                } else {
                    1
                };
                if actor_rows > projects::LIMIT {
                    return Err(Error::Unavailable);
                }
                previous = Some((actor, name));
                let open = Open {
                    key: row.try_get(11)?,
                    host,
                    policy: p,
                    confirmed,
                };
                out.push(map(tx, open)?);
            }
            Ok((observed_at, out))
        };
        self.1
            .snapshot(|tx| read(tx).map_err(|_| super::tasks::Error::Unavailable))
            .map_err(|_| Error::Unavailable)
    }

    pub fn reserve_disconnect(
        &self,
        key: &str,
        actor: &str,
        owner: &str,
        name: &str,
        revision: u64,
    ) -> Result<(String, String)> {
        projects::namespace(actor, owner)?;
        let rev = i64::try_from(revision).map_err(|_| Error::Invalid)?;
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction()?;
        intent(&mut tx, key, actor, "project-close")?;
        let row = tx
            .query_opt(
                "SELECT request_id,host,hosts IS NOT NULL FROM project_connections
            WHERE actor=$1 AND owner=$2 AND name=$3 AND revision=$4 AND closed_by IS NULL
            AND expires_at + interval '5 seconds' > clock_timestamp()",
                &[&actor, &owner, &name, &rev],
            )?
            .ok_or(Error::Conflict)?;
        // One host cannot close a split grant; use `reserve_withdrawal`.
        if row.try_get(2)? {
            return Err(Error::Conflict);
        }
        let result = (row.try_get(0)?, row.try_get(1)?);
        tx.commit()?;
        Ok(result)
    }

    pub fn finish_connection(
        &self,
        key: &str,
        closing: Option<&str>,
        confirmed: bool,
    ) -> Result<()> {
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction()?;
        let state = if confirmed { "ok" } else { "unconfirmed" };
        let verb = if closing.is_some() {
            "project-close"
        } else {
            "project-open"
        };
        if tx.execute(
            "UPDATE operations SET state=$2,finished_at=clock_timestamp()
          WHERE request_id=$1 AND verb=$3 AND state='dispatched'",
            &[&key, &state, &verb],
        )? != 1
        {
            return Err(Error::Unavailable);
        }
        if let Some(open)=closing && confirmed
            && tx.execute("UPDATE project_connections SET closed_by=$1 WHERE request_id=$2 AND closed_by IS NULL AND hosts IS NULL",
                &[&key,&open])?!=1{return Err(Error::Unavailable)}
        tx.commit()?;
        Ok(())
    }

    /// Record a close intent for a same-host or split grant and return its
    /// open and every host that must close it, sorted. The targets come from
    /// the stored row, checked against its own policy, never from current
    /// membership, so withdrawal survives drift. A malformed row is refused.
    pub fn reserve_withdrawal(
        &self,
        key: &str,
        actor: &str,
        owner: &str,
        name: &str,
        revision: u64,
    ) -> Result<(String, Vec<String>)> {
        projects::namespace(actor, owner)?;
        let rev = i64::try_from(revision).map_err(|_| Error::Invalid)?;
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction()?;
        intent(&mut tx, key, actor, "project-close")?;
        let row = tx
            .query_opt(
                "SELECT c.request_id,c.host,c.hosts,c.policy::text,
                 floor(extract(epoch FROM c.expires_at))::bigint,
                 extract(epoch FROM c.expires_at)=floor(extract(epoch FROM c.expires_at)),
                 o.verb,o.actor
                 FROM project_connections c JOIN operations o ON o.request_id=c.request_id
                 WHERE c.actor=$1 AND c.owner=$2 AND c.name=$3 AND c.revision=$4
                  AND c.closed_by IS NULL
                  AND c.expires_at + interval '5 seconds' > clock_timestamp()",
                &[&actor, &owner, &name, &rev],
            )?
            .ok_or(Error::Conflict)?;
        let open: String = row.try_get(0)?;
        let host: String = row.try_get(1)?;
        let p: Policy =
            serde_json::from_str(&row.try_get::<_, String>(3)?).map_err(|_| Error::Unavailable)?;
        let expires_at =
            u64::try_from(row.try_get::<_, i64>(4)?).map_err(|_| Error::Unavailable)?;
        let (verb, by): (String, String) = (row.try_get(6)?, row.try_get(7)?);
        if !row.try_get::<_, bool>(5)? || verb != "project-open" || by != actor {
            return Err(Error::Unavailable);
        }
        let hosts = bound(
            actor,
            owner,
            name,
            revision,
            &host,
            row.try_get(2)?,
            expires_at,
            &p,
        )
        .ok_or(Error::Unavailable)?;
        tx.commit()?;
        Ok((open, hosts))
    }

    /// Finish a withdrawal. The hold is released only when `confirmed_hosts`
    /// is exactly every stored target of `open`; any proper subset, including
    /// none, records the close as unconfirmed and keeps the hold. A host that
    /// is not a target, or one named twice, is refused and records nothing.
    pub fn finish_withdrawal(
        &self,
        key: &str,
        open: &str,
        confirmed_hosts: &[String],
    ) -> Result<()> {
        let confirmed: BTreeSet<&str> = confirmed_hosts.iter().map(String::as_str).collect();
        if confirmed.len() != confirmed_hosts.len() {
            return Err(Error::Invalid);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction()?;
        let row = tx
            .query_opt(
                "SELECT actor,owner,name,revision,host,hosts,policy::text,
                 floor(extract(epoch FROM expires_at))::bigint,
                 extract(epoch FROM expires_at)=floor(extract(epoch FROM expires_at))
                 FROM project_connections WHERE request_id=$1 AND closed_by IS NULL FOR UPDATE",
                &[&open],
            )?
            .ok_or(Error::Unavailable)?;
        let (actor, owner, name): (String, String, String) =
            (row.try_get(0)?, row.try_get(1)?, row.try_get(2)?);
        let revision = u64::try_from(row.try_get::<_, i64>(3)?).map_err(|_| Error::Unavailable)?;
        let host: String = row.try_get(4)?;
        let p: Policy =
            serde_json::from_str(&row.try_get::<_, String>(6)?).map_err(|_| Error::Unavailable)?;
        let expires_at =
            u64::try_from(row.try_get::<_, i64>(7)?).map_err(|_| Error::Unavailable)?;
        if !row.try_get::<_, bool>(8)? {
            return Err(Error::Unavailable);
        }
        let targets = bound(
            &actor,
            &owner,
            &name,
            revision,
            &host,
            row.try_get(5)?,
            expires_at,
            &p,
        )
        .ok_or(Error::Unavailable)?;
        let targets: BTreeSet<&str> = targets.iter().map(String::as_str).collect();
        if !confirmed.is_subset(&targets) {
            return Err(Error::Invalid);
        }
        let release = confirmed == targets;
        let state = if release { "ok" } else { "unconfirmed" };
        if tx.execute(
            "UPDATE operations SET state=$2,finished_at=clock_timestamp()
          WHERE request_id=$1 AND verb='project-close' AND state='dispatched' AND actor=$3",
            &[&key, &state, &actor],
        )? != 1
        {
            return Err(Error::Unavailable);
        }
        if release
            && tx.execute(
                "UPDATE project_connections SET closed_by=$1 WHERE request_id=$2 AND closed_by IS NULL",
                &[&key, &open],
            )? != 1
        {
            return Err(Error::Unavailable);
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(super) fn test_relay(writer: &Writer, split: &Policy) {
    tests::relay_recovery(writer, split);
}

#[cfg(test)]
pub(super) fn test_receipts(writer: &Writer, p: &Policy) {
    use cells_core::project::ProjectChange;
    let (a, o, name, revision) = (&p.runner, &p.owner, &p.project.name, p.project.revision);
    let key = |i| format!("fedcbafe{i:024x}");
    let edit = ProjectChange {
        name: name.clone(),
        revision,
        members: vec![],
        delete: true,
    };
    assert_eq!(
        writer.connection_host(a, o, &p.project).unwrap(),
        p.endpoints[0].host
    );
    writer.reserve_connection(&key(1), p).unwrap();
    assert_eq!(
        writer.change_project(a, o, &key(2), &edit),
        Err(Error::Conflict)
    );
    writer.finish_connection(&key(1), None, false).unwrap();
    let (_, listed) = writer.connections(a, o).unwrap();
    assert_eq!(
        listed,
        vec![Held {
            name: name.clone(),
            revision,
            rules: p.rules.clone(),
            expires_at: p.expires_at,
            confirmed: false,
        }]
    );
    assert_eq!(writer.reserve_connection(&key(1), p), Err(Error::Recorded));
    assert_eq!(writer.reserve_connection(&key(3), p), Err(Error::Conflict));
    assert_eq!(
        writer.reserve_disconnect(&key(4), a, "different", name, revision),
        Err(Error::Conflict)
    );
    assert_eq!(
        writer.reserve_disconnect(&key(4), a, o, name, revision + 1),
        Err(Error::Conflict)
    );
    let (open, _) = writer
        .reserve_disconnect(&key(4), a, o, name, revision)
        .unwrap();
    assert_eq!(open, key(1));
    writer
        .finish_connection(&key(4), Some(&open), false)
        .unwrap();
    assert_eq!(
        writer.change_project(a, o, &key(2), &edit),
        Err(Error::Conflict)
    );
    let (open, _) = writer
        .reserve_disconnect(&key(5), a, o, name, revision)
        .unwrap();
    writer
        .finish_connection(&key(5), Some(&open), true)
        .unwrap();
    writer.reserve_connection(&key(6), p).unwrap();
    writer.finish_connection(&key(6), None, true).unwrap();
    writer.0.lock().unwrap().execute("UPDATE project_connections SET expires_at=clock_timestamp()-interval '10 seconds' WHERE request_id=$1",&[&key(6)]).unwrap();
    assert_eq!(
        writer.reserve_disconnect(&key(7), a, o, name, revision),
        Err(Error::Conflict)
    );
    tests::hold_recovery(writer);
    tests::workspace_streams(writer);
}
