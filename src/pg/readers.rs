//! A new client leaf can receive one grant. Only the approving member
//! can inspect the durable receipt. A reader sees the active grant alone.
use super::{Writer, id, projects, sandboxes};
use cells_core::project::{
    self,
    reader::{Grant, fingerprint},
};
use postgres::{IsolationLevel, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::test_readers;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub credential_id: String,
    pub runner: String,
    pub owner: String,
    pub project: String,
}

impl Binding {
    pub fn valid(&self) -> bool {
        fingerprint(&self.credential_id)
            && project::label(&self.project)
            && projects::namespace(&self.runner, &self.owner).is_ok()
    }
    fn accepts(&self, grant: &Grant) -> bool {
        self.credential_id == grant.credential_id
            && self.project == grant.project.name
            && grant.valid()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Unknown,
    Conflict,
    Unavailable,
}
impl From<postgres::Error> for Error {
    fn from(_: postgres::Error) -> Self {
        Self::Unavailable
    }
}
type Result<T> = std::result::Result<T, Error>;

pub enum Action<'a> {
    Issue(&'a str, &'a Grant),
    Revoke(&'a str),
    Status,
    Read,
}

fn clock(tx: &mut Transaction<'_>) -> Result<u64> {
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )?
        .try_get(0)?;
    u64::try_from(now).map_err(|_| Error::Unavailable)
}

// Do not authorize a partial project. Deletion can remove one member
// from the visible projection without incrementing the project revision.
fn exact(tx: &mut Transaction<'_>, b: &Binding, g: &Grant) -> Result<bool> {
    let cells = sandboxes::assigned_ids(tx, &b.runner, true).map_err(|_| Error::Unavailable)?;
    let visible =
        projects::list(tx, &b.runner, &b.owner, &cells).map_err(|_| Error::Unavailable)?;
    if !visible.contains(&g.project) {
        return Ok(false);
    }
    let count: i64 = tx
        .query_one(
            "SELECT count(*) FROM project_members WHERE actor=$1 AND owner=$2 AND project=$3",
            &[&b.runner, &b.owner, &b.project],
        )?
        .try_get(0)?;
    Ok(count == g.project.members.len() as i64)
}

fn record(tx: &mut Transaction<'_>, b: &Binding, key: &str, verb: &str) -> Result<()> {
    if !id(key) {
        return Err(Error::Denied);
    }
    if tx.execute(
        "INSERT INTO operations(request_id,actor,verb,state,finished_at)
        VALUES ($1,$2,$3,'ok',clock_timestamp()) ON CONFLICT DO NOTHING",
        &[&key, &b.owner, &verb],
    )? != 1
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

impl Writer {
    /// Revalidate the whole binding under the same short accounting lock
    /// as project changes and assignment reconciliation. No worker I/O.
    pub fn project_reader(&self, b: &Binding, action: Action<'_>) -> Result<Value> {
        if !b.valid() {
            return Err(Error::Denied);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])?;
        let leaf = &b.credential_id;
        match action {
            Action::Issue(key, g) => {
                if !b.accepts(g) || !exact(&mut tx, b, g)? {
                    return Err(Error::Denied);
                }
                let now = clock(&mut tx)?;
                if !g.active(now) {
                    return Err(Error::Denied);
                }
                record(&mut tx, b, key, "reader-issue")?;
                let raw = serde_json::to_string(g).map_err(|_| Error::Unavailable)?;
                if tx.execute("INSERT INTO project_reader_grants
                     (credential_id,runner,owner,project,revision,grant_body,issued_at,expires_at,issued_by)
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING",
                     &[leaf,&b.runner,&b.owner,&b.project,&(g.project.revision as i64),&raw,
                       &(now as i64),&(g.expires_at as i64),&key])?!=1 {return Err(Error::Conflict);}
            }
            Action::Revoke(key) => {
                // Withdrawal remains possible after project drift or expiry.
                record(&mut tx, b, key, "reader-revoke")?;
                if tx.execute(
                    "UPDATE project_reader_grants SET revoked_by=$5
                   WHERE credential_id=$1 AND runner=$2 AND owner=$3 AND project=$4
                     AND revoked_by IS NULL",
                    &[leaf, &b.runner, &b.owner, &b.project, &key],
                )? != 1
                {
                    return Err(Error::Conflict);
                }
            }
            Action::Read | Action::Status => {}
        }
        let row = tx
            .query_opt(
                "SELECT grant_body,revision,issued_at,expires_at,issued_by,revoked_by
              FROM project_reader_grants
              WHERE credential_id=$1 AND runner=$2 AND owner=$3 AND project=$4 FOR SHARE",
                &[leaf, &b.runner, &b.owner, &b.project],
            )?
            .ok_or(Error::Unknown)?;
        let g = Grant::parse(row.try_get::<_, &str>(0)?.as_bytes()).ok_or(Error::Unavailable)?;
        let issued_at: i64 = row.try_get(2)?;
        let issued_by: &str = row.try_get(4)?;
        let revoked_by: Option<&str> = row.try_get(5)?;
        if !b.accepts(&g)
            || row.try_get::<_, i64>(1)? != g.project.revision as i64
            || row.try_get::<_, i64>(3)? != g.expires_at as i64
            || issued_at <= 0
            || !g.active(issued_at as u64)
            || !id(issued_by)
            || revoked_by.is_some_and(|s| !id(s))
        {
            return Err(Error::Unavailable);
        }
        let state = if revoked_by.is_some() {
            "revoked"
        } else {
            let current = exact(&mut tx, b, &g)?;
            let now = clock(&mut tx)?;
            if now < issued_at as u64 || !g.active(now) {
                "expired"
            } else if !current {
                "changed"
            } else {
                "active"
            }
        };
        if matches!(action, Action::Issue(..) | Action::Read) && state != "active" {
            return Err(Error::Denied);
        }
        tx.commit()?;
        if matches!(action, Action::Read) {
            Ok(json!(g))
        } else {
            Ok(json!({"grant":g,"state":state,"issued_by":issued_by,"revoked_by":revoked_by}))
        }
    }
}
