//! A durable hold fences membership edits across worker dispatch and
//! controller restarts. Never hold the writer or a transaction across I/O.
use super::{
    Writer, id, project_network,
    projects::{self, Error},
    sandboxes,
};
use cells_core::project::{Project, network::Policy};
use postgres::Transaction;
type Result<T> = std::result::Result<T, Error>;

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

    pub fn reserve_connection(&self, key: &str, p: &Policy) -> Result<()> {
        if !p.valid() {
            return Err(Error::Invalid);
        }
        let (actor, owner, name, host) =
            (&p.runner, &p.owner, &p.project.name, &p.endpoints[0].host);
        if !p.endpoints.iter().all(|e| &e.host == host) {
            return Err(Error::Denied);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction()?;
        intent(&mut tx, key, actor, "project-open")?;
        if held(&mut tx, actor, owner, name)? {
            return Err(Error::Conflict);
        }
        sandboxes::assigned_ids(&mut tx, actor, true).map_err(|_| Error::Unavailable)?;
        if !project_network::verify(&mut tx, actor, owner, host, p)
            .map_err(|_| Error::Unavailable)?
        {
            return Err(Error::Conflict);
        }
        let raw = serde_json::to_string(p).map_err(|_| Error::Unavailable)?;
        let expiry = i64::try_from(p.expires_at).map_err(|_| Error::Invalid)?;
        tx.execute("INSERT INTO project_connections(request_id,actor,owner,name,revision,host,policy,expires_at)
          VALUES($1,$2,$3,$4,$5,$6,$7::text::jsonb,to_timestamp($8::bigint))",
            &[&key,actor,owner,name,&(p.project.revision as i64),host,&raw,&expiry])?;
        tx.commit()?;
        Ok(())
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
                "SELECT request_id,host FROM project_connections
            WHERE actor=$1 AND owner=$2 AND name=$3 AND revision=$4 AND closed_by IS NULL
            AND expires_at + interval '5 seconds' > clock_timestamp()",
                &[&actor, &owner, &name, &rev],
            )?
            .ok_or(Error::Conflict)?;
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
            && tx.execute("UPDATE project_connections SET closed_by=$1 WHERE request_id=$2 AND closed_by IS NULL",
                &[&key,&open])?!=1{return Err(Error::Unavailable)}
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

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
}
