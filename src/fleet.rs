//! Single-operator placement gate. The host independently enforces admission.
//! Persist the chosen destination BEFORE dispatch, never fail over a lost reply.
use cells_core::{CellSpec, Host, Isolation, Resources, compute::Launch, plan};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

pub struct Controller {
    db: Connection,
    _guard: File,
}

fn db_error(_: rusqlite::Error) -> io::Error {
    io::Error::other("fleet database error")
}

impl Controller {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let file = |name: &str| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(dir.join(name))
        };
        let guard = file("placement.lock")?;
        guard.lock()?;
        file("placement.sqlite")?;
        let db = Connection::open(dir.join("placement.sqlite")).map_err(db_error)?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS assignments (
              name TEXT PRIMARY KEY, host TEXT NOT NULL, id TEXT UNIQUE
            );",
        )
        .map_err(db_error)?;
        Ok(Self { db, _guard: guard })
    }
    pub fn destination(&self, id: &str) -> io::Result<Option<String>> {
        self.db
            .query_row("SELECT host FROM assignments WHERE id=?", [id], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_error)
    }
    pub fn assigned(&self, name: &str) -> io::Result<Option<String>> {
        self.db
            .query_row("SELECT host FROM assignments WHERE name=?", [name], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_error)
    }
    pub fn reserve(&self, name: &str, host: &str) -> io::Result<()> {
        self.db
            .execute(
                "INSERT INTO assignments(name,host) VALUES (?,?)",
                params![name, host],
            )
            .map_err(db_error)?;
        Ok(())
    }
    // Only a successful, complete list from the recorded host may release a
    // name. A lost response is not evidence that the allocation was removed.
    pub fn observe(&mut self, host: &str, items: &[(String, String)]) -> io::Result<()> {
        let tx = self.db.transaction().map_err(db_error)?;
        tx.execute("DELETE FROM assignments WHERE host=?", [host])
            .map_err(db_error)?;
        for (name, id) in items {
            tx.execute(
                "INSERT INTO assignments VALUES (?,?,?)",
                params![name, host, id],
            )
            .map_err(db_error)?;
        }
        tx.commit().map_err(db_error)
    }
    pub fn confirm(&self, name: &str, host: &str, id: &str) -> io::Result<()> {
        if self
            .db
            .execute(
                "UPDATE assignments SET id=? WHERE name=? AND host=? AND id IS NULL",
                params![id, name, host],
            )
            .map_err(db_error)?
            != 1
        {
            return Err(io::Error::other("assignment changed"));
        }
        Ok(())
    }
    pub fn deleted(&self, id: &str, host: &str) -> io::Result<()> {
        self.db
            .execute(
                "DELETE FROM assignments WHERE id=? AND host=?",
                params![id, host],
            )
            .map_err(db_error)?;
        Ok(())
    }
}
pub(crate) fn placement_spec(spec: &Launch) -> CellSpec {
    CellSpec {
        name: spec.name.clone(),
        isolation: Isolation::Microvm,
        resources: spec.cost(),
        lease_seconds: spec.lease_seconds,
    }
}
/// Spread first by free CPU, then memory, then disk; preserve configured order on ties.
pub fn choose<'a>(spec: &Launch, hosts: &'a [Host]) -> Option<&'a str> {
    spec.validate().ok()?;
    let cell = placement_spec(spec);
    let report = plan(&cell, hosts).ok()?;
    // Keep consecutive project launches together while the first eligible
    // worker has capacity. No caller-supplied host placement.
    if spec.network == "project" {
        let first = report.proposed_host?;
        return hosts.iter().map(|h| h.id.as_str()).find(|h| *h == first);
    }
    hosts
        .iter()
        .rev()
        .filter(|h| {
            report
                .evaluations
                .iter()
                .any(|e| e.host == h.id && e.reasons.is_empty())
        })
        .max_by_key(|h| {
            let Resources {
                vcpu,
                memory_mib,
                scratch_gib,
            } = h.available;
            (vcpu, memory_mib, scratch_gib)
        })
        .map(|h| h.id.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_core::compute::POOL;
    #[test]
    fn spread_and_charge_overhead() {
        let s = Launch::parse("demo", &["--class", "nano"]).unwrap();
        let mut hosts = ["a", "b"].map(|name| Host {
            id: name.into(),
            accepting: true,
            supports: vec![Isolation::Microvm],
            available: POOL,
        });
        assert_eq!(choose(&s, &hosts), Some("a"));
        hosts[0].available.vcpu = 1;
        assert_eq!(choose(&s, &hosts), Some("b"));
        let private = Launch::parse("api", &["--image", "ubuntu", "--network", "project"]).unwrap();
        assert_eq!(choose(&private, &hosts), Some("a"));
        hosts[1].accepting = false;
        hosts[0].available.memory_mib = 767;
        assert_eq!(choose(&s, &hosts), None);
        hosts[0].available.memory_mib = 768;
        assert_eq!(choose(&s, &hosts), Some("a"));
    }
    #[test]
    fn uncertainty_survives_restart_and_wrong_host() {
        let d = tempfile::tempdir().unwrap();
        Controller::open(d.path())
            .unwrap()
            .reserve("demo", "host-a")
            .unwrap();
        let mut c = Controller::open(d.path()).unwrap();
        c.observe("host-b", &[]).unwrap();
        assert!(c.reserve("demo", "host-b").is_err());
        c.observe("host-a", &[("demo".into(), "id".into())])
            .unwrap();
        assert_eq!(c.destination("id").unwrap().unwrap(), "host-a");
        c.deleted("id", "host-b").unwrap();
        assert!(c.assigned("demo").unwrap().is_some());
        c.observe("host-a", &[]).unwrap();
        c.reserve("demo", "host-b").unwrap();
    }
}
