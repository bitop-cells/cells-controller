//! Fleet placement and a separate, offline single-tenant lease simulator.
pub mod fleet;
#[cfg(feature = "pg")]
pub mod pg;
pub mod rejection;
#[cfg(feature = "pg")]
pub mod relay;
pub mod router;
pub mod sites;
pub mod store;
use cells_core::{Cell, CellSpec, Host, Isolation, Resources, State, plan, validate_hosts};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{path::Path, time::Duration};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot_create_new_database")]
    Init(std::io::Error),
    #[error("storage_error")]
    Storage(#[from] rusqlite::Error),
    #[error("invalid_stored_data")]
    Data(#[from] serde_json::Error),
    #[error("invalid_input")]
    Invalid,
    #[error("unsupported_isolation")]
    Isolation,
    #[error("idempotency_conflict")]
    Conflict,
    #[error("not_found")]
    NotFound,
    #[error("stale_generation")]
    Stale,
    #[error("invalid_state")]
    State,
    #[error("unschedulable")]
    Capacity,
    #[error("host_offline")]
    Offline,
    #[error("inconsistent_accounting")]
    Accounting,
}
type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy)]
pub enum Action {
    Stop,
    Start,
    Delete,
}

pub struct Simulator<C> {
    db: Connection,
    clock: C,
}

impl<C: Fn() -> i64> Simulator<C> {
    /// Initialization never resets an existing fleet.
    pub fn init(path: &Path, hosts: &[Host], clock: C) -> Result<Self> {
        validate_hosts(hosts).map_err(|_| Error::Invalid)?;
        let mut file = std::fs::OpenOptions::new();
        file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(0o600);
        }
        file.open(path).map_err(Error::Init)?;
        let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(include_str!("schema.sql"))?;
        tx.execute(
            "INSERT INTO fleet VALUES (1, ?)",
            [serde_json::to_string(hosts)?],
        )?;
        tx.commit()?;
        Ok(Self { db, clock })
    }

    pub fn open(path: &Path, clock: C) -> Result<Self> {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.query_row("SELECT inventory FROM fleet WHERE singleton=1", [], |_| {
            Ok(())
        })?;
        Ok(Self { db, clock })
    }

    // Serialize admission before reading the clock or the available capacity.
    // The simulator advances on each command; there is no background sweeper.
    fn transact<T>(&mut self, f: impl FnOnce(&Connection, i64) -> Result<T>) -> Result<T> {
        let mut tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = (self.clock)();
        reconcile(&tx, now)?;
        // A rejected command (e.g. restart after expiry) must not undo expiry.
        let command = tx.savepoint()?;
        let result = f(&command, now);
        if result.is_ok() {
            command.commit()?;
        } else {
            command.finish()?;
        }
        tx.commit()?;
        result
    }

    pub fn capacity(&mut self) -> Result<Vec<Host>> {
        self.transact(|db, _| inventory(db))
    }

    pub fn get(&mut self, id: &str) -> Result<Cell> {
        self.transact(|db, _| lookup(db, id))
    }

    pub fn set_online(&mut self, host: &str, online: bool) -> Result<()> {
        self.transact(|db, now| {
            if !inventory(db)?.iter().any(|h| h.id == host) {
                return Err(Error::NotFound);
            }
            if online {
                db.execute("DELETE FROM offline WHERE host=?", [host])?;
                reconcile(db, now)?;
            } else {
                db.execute("INSERT OR IGNORE INTO offline VALUES (?)", [host])?;
            }
            Ok(())
        })
    }

    pub fn create(&mut self, key: &str, spec: CellSpec) -> Result<Cell> {
        self.transact(|db, now| {
            if key.trim().is_empty() || key.len() > 128 {
                return Err(Error::Invalid);
            }
            let existing: Option<String> = db
                .query_row("SELECT id FROM cells WHERE request_key=?", [key], |r| {
                    r.get(0)
                })
                .optional()?;
            if let Some(id) = existing {
                let cell = lookup(db, &id)?;
                return if cell.spec == spec {
                    Ok(cell)
                } else {
                    Err(Error::Conflict)
                };
            }
            if spec.isolation != Isolation::Microvm {
                return Err(Error::Isolation);
            }
            let hosts = inventory(db)?;
            let host = plan(&spec, &hosts)
                .map_err(|_| Error::Invalid)?
                .proposed_host
                .ok_or(Error::Capacity)?
                .to_owned();
            let cell = Cell {
                id: db.query_row("SELECT lower(hex(randomblob(16)))", [], |r| r.get(0))?,
                generation: 1,
                host,
                expires_at: now
                    .checked_add(i64::from(spec.lease_seconds))
                    .ok_or(Error::Invalid)?,
                reserved: spec.resources,
                spec,
                state: State::Running,
            };
            db.execute(
                "INSERT INTO cells(id,request_key,record) VALUES(?,?,?)",
                params![cell.id, key, serde_json::to_string(&cell)?],
            )?;
            db.execute(
                "INSERT INTO objects VALUES (?1,'root'),(?1,'scratch')",
                [&cell.id],
            )?;
            boot(db, &cell.id)?;
            Ok(cell)
        })
    }

    pub fn change(&mut self, id: &str, generation: u64, action: Action) -> Result<Cell> {
        self.transact(|db, _| {
            let mut cell = lookup(db, id)?;
            if generation != cell.generation {
                return Err(Error::Stale);
            }
            match (action, cell.state) {
                (Action::Delete, State::Deleted) | (Action::Stop, State::Stopped) => {
                    return Ok(cell);
                }
                (Action::Delete, _) => cleanup(db, &mut cell)?,
                (Action::Stop, State::Running) => {
                    if offline(db, &cell.host)? {
                        return Err(Error::Offline);
                    }
                    db.execute(
                        "DELETE FROM objects WHERE cell_id=? AND kind IN ('vm','network','access')",
                        [id],
                    )?;
                    cell.reserved.vcpu = 0;
                    cell.reserved.memory_mib = 0;
                    cell.state = State::Stopped;
                }
                (Action::Start, State::Stopped) => {
                    // The stopped disk is already charged. Do not require a second copy.
                    let mut host = inventory(db)?
                        .into_iter()
                        .find(|h| h.id == cell.host)
                        .ok_or(Error::Accounting)?;
                    host.available.scratch_gib = host
                        .available
                        .scratch_gib
                        .checked_add(cell.reserved.scratch_gib)
                        .ok_or(Error::Accounting)?;
                    if plan(&cell.spec, &[host])
                        .map_err(|_| Error::Invalid)?
                        .proposed_host
                        .is_none()
                    {
                        return Err(Error::Capacity);
                    }
                    boot(db, id)?;
                    cell.generation = cell.generation.checked_add(1).ok_or(Error::Accounting)?;
                    cell.reserved = cell.spec.resources;
                    cell.state = State::Running;
                }
                _ => return Err(Error::State),
            }
            save(db, &cell)?;
            Ok(cell)
        })
    }
}

fn boot(db: &Connection, id: &str) -> Result<()> {
    db.execute(
        "INSERT INTO objects VALUES (?1,'vm'),(?1,'network'),(?1,'access')",
        [id],
    )?;
    Ok(())
}

fn offline(db: &Connection, host: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM offline WHERE host=?)",
        [host],
        |r| r.get(0),
    )?)
}

fn lookup(db: &Connection, id: &str) -> Result<Cell> {
    let record: String = db
        .query_row("SELECT record FROM cells WHERE id=?", [id], |r| r.get(0))
        .optional()?
        .ok_or(Error::NotFound)?;
    Ok(serde_json::from_str(&record)?)
}

fn save(db: &Connection, cell: &Cell) -> Result<()> {
    db.execute(
        "UPDATE cells SET record=? WHERE id=?",
        params![serde_json::to_string(cell)?, cell.id],
    )?;
    Ok(())
}

fn live(db: &Connection) -> Result<Vec<Cell>> {
    let mut stmt =
        db.prepare("SELECT record FROM cells WHERE json_extract(record,'$.state') != 'deleted'")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
}

// Recompute from remaining commitments rather than adding credits on delete.
// A retried delete can never return the same reservation twice.
fn inventory(db: &Connection) -> Result<Vec<Host>> {
    let raw: String = db.query_row("SELECT inventory FROM fleet WHERE singleton=1", [], |r| {
        r.get(0)
    })?;
    let mut hosts: Vec<Host> = serde_json::from_str(&raw)?;
    for host in &mut hosts {
        host.accepting &= !offline(db, &host.id)?;
    }
    for cell in live(db)? {
        let host = hosts
            .iter_mut()
            .find(|h| h.id == cell.host)
            .ok_or(Error::Accounting)?;
        host.available = host
            .available
            .checked_sub(cell.reserved)
            .ok_or(Error::Accounting)?;
    }
    Ok(hosts)
}

fn reconcile(db: &Connection, now: i64) -> Result<()> {
    for mut cell in live(db)? {
        if cell.expires_at <= now || cell.state == State::Deleting {
            cleanup(db, &mut cell)?;
            save(db, &cell)?;
        }
    }
    Ok(())
}

fn cleanup(db: &Connection, cell: &mut Cell) -> Result<()> {
    cell.state = State::Deleting;
    // Access is controller-owned. Host absence is not evidence of cleanup.
    db.execute(
        "DELETE FROM objects WHERE cell_id=? AND kind='access'",
        [&cell.id],
    )?;
    if offline(db, &cell.host)? {
        return Ok(());
    }
    db.execute(
        "DELETE FROM objects WHERE cell_id=? AND kind IN ('vm','network','root','scratch')",
        [&cell.id],
    )?;
    let remaining: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM objects WHERE cell_id=?)",
        [&cell.id],
        |r| r.get(0),
    )?;
    if !remaining {
        cell.reserved = Resources::default();
        cell.state = State::Deleted;
    }
    Ok(())
}
