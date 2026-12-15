//! PostgreSQL storage for the single-writer service. Connections use
//! verified server names and the dedicated CNPG CA. No URI in argv or logs.
#[cfg(feature = "alerts")]
pub mod alerts;
#[cfg(feature = "budgets")]
pub mod budgets;
#[cfg(feature = "catalog")]
pub mod catalog;
pub mod connections;
#[cfg(feature = "containers")]
pub mod containers;
#[cfg(feature = "control-plane")]
pub mod control_plane;
#[cfg(feature = "events")]
pub mod events;
#[cfg(feature = "gpu-eval")]
pub mod gpu;
#[cfg(feature = "handoff")]
pub mod handoff;
#[cfg(feature = "control-plane")]
pub mod host_enroll;
#[cfg(feature = "lifecycle")]
pub mod lifecycle;
#[cfg(any(
    feature = "terminal",
    feature = "previews",
    feature = "member",
    feature = "handoff",
    feature = "renewal",
    feature = "schedules",
    feature = "secrets",
    feature = "snapshots",
    feature = "volumes",
    feature = "lifecycle"
))]
mod live;
#[cfg(feature = "long-services")]
pub mod long_services;
#[cfg(feature = "net-plane")]
pub mod net_plane;
#[cfg(test)]
mod network;
#[cfg(any(feature = "previews", feature = "member"))]
pub mod shared;
#[cfg(feature = "previews")]
pub use shared as previews;
#[cfg(feature = "policy")]
pub mod policy;
#[cfg(feature = "policy-engine")]
pub mod policy_engine;
pub mod project_network;
pub mod projects;
#[cfg(feature = "project-reader")]
pub mod readers;
#[cfg(feature = "renewal")]
pub mod renewal;
mod sandboxes;
#[cfg(feature = "schedules")]
pub mod schedules;
#[cfg(feature = "sdn")]
pub mod sdn;
#[cfg(feature = "secrets")]
pub mod secrets;
#[cfg(feature = "insights")]
pub use sandboxes::history::History;
#[cfg(feature = "snapshots")]
pub mod snapshots;
#[cfg(feature = "storage-catalog")]
pub mod storage_catalog;
#[cfg(feature = "suspend")]
pub mod suspend;
pub mod tasks;
#[cfg(feature = "terminal")]
mod terminal;
mod upload;
#[cfg(feature = "volumes")]
pub mod volumes;
pub use sandboxes::{WORKSPACE_AGENT_LIMIT, WorkspaceAgent};
pub const TRANSFER_CHUNK: usize = 49152;
use postgres::{Client, config::SslMode};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde_json::{Value, json};
use std::{fs, io, path::Path, time::Duration};
use tokio_postgres_rustls::MakeRustlsConnect;

/// A Cell whose recorded launch used one of the listed networks. An
/// unresolved launch (no Cell ID) matches the current assignment by its
/// launch name.
macro_rules! launch_network {
    ($networks:literal, $cell:literal) => {
        concat!(
            "EXISTS(SELECT FROM operations l WHERE l.network IN (",
            $networks,
            ") AND l.verb IN ('create','run','clone') AND (l.cell_id=",
            $cell,
            " OR (l.cell_id IS NULL AND EXISTS(SELECT FROM assignments n WHERE n.id=",
            $cell,
            " AND n.name=l.launch_name))))"
        )
    };
}
/// A Cell whose recorded launch may have internet: an explicit internet
/// launch or a clone that inherited its snapshot's network.
macro_rules! restricted_launch {
    ($cell:literal) => {
        launch_network!("'internet','inherited'", $cell)
    };
}
/// A Cell whose recorded launch may be on a network project: an explicit
/// project launch or a clone that inherited its snapshot's network. An
/// inherited clone matches both, so only the operator can resume it.
macro_rules! project_launch {
    ($cell:literal) => {
        launch_network!("'project','inherited'", $cell)
    };
}

/// The caller's current roster approvals for restricted launch networks.
/// They are distinct: internet approval never reaches a project guest, and
/// project approval never reaches an internet guest. Only the operator
/// holds both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Approval {
    pub internet: bool,
    pub project: bool,
}
impl Approval {
    pub const NONE: Self = Self {
        internet: false,
        project: false,
    };
    pub const OPERATOR: Self = Self {
        internet: true,
        project: true,
    };
}
/// The pre-RC26 flag: `true` is internet approval only, never project.
impl From<bool> for Approval {
    fn from(internet: bool) -> Self {
        Self {
            internet,
            project: false,
        }
    }
}

fn db_error(_: postgres::Error) -> io::Error {
    io::Error::other("PostgreSQL request failed")
}
fn connect(dir: &Path) -> io::Result<Client> {
    let mut roots = RootCertStore::empty();
    for item in CertificateDer::pem_slice_iter(&fs::read(dir.join("ca.crt"))?) {
        roots
            .add(item.map_err(|_| io::Error::other("invalid database CA"))?)
            .map_err(io::Error::other)?;
    }
    if roots.is_empty() {
        return Err(io::Error::other("database CA missing"));
    }
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let tls = ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let host =
        std::env::var("CELLS_PG_HOST").map_err(|_| io::Error::other("database host required"))?;
    let mut cfg = postgres::Config::new();
    cfg.host(&host)
        .user("cells")
        .dbname("cells")
        .password(fs::read(dir.join("password"))?)
        .ssl_mode(SslMode::Require)
        .connect_timeout(Duration::from_secs(5))
        .application_name("cells-controller")
        .options("-c statement_timeout=8000 -c lock_timeout=5000");
    cfg.connect(MakeRustlsConnect::new(tls)).map_err(db_error)
}

/// Session lock, independent of the short placement lock. A lost database
/// session must terminate this process and all of its agent connections.
pub struct Writer(std::sync::Mutex<Client>, tasks::Readers);
impl Writer {
    pub fn acquire(dir: &Path) -> io::Result<Self> {
        let mut db = connect(dir)?;
        let locked: bool = db
            .query_one("SELECT pg_try_advisory_lock(438496305002)", &[])
            .map_err(db_error)?
            .get(0);
        if !locked {
            return Err(io::Error::other("another controller holds the writer lock"));
        }
        Ledger::initialize(dir)?;
        let api = std::env::var_os("CELLS_API").is_some();
        if !cfg!(feature = "policy") || !api {
            refuse_active_policy(&mut db)?;
        }
        if !cfg!(feature = "budgets") || !api {
            refuse_active_budgets(&mut db)?;
        }
        if !cfg!(feature = "events") || !api {
            refuse_active_feeds(&mut db)?;
        }
        if !cfg!(feature = "schedules") || !api {
            refuse_active_schedule(&mut db)?;
        }
        if !cfg!(feature = "containers") || !api {
            refuse_active_containers(&mut db)?;
        }
        if !cfg!(feature = "renewal") || !api {
            refuse_active_renewal(&mut db)?;
        }
        if !cfg!(feature = "suspend") || !api {
            refuse_active_suspend(&mut db)?;
        }
        if !cfg!(feature = "alerts") || !api {
            refuse_active_alerts(&mut db)?;
        }
        let dir = dir.to_owned();
        Ok(Self(
            std::sync::Mutex::new(db),
            tasks::Readers::new(move || connect(&dir)),
        ))
    }
    /// Advisory reads and final admission share the same quota calculation.
    /// No database guard survives the worker exchange.
    pub fn runner_admission(&self, actor: &str, quota: u16) -> io::Result<Admission> {
        let mut db = self
            .0
            .try_lock()
            .map_err(|_| io::Error::other("ledger busy"))?;
        admission(&mut *db, actor, quota).map_err(|_| io::Error::other("quota unavailable"))
    }

    pub fn quota_full(&self, actor: &str, quota: u16) -> io::Result<bool> {
        Ok(self.runner_admission(actor, quota)?.blocked())
    }
    #[cfg(not(feature = "budgets"))]
    pub fn preview_admission(
        &self,
        actor: &str,
        quota: u16,
        _spec: &cells_core::compute::Launch,
    ) -> io::Result<(Admission, bool)> {
        self.runner_admission(actor, quota).map(|cap| (cap, true))
    }
    /// Guest chunks are frequent. Resolve ownership and record the same
    /// claim/finish transitions on the existing writer connection. Never
    /// hold the writer mutex or a transaction across the worker exchange.
    /// Ok(None) means no authorized destination.
    pub fn transfer(
        &self,
        actor: &str,
        key: &str,
        command: &[&str],
        approval: impl Into<Approval>,
        send: impl FnOnce(&str, &[&str]) -> Result<Value, Value>,
    ) -> Result<Option<Value>, Value> {
        let approval = approval.into();
        let [verb @ ("put" | "get"), reference, ..] = command else {
            return Ok(None);
        };
        let Some((cid, _)) = reference.split_once('@') else {
            return Ok(None);
        };
        if !cell_id(cid) || !id(key) {
            return Ok(None);
        }
        let unavailable = || json!({"error":"ledger unavailable; verify outcome","request_id":key});
        // Check the writer session and resolve the assignment in one round trip.
        // Without current approval, never reach a guest launched with internet
        // or on a network project. Each approval covers only its own network.
        const DESTINATION: &str = concat!(
            "SELECT NOT pg_is_in_recovery(),
            (SELECT a.host FROM assignments a WHERE a.id=$1
              AND ($2='operator' OR EXISTS
              (SELECT 1 FROM ownership o WHERE o.cell_id=a.id AND o.host=a.host
               AND o.actor=$2 AND o.released_at IS NULL))
              AND ($3 OR NOT ",
            restricted_launch!("a.id"),
            ") AND ($4 OR NOT ",
            project_launch!("a.id"),
            "))"
        );
        let host = {
            let mut db = self.0.lock().map_err(|_| unavailable())?;
            let row = Self::primary(
                db.query_one(
                    DESTINATION,
                    &[&cid, &actor, &approval.internet, &approval.project],
                )
                .ok(),
            );
            let Some(host) = row.get::<_, Option<String>>(1) else {
                return Ok(None);
            };
            claim(&mut db, key, actor, 0, verb, Some(&host), Some(cid), None)?;
            host
        };
        let receipt = upload::Receipt::for_command(key, command);
        let mut result = send(&host, command).and_then(|v| {
            if v["id"] == cid && (*verb != "put" || receipt.as_ref().is_some_and(|r| r.matches(&v)))
            {
                Ok(v)
            } else {
                Err(json!({"error":"unconfirmed transfer"}))
            }
        });
        let status = if result.is_ok() { "ok" } else { "unconfirmed" };
        let mut db = self.0.lock().map_err(|_| unavailable())?;
        let digest = receipt.filter(|_| result.is_ok()).map(|r| r.digest);
        finish(
            &mut db,
            key,
            Some(&host),
            Some(cid),
            status,
            false,
            digest.as_deref(),
        )?;
        let reply = match &mut result {
            Ok(v) | Err(v) => v,
        };
        if reply.is_object() {
            reply["request_id"] = json!(key);
        }
        result.map(Some)
    }

    fn primary(row: Option<postgres::Row>) -> postgres::Row {
        let Some(row) = row.filter(|row| row.get::<_, bool>(0)) else {
            eprintln!("writer session lost; closing control connections");
            std::process::exit(1);
        };
        row
    }

    pub fn check(&self) {
        Self::primary(
            self.0
                .lock()
                .ok()
                .and_then(|mut db| db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok()),
        );
    }
}
// A standard build must not silently lift an administrator's restrictions.
// Older installations have no policy table, and need no schema update.
fn refuse_active_policy(db: &mut Client) -> io::Result<()> {
    let installed: bool = db
        .query_one(
            "SELECT to_regclass('runner_policy_events') IS NOT NULL",
            &[],
        )
        .map_err(db_error)?
        .get(0);
    if !installed {
        return Ok(());
    }
    let active: bool = db.query_one(
        "SELECT EXISTS(SELECT FROM (SELECT DISTINCT ON (runner) quota,maximum,paused
         FROM runner_policy_events ORDER BY runner, revision DESC) p WHERE paused OR quota<>maximum)",&[]
    ).map_err(db_error)?.get(0);
    if active {
        return Err(io::Error::other(
            "restore active runner limits before disabling policy support",
        ));
    }
    Ok(())
}
fn refuse_active_budgets(db: &mut Client) -> io::Result<()> {
    let installed: bool = db
        .query_one(
            "SELECT to_regclass('team_budget_versions') IS NOT NULL",
            &[],
        )
        .map_err(db_error)?
        .get(0);
    if installed && db.query_one(
        "SELECT coalesce((SELECT policy<>'[]' FROM team_budget_versions ORDER BY revision DESC LIMIT 1),false)
           OR EXISTS (SELECT FROM team_charges JOIN ownership USING(request_id)
                       WHERE released_at IS NULL)", &[]
    ).map_err(db_error)?.get::<_, bool>(0)
    {
        return Err(io::Error::other(
            "drain and retire team budgets before disabling support",
        ));
    }
    Ok(())
}

fn refuse_active_containers(db: &mut Client) -> io::Result<()> {
    if db
        .query_one("SELECT to_regclass('container_cells') IS NOT NULL", &[])
        .map_err(db_error)?
        .get::<_, bool>(0)
        && db
            .query_opt(
                "SELECT 1 FROM container_cells WHERE phase <> 'released' LIMIT 1",
                &[],
            )
            .map_err(db_error)?
            .is_some()
    {
        return Err(io::Error::other(
            "drain container Cells before disabling containerd",
        ));
    }
    Ok(())
}

fn refuse_active_renewal(db: &mut Client) -> io::Result<()> {
    let installed: bool = db
        .query_one("SELECT to_regclass('lease_renewals') IS NOT NULL", &[])
        .map_err(db_error)?
        .try_get(0)
        .map_err(db_error)?;
    if installed
        && db
            .query_opt(
                "SELECT 1 FROM lease_renewals WHERE retired_at IS NULL LIMIT 1",
                &[],
            )
            .map_err(db_error)?
            .is_some()
    {
        return Err(io::Error::other(
            "withdraw the enrolled lease renewal policy before disabling renewal support",
        ));
    }
    Ok(())
}

fn refuse_active_suspend(db: &mut Client) -> io::Result<()> {
    let installed: bool = db
        .query_one("SELECT to_regclass('suspended_cells') IS NOT NULL", &[])
        .map_err(db_error)?
        .try_get(0)
        .map_err(db_error)?;
    if installed
        && db
            .query_opt(
                "SELECT 1 FROM suspended_cells
                 WHERE state IN ('suspending', 'suspended', 'waking')
                 LIMIT 1",
                &[],
            )
            .map_err(db_error)?
            .is_some()
    {
        return Err(io::Error::other(
            "wake or delete suspended cells before disabling suspend support",
        ));
    }
    Ok(())
}

fn refuse_active_alerts(db: &mut Client) -> io::Result<()> {
    let installed: bool = db
        .query_one("SELECT to_regclass('operator_alerts') IS NOT NULL", &[])
        .map_err(db_error)?
        .get(0);
    if installed
        && db
            .query_one(
                "SELECT EXISTS(SELECT FROM operator_alerts WHERE state <> 'resolved')",
                &[],
            )
            .map_err(db_error)?
            .get::<_, bool>(0)
    {
        return Err(io::Error::other(
            "resolve active alerts before disabling alert support",
        ));
    }
    Ok(())
}

fn refuse_active_schedule(db: &mut Client) -> io::Result<()> {
    let installed: bool = db
        .query_one("SELECT to_regclass('runner_schedules') IS NOT NULL", &[])
        .map_err(db_error)?
        .try_get(0)
        .map_err(db_error)?;
    if installed
        && db
            .query_opt(
                "SELECT 1 FROM runner_schedules WHERE retired_at IS NULL LIMIT 1",
                &[],
            )
            .map_err(db_error)?
            .is_some()
    {
        return Err(io::Error::other(
            "withdraw the enrolled schedule before disabling recurring work",
        ));
    }
    Ok(())
}

fn refuse_active_feeds(db: &mut Client) -> io::Result<()> {
    let installed: bool = db
        .query_one("SELECT to_regclass('runner_event_feeds') IS NOT NULL", &[])
        .map_err(db_error)?
        .get(0);
    if installed
        && db
            .query_one(
                "SELECT EXISTS(SELECT FROM runner_event_feeds WHERE retired_at IS NULL)",
                &[],
            )
            .map_err(db_error)?
            .get::<_, bool>(0)
    {
        return Err(io::Error::other(
            "retire event feeds before disabling support",
        ));
    }
    Ok(())
}

fn initialize_schema(db: &mut Client) -> io::Result<()> {
    db.batch_execute(include_str!("ledger.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "events")]
    db.batch_execute(include_str!("pg/events.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "schedules")]
    db.batch_execute(include_str!("pg/schedules.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "handoff")]
    db.batch_execute(include_str!("pg/handoff.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "project-reader")]
    db.batch_execute(include_str!("pg/readers.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "secrets")]
    db.batch_execute(include_str!("pg/secrets.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "snapshots")]
    db.batch_execute(include_str!("pg/snapshots.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "policy")]
    db.batch_execute(include_str!("pg/policy.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "budgets")]
    db.batch_execute(include_str!("pg/budgets.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "containers")]
    db.batch_execute(include_str!("pg/containers.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "renewal")]
    db.batch_execute(include_str!("pg/renewal.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "suspend")]
    db.batch_execute(include_str!("pg/suspend.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "alerts")]
    db.batch_execute(include_str!("pg/alerts.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "control-plane")]
    db.batch_execute(include_str!("pg/control_plane.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "control-plane")]
    db.batch_execute(include_str!("pg/host_enroll.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "catalog")]
    db.batch_execute(include_str!("pg/catalog.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "net-plane")]
    db.batch_execute(include_str!("pg/net_plane.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "storage-catalog")]
    db.batch_execute(include_str!("pg/storage_catalog.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "long-services")]
    db.batch_execute(include_str!("pg/long_services.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "gpu-eval")]
    db.batch_execute(include_str!("pg/gpu.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "sdn")]
    db.batch_execute(include_str!("pg/sdn.sql"))
        .map_err(db_error)?;
    #[cfg(feature = "policy-engine")]
    db.batch_execute(include_str!("pg/policy_engine.sql"))
        .map_err(db_error)?;
    Ok(())
}
pub struct Ledger(Client);
impl Ledger {
    pub fn open(dir: &Path) -> io::Result<Self> {
        let mut c = connect(dir)?;
        c.query_one("SELECT pg_advisory_lock(438496305001)", &[])
            .map_err(db_error)?;
        Ok(Self(c))
    }
    pub fn initialize(dir: &Path) -> io::Result<()> {
        initialize_schema(&mut Self::open(dir)?.0)
    }
    fn lookup(&mut self, sql: &str, value: &str) -> io::Result<Option<String>> {
        Ok(self
            .0
            .query_opt(sql, &[&value])
            .map_err(db_error)?
            .map(|row| row.get(0)))
    }
    pub fn destination(&mut self, id: &str) -> io::Result<Option<String>> {
        self.lookup("SELECT host FROM assignments WHERE id=$1", id)
    }
    pub fn assigned(&mut self, name: &str) -> io::Result<Option<String>> {
        self.lookup("SELECT host FROM assignments WHERE name=$1", name)
    }
    pub fn reserve(&mut self, name: &str, host: &str) -> io::Result<()> {
        self.0
            .execute(
                "INSERT INTO assignments(name,host) VALUES ($1,$2)",
                &[&name, &host],
            )
            .map_err(db_error)?;
        Ok(())
    }
    pub fn confirm(&mut self, name: &str, host: &str, id: &str) -> io::Result<()> {
        if self.0.execute("UPDATE assignments SET id=$3, updated_at=clock_timestamp() WHERE name=$1 AND host=$2 AND id IS NULL",&[&name,&host,&id]).map_err(db_error)?!=1{return Err(io::Error::other("reservation mismatch"))}
        Ok(())
    }
    pub fn deleted(&mut self, id: &str, host: &str) -> io::Result<()> {
        self.0
            .execute(
                "DELETE FROM assignments WHERE id=$1 AND host=$2",
                &[&id, &host],
            )
            .map_err(db_error)?;
        Ok(())
    }
    pub fn observe(&mut self, host: &str, items: &[(String, String)]) -> io::Result<()> {
        let mut tx = self
            .0
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::ReadCommitted)
            .start()
            .map_err(db_error)?;
        // Keep the inventory release and the count on a confirmed quota
        // change in one order, including a reconciliation with zero rows.
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
            .map_err(db_error)?;
        tx.execute("DELETE FROM assignments WHERE host=$1", &[&host])
            .map_err(db_error)?;
        for (name, id) in items {
            tx.execute(
                "INSERT INTO assignments (name,host,id) VALUES ($1,$2,$3)",
                &[name, &host, id],
            )
            .map_err(db_error)?;
        }
        // Inventory can drop a missing assignment, but a missing row does
        // not prove both disk and unit removal after an uncertain
        // deletion. Preserve that charge even across a feature downgrade.
        tx.execute(
            "UPDATE ownership o SET released_at=clock_timestamp()
             WHERE o.host=$1 AND o.cell_id IS NOT NULL AND o.released_at IS NULL
               AND NOT EXISTS (SELECT FROM assignments a WHERE a.id=o.cell_id)
               AND NOT EXISTS (SELECT FROM operations p
                   WHERE p.verb IN ('member-delete','delete') AND p.state<>'ok'
                     AND p.cell_id=o.cell_id AND (p.host=o.host OR p.host IS NULL))",
            &[&host],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)
    }
}
/// The caller's active ownership and whether starting or executing in the
/// Cell needs internet approval (`restricted`) or network project approval
/// (`project`). A Cell without an assignment needs both, as does an
/// inherited clone: the router cannot reach it or its launch network cannot
/// be established, and no roster approval holds both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellAccess {
    pub owns: bool,
    pub restricted: bool,
    pub project: bool,
}
const ACCESS: &str = concat!(
    "SELECT EXISTS(SELECT FROM ownership o JOIN assignments a ON o.cell_id=a.id AND o.host=a.host
         WHERE o.actor=$1 AND o.cell_id=$2 AND o.released_at IS NULL),
     NOT EXISTS(SELECT FROM assignments WHERE id=$2) OR ",
    restricted_launch!("$2"),
    ", NOT EXISTS(SELECT FROM assignments WHERE id=$2) OR ",
    project_launch!("$2"),
    ", (SELECT host FROM assignments WHERE id=$2)"
);
fn cell_access(
    db: &mut impl postgres::GenericClient,
    actor: &str,
    cell: &str,
) -> io::Result<CellAccess> {
    bound_access(db, actor, cell).map(|(access, _)| access)
}
fn bound_access(
    db: &mut impl postgres::GenericClient,
    actor: &str,
    cell: &str,
) -> io::Result<(CellAccess, Option<String>)> {
    let row = db.query_one(ACCESS, &[&actor, &cell]).map_err(db_error)?;
    Ok((
        CellAccess {
            owns: row.get(0),
            restricted: row.get(1),
            project: row.get(2),
        },
        row.get(3),
    ))
}
/// The caller must restrict the subsequent dispatch to this same assignment.
pub fn access_target(
    dir: &Path,
    actor: &str,
    cell: &str,
) -> io::Result<(CellAccess, Option<String>)> {
    bound_access(&mut connect(dir)?, actor, cell)
}
/// One read in place of the former ownership check. No worker call.
pub fn access(dir: &Path, actor: &str, cell: &str) -> io::Result<CellAccess> {
    cell_access(&mut connect(dir)?, actor, cell)
}
pub fn activity(dir: &Path, cursor: i64) -> io::Result<Vec<Value>> {
    let rows=connect(dir)?.query("SELECT cursor,extract(epoch from recorded_at)::bigint,request_id,actor,verb,host,cell_id,state FROM activity WHERE cursor>$1 ORDER BY cursor LIMIT 100",&[&cursor]).map_err(db_error)?;
    Ok(rows.iter().map(|r|json!({"cursor":r.get::<_,i64>(0),"at":r.get::<_,i64>(1),"request_id":r.get::<_,String>(2),"actor":r.get::<_,String>(3),"verb":r.get::<_,String>(4),"host":r.get::<_,Option<String>>(5),"id":r.get::<_,Option<String>>(6),"state":r.get::<_,String>(7)})).collect())
}
macro_rules! active_ownership {
    () => {
        "released_at IS NULL"
    };
}
pub struct Admission {
    pub quota: u16,
    pub used: i64,
    pub paused: bool,
}
impl Admission {
    fn blocked(&self) -> bool {
        self.paused || self.used >= i64::from(self.quota)
    }
}
#[cfg(feature = "policy")]
use policy::admission;

#[cfg(not(feature = "policy"))]
fn admission(
    db: &mut impl postgres::GenericClient,
    actor: &str,
    quota: u16,
) -> Result<Admission, tasks::Error> {
    let row = db.query_one(COUNT_ACTIVE, &[&actor])?;
    if !row.try_get::<_, bool>(1)? {
        return Err(tasks::Error::Unavailable);
    }
    Ok(Admission {
        quota,
        used: row.try_get(0)?,
        paused: false,
    })
}
#[cfg(not(feature = "policy"))]
const COUNT_ACTIVE: &str = concat!(
    "SELECT count(*),NOT pg_is_in_recovery() FROM ownership WHERE actor=$1 AND ",
    active_ownership!()
);
pub(super) const COUNT_ACTIVE_ACTORS: &str = concat!(
    "SELECT actor,count(*) FROM ownership WHERE actor=ANY($1::text[]) AND ",
    active_ownership!(),
    " GROUP BY actor"
);

#[allow(clippy::too_many_arguments)]
fn claim(
    db: &mut Client,
    token: &str,
    actor: &str,
    quota: u16,
    verb: &str,
    target: Option<&str>,
    cid: Option<&str>,
    launch: Option<Launch<'_>>,
) -> Result<(), Value> {
    claim_with_cost(
        db,
        token,
        actor,
        quota,
        verb,
        target,
        cid,
        launch,
        Err("missing launch profile"),
    )
}

#[allow(clippy::too_many_arguments)]
fn claim_with_cost(
    db: &mut Client,
    token: &str,
    actor: &str,
    quota: u16,
    verb: &str,
    target: Option<&str>,
    cid: Option<&str>,
    launch: Option<Launch<'_>>,
    cost: Result<cells_core::Resources, &'static str>,
) -> Result<(), Value> {
    claim_bound(
        db, token, actor, quota, verb, target, cid, launch, cost, None,
    )
}

// Reserve an enrolled allocation in the same commit as the ordinary operation,
// budget and ownership. Never hold a placement or ledger lock across worker I/O.
type Attach<'a> = &'a dyn Fn(&mut postgres::Transaction<'_>) -> Result<(), Value>;
#[allow(clippy::too_many_arguments)]
fn claim_bound(
    db: &mut Client,
    token: &str,
    actor: &str,
    quota: u16,
    verb: &str,
    target: Option<&str>,
    cid: Option<&str>,
    launch: Option<Launch<'_>>,
    cost: Result<cells_core::Resources, &'static str>,
    attach: Option<Attach<'_>>,
) -> Result<(), Value> {
    #[cfg(not(feature = "budgets"))]
    let _ = cost;
    let failure =
        |_: postgres::Error| json!({"error":"unable to record intent","request_id":token});
    let (network, name) = (launch.map(|l| l.network), launch.map(|l| l.name));
    let mut tx = db
        .build_transaction()
        .isolation_level(postgres::IsolationLevel::ReadCommitted)
        .start()
        .map_err(failure)?;
    // An AFTER INSERT trigger takes this lock too late to order the
    // generated sequence against a concurrent member lifecycle intent.
    // Both paths must acquire it before assigning either sequence.
    if attach.is_some() {
        tx.query_one("SELECT pg_advisory_xact_lock(438496305001)", &[])
            .map_err(failure)?;
    }
    if attach.is_some()
        || matches!(verb, "start" | "stop" | "delete")
        || (cfg!(feature = "budgets") && matches!(verb, "run" | "create"))
    {
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
            .map_err(failure)?;
    }
    let inserted=tx.execute("INSERT INTO operations(request_id,verb,host,cell_id,state,actor,network,launch_name) VALUES ($1,$2,$3,$4,'dispatched',$5,$6,$7) ON CONFLICT DO NOTHING",&[&token,&verb,&target,&cid,&actor,&network,&name]).map_err(failure)?;
    if inserted != 1 {
        return Err(json!({"error":"request already recorded; check events","request_id":token}));
    }
    if actor != "operator" && matches!(verb, "create" | "run") {
        // The audit trigger holds a transaction lock through this count and insert.
        let cap = admission(&mut tx, actor, quota)
            .map_err(|_| json!({"error":"quota unavailable","request_id":token}))?;
        #[cfg(feature = "budgets")]
        let budget = budgets::assess(&mut tx, actor, cost)
            .map_err(|_| json!({"error":"quota unavailable","request_id":token}))?;
        let refusal = cap.blocked().then_some(if cap.paused {
            "launches paused"
        } else {
            "quota exceeded"
        });
        #[cfg(feature = "budgets")]
        let refusal = refusal.or_else(|| budget.refusal());
        if let Some(reason) = refusal {
            // A local refusal never reaches a worker. Keep the spent key
            // without shadowing an existing Cell with the same launch name.
            tx.execute(
                "UPDATE operations SET state='unconfirmed',verb=verb || '-refused',
                        finished_at=clock_timestamp() WHERE request_id=$1",
                &[&token],
            )
            .map_err(failure)?;
            tx.commit().map_err(failure)?;
            return Err(json!({"error":reason,"request_id":token}));
        }
        tx.execute(
            "INSERT INTO ownership(request_id,actor) VALUES ($1,$2)",
            &[&token, &actor],
        )
        .map_err(failure)?;
        #[cfg(feature = "budgets")]
        budget.reserve(&mut tx, token).map_err(failure)?;
    }
    if let Some(attach) = attach {
        attach(&mut tx)?;
    }
    tx.commit().map_err(failure)
}

/// The network and name a launch requests, recorded before dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Launch<'a> {
    network: &'a str,
    name: &'a str,
}
impl<'a> Launch<'a> {
    /// The router dispatches only a launch core accepts; record any other
    /// value as invalid. Core refuses a duplicate flag, but record internet
    /// or project if any pair asks for it, and `inherited` (both approvals,
    /// so operator only) if pairs ask for both. Placement filters never reach
    /// the worker, so a clone with no other flags keeps its snapshot's network.
    fn of(command: &[&'a str]) -> Option<Self> {
        let (name, flags, clone) = match command {
            ["create" | "run", name, flags @ ..] => (*name, flags, false),
            ["clone", _, name, flags @ ..] => (*name, flags, true),
            _ => return None,
        };
        let mut network = None;
        let mut forwarded = false;
        for pair in flags.chunks(2) {
            let placement = pair[0]
                .strip_prefix("--")
                .is_some_and(|k| matches!(k, "region" | "zone" | "pool" | "arch" | "trust"));
            forwarded |= !placement;
            if let ["--network", value] = pair {
                let value = match *value {
                    v @ ("none" | "private" | "packages" | "internet" | "project") => v,
                    _ => "invalid",
                };
                let restricted = |n: &str| matches!(n, "internet" | "project" | "inherited");
                network = match network {
                    Some(prev) if restricted(prev) => Some(if restricted(value) && value != prev {
                        "inherited"
                    } else {
                        prev
                    }),
                    _ => Some(value),
                };
            }
        }
        let network = network.unwrap_or(if clone && !forwarded {
            "inherited"
        } else {
            "none"
        });
        Some(Self { network, name })
    }
}

fn id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
fn cell_id(s: &str) -> bool {
    s.strip_prefix("c-").is_some_and(id)
}
pub fn ready(dir: &Path) -> io::Result<()> {
    connect(dir)?
        .query("SELECT 1 FROM assignments LIMIT 1", &[])
        .map_err(db_error)?;
    Ok(())
}
fn history(client: &mut Client, after: i64, token: Option<&str>) -> io::Result<Value> {
    let rows = client
        .query(
            "SELECT seq,request_id,verb,host,cell_id,state,extract(epoch from started_at)::bigint,
         extract(epoch from finished_at)::bigint,actor FROM operations
         WHERE seq>$1 AND ($2::text IS NULL OR request_id=$2) ORDER BY seq LIMIT 100",
            &[&after, &token],
        )
        .map_err(db_error)?;
    Ok(Value::Array(rows.iter().map(|r|json!({
        "seq":r.get::<_,i64>(0),"request_id":r.get::<_,String>(1),"verb":r.get::<_,String>(2),
        "host":r.get::<_,Option<String>>(3),"id":r.get::<_,Option<String>>(4),"state":r.get::<_,String>(5),
        "actor":r.get::<_,String>(8),"started_at":r.get::<_,i64>(6),"finished_at":r.get::<_,Option<i64>>(7)
    })).collect()))
}
/// Persist intent before dispatch. Never re-execute a previously seen key;
/// the caller reconciles unknown outcomes instead of repeating a side effect.
pub fn operate(
    dir: &Path,
    args: &[&str],
    explicit: Option<&str>,
    router: &crate::router::Router<'_>,
    sites: Option<&crate::sites::Sites>,
    principal: (&str, u16),
) -> Result<Value, Value> {
    let unavailable = |_: io::Error| json!({"error":"database unavailable; verify outcome"});
    if let ["operation", key] = args {
        if !id(key) {
            return Err(json!({"error":"invalid request ID"}));
        }
        let rows =
            history(&mut connect(dir).map_err(unavailable)?, 0, Some(key)).map_err(unavailable)?;
        return rows
            .get(0)
            .cloned()
            .ok_or_else(|| json!({"error":"operation not found"}));
    }
    if args == ["overview"] {
        let hosts = router.execute(&["hosts"], explicit)?;
        let (cells, incomplete) = match router.execute(&["list"], explicit) {
            Ok(items) => (items, Value::Null),
            Err(e) if e["error"] == "incomplete_inventory" => (Value::Null, e),
            Err(e) => return Err(e),
        };
        let mut db = connect(dir).map_err(unavailable)?;
        let latest: i64 = db
            .query_one("SELECT COALESCE(MAX(seq),0) FROM operations", &[])
            .map_err(|_| json!({"error":"operation history unavailable"}))?
            .get(0);
        return Ok(
            json!({"api_version":2,"hosts":hosts,"cells":cells,"inventory_error":incomplete,"events":history(&mut db,latest.saturating_sub(20),None).map_err(unavailable)?,"last_seq":latest,"authority":"postgres"}),
        );
    }
    if let ["events", rest @ ..] = args {
        let after = match rest {
            [] => 0,
            [s] => s
                .parse::<i64>()
                .ok()
                .filter(|v| *v >= 0)
                .ok_or_else(|| json!({"error":"invalid cursor"}))?,
            _ => return Err(json!({"error":"expected events [after-seq]"})),
        };
        return history(&mut connect(dir).map_err(unavailable)?, after, None).map_err(unavailable);
    }
    let (token, command) = match args {
        ["request", token, cmd @ ..] if id(token) && !cmd.is_empty() => (*token, cmd),
        [
            "hosts" | "capacity" | "list" | "image" | "stats" | "status",
            ..,
        ]
        | ["snapshot", "list"]
        | ["host", "inspect", _] => return router.execute(args, explicit),
        _ => return Err(json!({"error":"request ID required; update cells-ctl"})),
    };
    let verb = match command {
        [
            op @ ("create" | "run" | "exec" | "fetch" | "start" | "stop" | "delete" | "snapshot"
            | "clone" | "put" | "get" | "tty"),
            ..,
        ] => *op,
        ["host", op @ ("drain" | "resume"), _] => *op,
        _ => return Err(json!({"error":"invalid operation"})),
    };
    // The legacy operator clone has no ownership reservation. Agent
    // snapshot launches always enter through the accounted run command.
    #[cfg(feature = "budgets")]
    if verb == "clone" && principal.0 != "operator" {
        return Err(json!({"error":"operator only"}));
    }
    let mut db = connect(dir).map_err(unavailable)?;
    let target = explicit.filter(|s| router.hosts.iter().any(|h| h == s));
    let launch = Launch::of(command);
    let cid = command
        .get(1)
        .map(|s| s.split_once('@').map_or(*s, |(id, _)| id))
        .filter(|s| launch.is_none() && cell_id(s));
    #[cfg(feature = "budgets")]
    let cost = crate::sites::launch_cost(command);
    #[cfg(not(feature = "budgets"))]
    let cost = Err("team budgets disabled");
    claim_with_cost(
        &mut db,
        token,
        principal.0,
        principal.1,
        verb,
        target,
        cid,
        launch,
        cost,
    )?;
    // Inventory and placement probes cannot perform the requested
    // mutation. Only the transport can prove a job never left its queue.
    let dispatched = std::sync::atomic::AtomicBool::new(false);
    let send = |host: &str, command: &[&str]| {
        let result = (router.send)(host, command);
        if command.first() == Some(&verb) && !result.as_ref().is_err_and(|e| e["not_sent"] == true)
        {
            dispatched.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        result
    };
    let mut result = match crate::sites::select(command, router.hosts, explicit, sites) {
        Ok((forward, hosts)) => crate::router::Router {
            hosts: &hosts,
            send: &send,
            ..*router
        }
        .execute(&forward, explicit),
        Err(e) => Err(json!({"error":e})),
    };
    let sent = dispatched.load(std::sync::atomic::Ordering::Relaxed);
    // A refused operator launch has no reservation, but recording it as
    // ambiguous would still shadow the real Cell with the same name.
    let refused_launch = matches!(verb, "run" | "create" | "clone")
        && result.as_ref().is_err_and(|e| {
            !sent || (e.get("host").is_some() && crate::rejection::no_allocation(e))
        });
    let refused = matches!(verb, "start" | "stop" | "delete")
        && result
            .as_ref()
            .is_err_and(|e| !sent || (verb == "delete" && crate::rejection::delete_refused(e)));
    let reply = match &mut result {
        Ok(v) | Err(v) => v,
    };
    let host = reply["host"]
        .as_str()
        .filter(|s| router.hosts.iter().any(|h| h == s))
        .or(target)
        .map(str::to_owned);
    let cell = reply["id"]
        .as_str()
        .filter(|s| cell_id(s))
        .or(cid)
        .map(str::to_owned);
    if reply.is_object() {
        reply["request_id"] = json!(token)
    }
    if refused {
        if let Some(object) = reply.as_object_mut() {
            object.remove("not_sent");
        }
        finish_refused_transition(&mut db, token, verb)?;
        return result;
    }
    let status = if result.is_ok() { "ok" } else { "unconfirmed" };
    finish(
        &mut db,
        token,
        host.as_deref(),
        cell.as_deref(),
        status,
        refused_launch,
        None,
    )?;
    result
}

// Keep the intent and the spent request ID. This operation did not run,
// so it cannot change boot history or block a later inventory expiry.
fn finish_refused_transition(db: &mut Client, token: &str, verb: &str) -> Result<(), Value> {
    match db.execute(
        "UPDATE operations SET verb=verb || CASE WHEN verb='delete' THEN '-refused' ELSE '-unsent' END,
         state='unconfirmed', finished_at=clock_timestamp() WHERE request_id=$1 AND verb=$2
         AND verb IN ('start','stop','delete') AND state='dispatched'",
        &[&token,&verb]
    ){
        Ok(1)=>Ok(()),
        _=>Err(json!({"error":"outcome unconfirmed","request_id":token}))
    }
}

// Commit the terminal operation summary and any refused allocation together.
// A failed transaction retains the original intent and its quota reservation.
fn finish(
    db: &mut Client,
    token: &str,
    host: Option<&str>,
    cell: Option<&str>,
    status: &str,
    refused_launch: bool,
    put_digest: Option<&[u8]>,
) -> Result<(), Value> {
    let uncertain = |_: postgres::Error| json!({"error":"outcome unconfirmed","request_id":token});
    let mut tx = db.transaction().map_err(uncertain)?;
    if tx
        .execute(
            "UPDATE operations SET host=$2,cell_id=$3,state=$4,put_digest=$5,
        verb=CASE WHEN $6 AND $3::text IS NULL AND verb IN ('create','run','clone')
                  THEN verb || '-refused' ELSE verb END,
        finished_at=clock_timestamp() WHERE request_id=$1",
            &[&token, &host, &cell, &status, &put_digest, &refused_launch],
        )
        .map_err(uncertain)?
        != 1
    {
        return Err(json!({"error":"outcome unconfirmed","request_id":token}));
    }
    if refused_launch {
        tx.execute("UPDATE ownership SET released_at=clock_timestamp() WHERE request_id=$1 AND cell_id IS NULL",
            &[&token]).map_err(uncertain)?;
    }
    tx.commit().map_err(uncertain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    #[ignore = "requires local initdb and pg_ctl on PATH"]
    fn isolated_postgres_quota_recovery() {
        let tmp = tempfile::Builder::new()
            .prefix("cells-pg-")
            .tempdir_in("/tmp")
            .unwrap();
        let dir = tmp.path();
        let data = dir.join("data");
        assert!(
            Command::new("initdb")
                .args([
                    "-A",
                    "trust",
                    "-U",
                    "cells",
                    "--no-locale",
                    "--encoding=UTF8",
                    "-D"
                ])
                .arg(&data)
                .output()
                .unwrap()
                .status
                .success()
        );
        let opts = format!("-h '' -k {}", dir.display());
        assert!(
            Command::new("pg_ctl")
                .arg("-D")
                .arg(&data)
                .arg("-l")
                .arg(dir.join("log"))
                .args(["-o", &opts, "-w", "start"])
                .output()
                .unwrap()
                .status
                .success()
        );
        struct Stop(std::path::PathBuf);
        impl Drop for Stop {
            fn drop(&mut self) {
                let _ = Command::new("pg_ctl")
                    .arg("-D")
                    .arg(&self.0)
                    .args(["-m", "fast", "-w", "stop"])
                    .output();
            }
        }
        let _server = Stop(data);
        let mut db = postgres::Config::new()
            .host_path(dir)
            .user("cells")
            .dbname("postgres")
            .connect(postgres::NoTls)
            .unwrap();
        initialize_schema(&mut db).unwrap();
        // An RC5 operation remains in history but cannot acquire a receipt
        // by upgrading the schema. RC5 statements still work after upgrade.
        db.batch_execute(
            "ALTER TABLE operations DROP COLUMN put_digest;
            INSERT INTO operations(request_id,verb,actor,host,cell_id,state)
            VALUES(repeat('0',32),'put','alice','worker','c-'||repeat('1',32),'ok')",
        )
        .unwrap();
        initialize_schema(&mut db).unwrap();
        initialize_schema(&mut db).unwrap();
        assert_eq!(db.execute("UPDATE operations SET state='ok' WHERE request_id=repeat('0',32) AND put_digest IS NULL",&[]).unwrap(),1);
        let actor = "alice";
        let rejected = "1".repeat(32);
        let lost = "2".repeat(32);
        let blocked = "3".repeat(32);
        claim(&mut db, &rejected, actor, 1, "run", None, None, None).unwrap();
        let refusal =
            json!({"host":"worker","admission_refused":true,"error":"insufficient host capacity"});
        finish(
            &mut db,
            &rejected,
            Some("worker"),
            None,
            "unconfirmed",
            crate::rejection::no_allocation(&refusal),
            None,
        )
        .unwrap();
        assert!(claim(&mut db, &rejected, actor, 1, "run", None, None, None).is_err());
        claim(&mut db, &lost, actor, 1, "run", None, None, None).unwrap();
        let timeout = json!({"host":"worker","error":"host disconnected or outcome unknown"});
        finish(
            &mut db,
            &lost,
            Some("worker"),
            None,
            "unconfirmed",
            crate::rejection::no_allocation(&timeout),
            None,
        )
        .unwrap();
        assert_eq!(
            claim(&mut db, &blocked, actor, 1, "run", None, None, None).unwrap_err()["error"],
            "quota exceeded"
        );
        let row = db
            .query_one(
                "SELECT actor,request_id FROM ownership WHERE released_at IS NULL",
                &[],
            )
            .unwrap();
        assert_eq!(row.get::<_, String>(0), actor);
        assert_eq!(row.get::<_, String>(1), lost);
        assert_eq!(
            history(&mut db, 0, Some(&rejected)).unwrap()[0]["actor"],
            actor
        );

        let cid = format!("c-{}", "1".repeat(32));
        db.execute(
            "INSERT INTO assignments(name,id,host) VALUES ('project',$1,'worker')",
            &[&cid],
        )
        .unwrap();
        db.execute(
            "UPDATE ownership SET cell_id=$1,host='worker' WHERE request_id=$2",
            &[&cid, &lost],
        )
        .unwrap();
        let socket = dir.to_owned();
        let listing = postgres::Config::new()
            .host_path(dir)
            .user("cells")
            .dbname("postgres")
            .connect(postgres::NoTls)
            .unwrap();
        let writer = Writer(
            std::sync::Mutex::new(db),
            tasks::Readers::new(move || {
                postgres::Config::new()
                    .host_path(&socket)
                    .user("cells")
                    .dbname("postgres")
                    .connect(postgres::NoTls)
                    .map_err(db_error)
            }),
        );
        let reference = format!("{cid}@1");
        let put = [
            "put",
            &reference,
            "source.tar.gz",
            "0",
            "3",
            &"a".repeat(64),
            "YWJj",
        ];
        assert!(
            writer
                .put_receipt(actor, &"0".repeat(32), &put)
                .unwrap()
                .is_none()
        );
        let token = "a".repeat(32);
        let lookup = |who: &str, args: &[&str]| writer.put_receipt(who, &token, args).unwrap();
        assert!(lookup(actor, &put).is_none());
        writer
            .transfer(actor, &token, &put, false, |_, _| {
                assert!(lookup(actor, &put).is_none());
                Ok(json!({"id":cid,"offset":3,"complete":true}))
            })
            .unwrap()
            .unwrap();
        assert_eq!(
            lookup(actor, &put),
            Some(json!({"id":cid,"request_id":token,"offset":3,"complete":true}))
        );
        assert!(lookup("bob", &put).is_none());
        assert!(lookup("operator", &put).is_none());
        assert!(
            writer
                .transfer(actor, &token, &put, false, |_, _| panic!())
                .is_err()
        );
        for (i, changed) in [
            (1, format!("{cid}@2").as_str()),
            (2, "other"),
            (3, "49152"),
            (4, "4"),
            (5, "b".repeat(64).as_str()),
            (6, "YWJk"),
        ] {
            let mut other = put;
            other[i] = changed;
            assert!(lookup(actor, &other).is_none());
        }
        let bad = "b".repeat(32);
        assert!(
            writer
                .transfer(actor, &bad, &put, false, |_, _| Ok(
                    json!({"id":cid,"offset":2,"complete":true})
                ))
                .is_err()
        );
        assert!(writer.put_receipt(actor, &bad, &put).unwrap().is_none());
        let cmd = ["get", &reference, "report.txt", "0"];
        let key = "4".repeat(32);
        assert_eq!(
            writer
                .transfer("bob", &key, &cmd, false, |_, _| panic!())
                .unwrap(),
            None
        );
        let result = writer
            .transfer(actor, &key, &cmd, false, |host, args| {
                assert_eq!(host, "worker");
                assert_eq!(args, cmd);
                assert!(writer.0.try_lock().is_ok());
                Ok(json!({"id":cid}))
            })
            .unwrap()
            .unwrap();
        assert_eq!(result["request_id"], key);
        assert!(
            writer
                .transfer(actor, &key, &cmd, false, |_, _| panic!())
                .is_err()
        );
        let next = "5".repeat(32);
        assert!(
            writer
                .transfer(actor, &next, &cmd, false, |_, _| Ok(json!({"id":"other"})))
                .is_err()
        );
        let mut db = writer.0.lock().unwrap();
        assert_eq!(
            history(&mut db, 0, Some(&next)).unwrap()[0]["state"],
            "unconfirmed"
        );
        db.execute(
            "UPDATE ownership SET released_at=now() WHERE cell_id=$1",
            &[&cid],
        )
        .unwrap();
        drop(db);
        assert_eq!(
            writer
                .transfer(actor, &"6".repeat(32), &cmd, false, |_, _| panic!())
                .unwrap(),
            None
        );
        assert!(lookup(actor, &put).is_none());
        tasks::test_task_history(&writer);
        tasks::test_task_service(&writer);
        let mut ledger = Ledger(listing);
        sandboxes::test_sandboxes(&writer, &mut ledger);
        sandboxes::test_workspace(&writer, &mut ledger);
        network::test_launch_network(&writer);
        network::test_project_launch_network(&writer);
        projects::test_projects(&writer, &mut ledger);
        project_network::test_project_network(&writer, &mut ledger);
        #[cfg(feature = "terminal")]
        terminal::test_terminal(&writer);
        #[cfg(any(feature = "previews", feature = "member"))]
        shared::test_access(&writer);
        #[cfg(feature = "insights")]
        sandboxes::history::test_history(&writer);
        #[cfg(feature = "lifecycle")]
        lifecycle::test_actions(&writer, &mut ledger);
        #[cfg(feature = "policy")]
        policy::test_policies(&writer, &mut ledger, dir);
        #[cfg(feature = "volumes")]
        volumes::test_volumes(&writer);
        #[cfg(feature = "secrets")]
        secrets::test_secrets(&writer);
        #[cfg(feature = "project-reader")]
        readers::test_readers(&writer);
        #[cfg(feature = "handoff")]
        handoff::test_handoff(&writer);
        #[cfg(feature = "snapshots")]
        snapshots::test_snapshots(&writer);
        #[cfg(feature = "budgets")]
        budgets::test_races(&writer, dir);
        #[cfg(feature = "budgets")]
        budgets::test_budgets(&writer, dir);
        #[cfg(feature = "events")]
        events::test_events(&writer, dir);
        #[cfg(feature = "schedules")]
        schedules::test_schedules(&writer, dir);
        #[cfg(feature = "renewal")]
        renewal::test_renewal(&writer, dir);
        #[cfg(feature = "suspend")]
        suspend::test_suspend(&writer, &mut ledger);
        #[cfg(feature = "alerts")]
        alerts::tests::test_alerts(&writer, &mut ledger);
        #[cfg(feature = "control-plane")]
        control_plane::tests::test_control_plane(&writer);
        #[cfg(feature = "catalog")]
        catalog::test_catalog(&writer);
        #[cfg(feature = "net-plane")]
        net_plane::test_net_plane(&writer);
        #[cfg(feature = "storage-catalog")]
        storage_catalog::test_storage_catalog(&writer);
        #[cfg(feature = "long-services")]
        long_services::test_long_services(&writer);
        #[cfg(feature = "control-plane")]
        host_enroll::tests::test_host_enroll(&writer);
        #[cfg(feature = "gpu-eval")]
        gpu::test_gpu(&writer);
        #[cfg(feature = "sdn")]
        sdn::test_sdn(&writer);
        #[cfg(feature = "policy-engine")]
        policy_engine::test_policy_engine(&writer);
    }
}
