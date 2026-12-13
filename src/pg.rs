//! PostgreSQL storage for the single-writer service. Connections use
//! verified server names and the dedicated CNPG CA. No URI in argv or logs.
use postgres::{Client, config::SslMode};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use serde_json::{Value, json};
use std::{fs, io, path::Path, time::Duration};
use tokio_postgres_rustls::MakeRustlsConnect;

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
pub struct Writer(std::sync::Mutex<Client>);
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
        Ok(Self(std::sync::Mutex::new(db)))
    }
    pub fn check(&self) {
        if self
            .0
            .lock()
            .ok()
            .and_then(|mut db| db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok())
            .is_none_or(|r| !r.get::<_, bool>(0))
        {
            eprintln!("writer session lost; closing control connections");
            std::process::exit(1);
        }
    }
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
        Self::open(dir)?
            .0
            .batch_execute(include_str!("ledger.sql"))
            .map_err(db_error)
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
        let mut tx = self.0.transaction().map_err(db_error)?;
        tx.execute("DELETE FROM assignments WHERE host=$1", &[&host])
            .map_err(db_error)?;
        for (name, id) in items {
            tx.execute(
                "INSERT INTO assignments (name,host,id) VALUES ($1,$2,$3)",
                &[name, &host, id],
            )
            .map_err(db_error)?;
        }
        tx.commit().map_err(db_error)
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
         extract(epoch from finished_at)::bigint FROM operations
         WHERE seq>$1 AND ($2::text IS NULL OR request_id=$2) ORDER BY seq LIMIT 100",
            &[&after, &token],
        )
        .map_err(db_error)?;
    Ok(Value::Array(rows.iter().map(|r|json!({
        "seq":r.get::<_,i64>(0),"request_id":r.get::<_,String>(1),"verb":r.get::<_,String>(2),
        "host":r.get::<_,Option<String>>(3),"id":r.get::<_,Option<String>>(4),"state":r.get::<_,String>(5),
        "started_at":r.get::<_,i64>(6),"finished_at":r.get::<_,Option<i64>>(7)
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
            | "clone"),
            ..,
        ] => *op,
        ["host", op @ ("drain" | "resume"), _] => *op,
        _ => return Err(json!({"error":"invalid operation"})),
    };
    let mut db = connect(dir).map_err(unavailable)?;
    let target = explicit.filter(|s| router.hosts.iter().any(|h| h == s));
    let cid = command
        .get(1)
        .map(|s| s.split_once('@').map_or(*s, |(id, _)| id))
        .filter(|s| cell_id(s));
    let inserted=db.execute("INSERT INTO operations(request_id,verb,host,cell_id,state) VALUES ($1,$2,$3,$4,'dispatched') ON CONFLICT DO NOTHING",&[&token,&verb,&target,&cid]).map_err(|_|json!({"error":"unable to record intent"}))?;
    if inserted != 1 {
        return Err(json!({"error":"request already recorded; check events","request_id":token}));
    }
    let mut result = match crate::sites::select(command, router.hosts, explicit, sites) {
        Ok((forward, hosts)) => crate::router::Router {
            hosts: &hosts,
            ..*router
        }
        .execute(&forward, explicit),
        Err(e) => Err(json!({"error":e})),
    };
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
    let status = if result.is_ok() { "ok" } else { "unconfirmed" };
    if db.execute("UPDATE operations SET host=$2,cell_id=$3,state=$4,finished_at=clock_timestamp() WHERE request_id=$1",&[&token,&host,&cell,&status]).ok()!=Some(1){
        return Err(json!({"error":"outcome unconfirmed","request_id":token}))
    }
    result
}
