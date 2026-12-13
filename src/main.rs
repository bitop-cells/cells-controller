//! Single-writer hybrid TLS controller. One pinned operator certificate, one
//! distinct pinned client certificate per Host. Identities never come from JSON.
use cells_controller::router::Router;
use cells_core::link::{self, Server};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    env, fs, io,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

type Reply = Result<Value, Value>;
struct Job {
    args: Vec<String>,
    reply: SyncSender<Reply>,
    until: Instant,
}
struct Hub {
    hosts: Vec<String>,
    sessions: Mutex<HashMap<String, SyncSender<Job>>>,
    state: PathBuf,
    pins: Vec<Vec<u8>>,
    operator: Vec<u8>,
    sites: Option<cells_controller::sites::Sites>,
    #[cfg(feature = "pg")]
    writer: Option<cells_controller::pg::Writer>,
}

fn fail(msg: &str) -> io::Error {
    io::Error::other(msg)
}
fn missing(alias: &str) -> Value {
    json!({"error":"host disconnected or outcome unknown","host":alias})
}
impl Hub {
    fn load(dir: &Path, state: PathBuf) -> io::Result<Self> {
        let hosts: Vec<String> = fs::read_to_string(dir.join("fleet"))?
            .lines()
            .map(str::to_owned)
            .collect();
        if hosts.is_empty() || hosts.len() > 16 {
            return Err(fail("invalid fleet size"));
        }
        let operator = fs::read(dir.join("operator.der"))?;
        let mut pins = vec![];
        for name in &hosts {
            if !cells_core::compute::label(name) {
                return Err(fail("invalid alias"));
            }
            let cert = fs::read(dir.join(format!("{name}.der")))?;
            if cert == operator || pins.contains(&cert) {
                return Err(fail("duplicate certificate"));
            }
            pins.push(cert)
        }
        let sites = env::var_os("CELLS_SITES")
            .map(|path| cells_controller::sites::Sites::parse(&fs::read_to_string(path)?, &hosts))
            .transpose()?;
        Ok(Self {
            sites,
            #[cfg(feature = "pg")]
            writer: env::var_os("CELLS_PG_DIR")
                .map(|path| cells_controller::pg::Writer::acquire(Path::new(&path)))
                .transpose()?,
            hosts,
            sessions: Mutex::new(HashMap::new()),
            state,
            pins,
            operator,
        })
    }
    fn send(&self, alias: &str, args: &[&str]) -> Reply {
        let link = self
            .sessions
            .lock()
            .unwrap()
            .get(alias)
            .cloned()
            .ok_or_else(|| missing(alias))?;
        let (reply, rx) = mpsc::sync_channel(1);
        link.try_send(Job {
            args: args.iter().map(|s| s.to_string()).collect(),
            reply,
            until: Instant::now() + Duration::from_secs(5),
        })
        .map_err(|_| json!({"error":"host busy or disconnected"}))?;
        let mut result = rx
            .recv_timeout(Duration::from_secs(95))
            .map_err(|_| missing(alias))??;
        if let Some(obj) = result.as_object_mut() {
            obj.insert("host".into(), json!(alias));
            if args == ["inspect"] {
                obj.insert(
                    "site".into(),
                    self.sites
                        .as_ref()
                        .and_then(|sites| sites.get(alias))
                        .cloned()
                        .unwrap_or(Value::Null),
                );
            }
        }
        Ok(result)
    }
    fn operator(&self, mut conn: Server) -> io::Result<()> {
        let (pin, args): (Option<String>, Vec<String>) = link::read(&mut conn, 16384)?;
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        if args.is_empty() || args.len() > 24 {
            return Err(fail("invalid request"));
        }
        let router = Router {
            dir: &self.state,
            hosts: &self.hosts,
            send: &|alias, cmd| self.send(alias, cmd),
            legacy: None,
        };
        #[cfg(feature = "pg")]
        let reply = if let Some(path) = env::var_os("CELLS_PG_DIR") {
            self.writer
                .as_ref()
                .ok_or_else(|| fail("missing writer guard"))?
                .check();
            cells_controller::pg::operate(
                Path::new(&path),
                &args,
                pin.as_deref(),
                &router,
                self.sites.as_ref(),
            )
        } else {
            router.execute(&args, pin.as_deref())
        };
        #[cfg(not(feature = "pg"))]
        let reply = router.execute(&args, pin.as_deref());
        link::send(&mut conn, &reply)
    }
    fn agent(&self, alias: &str, mut conn: Server) -> io::Result<()> {
        let (tx, rx) = mpsc::sync_channel::<Job>(1);
        let mut sequence = 0u64;
        let mut exchange = |args: &[String]| -> io::Result<Reply> {
            sequence += 1;
            conn.sock
                .set_read_timeout(Some(Duration::from_secs(if args.is_empty() {
                    5
                } else {
                    94
                })))?;
            link::send(&mut conn, &(sequence, args))?;
            let (echo, reply): (u64, Value) = link::read(&mut conn, link::MAX_FRAME)?;
            if echo != sequence {
                return Err(fail("bad response sequence"));
            }
            if let Some(v) = reply.get("ok") {
                Ok(Ok(v.clone()))
            } else if reply["error"].is_string() {
                Ok(Err(reply))
            } else {
                Err(fail("malformed response"))
            }
        };
        if exchange(&[])?.ok() != Some(json!("pong")) {
            return Err(fail("missing hello"));
        }
        {
            let mut sessions = self.sessions.lock().unwrap();
            if sessions.contains_key(alias) {
                return Err(fail("duplicate host session"));
            }
            sessions.insert(alias.to_owned(), tx);
        }
        eprintln!("connected {alias}: authenticated hybrid TLS 1.3");
        let started = Instant::now();
        let result = (|| {
            while started.elapsed() < Duration::from_secs(3600) {
                match rx.recv_timeout(Duration::from_secs(5)) {
                    Ok(job) => {
                        if Instant::now() > job.until {
                            let _ = job
                                .reply
                                .send(Err(json!({"error":"host busy; request not sent"})));
                            continue;
                        }
                        let mut response = exchange(&job.args)?;
                        if job.args.first().is_some_and(|s| s == "inspect")
                            && let Ok(Value::Object(ref mut obj)) = response
                        {
                            obj.insert("transport".into(), json!("mTLS/TLS1.3/X25519MLKEM768"));
                        }
                        let _ = job.reply.send(response);
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if exchange(&[])?.ok() != Some(json!("pong")) {
                            return Err(fail("heartbeat failed"));
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            Ok(())
        })();
        self.sessions.lock().unwrap().remove(alias);
        eprintln!("disconnected {alias}");
        result
    }
    fn serve(&self, conn: Server, cert: Vec<u8>) -> io::Result<()> {
        if cert == self.operator {
            return self.operator(conn);
        }
        let index = self
            .pins
            .iter()
            .position(|p| p == &cert)
            .ok_or_else(|| fail("certificate not enrolled"))?;
        self.agent(&self.hosts[index], conn)
    }
}
fn variable(name: &str) -> io::Result<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .ok_or_else(|| fail("missing controller configuration"))
}
fn main() -> io::Result<()> {
    #[cfg(feature = "pg")]
    if let Some(path) = env::var_os("CELLS_PG_DIR") {
        let dir = Path::new(&path);
        if env::args().nth(1).as_deref() == Some("ready") {
            return cells_controller::pg::ready(dir);
        }
        // The lifetime writer lock is acquired before opening the ledger.
    }
    #[cfg(not(feature = "pg"))]
    if env::var_os("CELLS_PG_DIR").is_some() {
        return Err(fail("PostgreSQL feature required"));
    }
    let dir = variable("CREDENTIALS_DIRECTORY")?;
    let hub = Arc::new(Hub::load(&dir, variable("STATE_DIRECTORY")?)?);
    cells_controller::store::Store::open(&hub.state)?;
    let config = link::server(&dir)?;
    let address: SocketAddr = env::var("CELLS_LISTEN")
        .map_err(|_| fail("missing listen address"))?
        .parse()
        .map_err(|_| fail("invalid address"))?;
    if address.ip().is_unspecified() {
        return Err(fail("explicit bind address required"));
    }
    let listener = TcpListener::bind(address)?;
    for socket in listener.incoming() {
        let Ok(socket) = socket else { continue };
        if Arc::strong_count(&hub) > 32 {
            continue;
        }
        let config = config.clone();
        let hub = hub.clone();
        thread::spawn(move || {
            if let Ok((conn, cert)) = link::accept(config, socket) {
                let _ = hub.serve(conn, cert);
            }
        });
    }
    Ok(())
}
