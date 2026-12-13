//! Single-writer hybrid TLS controller. One pinned operator certificate, one
//! distinct pinned client certificate per Host. Identities never come from JSON.
#[cfg(feature = "pg")]
mod api;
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
    credentials: PathBuf,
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
fn agent_reply(sequence: u64, echo: u64, verb: &str, reply: Value) -> io::Result<Reply> {
    if echo != sequence {
        return Err(fail("bad response sequence"));
    }
    if let Some(v) = reply.get("ok") {
        Ok(Ok(v.clone()))
    } else if reply["error"].is_string() {
        // Derive this marker here, never trust a peer-supplied marker.
        let refused = cells_controller::rejection::admission_refused(verb, &reply);
        let mut error = json!({"error":reply["error"]});
        if refused {
            error["admission_refused"] = json!(true);
        }
        Ok(Err(error))
    } else {
        Err(fail("malformed response"))
    }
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
            credentials: dir.into(),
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
        let (pin, args): (Option<String>, Vec<String>) = link::read(&mut conn, 98304)?;
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        if args.is_empty() || args.len() > 32 {
            return Err(fail("invalid request"));
        }
        let reply = self.execute(&args, pin.as_deref(), ("operator", 0));
        link::send(&mut conn, &reply)
    }
    fn execute(&self, args: &[&str], pin: Option<&str>, _principal: (&str, u16)) -> Reply {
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
                .ok_or_else(|| json!({"error":"missing writer guard"}))?
                .check();
            cells_controller::pg::operate(
                Path::new(&path),
                args,
                pin,
                &router,
                self.sites.as_ref(),
                _principal,
            )
        } else {
            router.execute(args, pin)
        };
        #[cfg(not(feature = "pg"))]
        let reply = router.execute(args, pin);
        reply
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
            agent_reply(
                sequence,
                echo,
                args.first().map_or("", String::as_str),
                reply,
            )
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
    fn serve(&self, conn: Server, cert: Vec<u8>, gateway: bool) -> io::Result<()> {
        if !gateway && link::pinned(&self.credentials, "operator", &self.operator, &cert)? {
            return self.operator(conn);
        }
        if !gateway
            && env::var_os("CELLS_GATEWAY").is_some()
            && env::var_os("CELLS_TRANSITION").is_none()
        {
            return Err(fail("operator only"));
        }
        for (name, pin) in self.hosts.iter().zip(&self.pins) {
            if link::pinned(&self.credentials, name, pin, &cert)? {
                return self.agent(name, conn);
            }
        }
        Err(fail("certificate not enrolled for this listener"))
    }
}
fn listen(name: &str) -> io::Result<TcpListener> {
    let a: SocketAddr = env::var(name)
        .map_err(|_| fail("missing address"))?
        .parse()
        .map_err(|_| fail("bad address"))?;
    if a.ip().is_unspecified() {
        return Err(fail("explicit bind address required"));
    }
    TcpListener::bind(a)
}
fn serve(listener: TcpListener, hub: Arc<Hub>, gateway: bool) -> io::Result<()> {
    let active = Arc::new(());
    for socket in listener.incoming() {
        let socket = socket?;
        if Arc::strong_count(&active) > 32 {
            continue;
        }
        let guard = active.clone();
        let hub = hub.clone();
        thread::spawn(move || {
            let _guard = guard;
            if let Ok((conn, cert)) =
                link::server(&hub.credentials).and_then(|config| link::accept(config, socket))
            {
                let _ = hub.serve(conn, cert, gateway);
            }
        });
    }
    Err(fail("listener closed"))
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
    link::server(&dir)?;
    let listener = listen("CELLS_LISTEN")?;
    if env::var_os("CELLS_GATEWAY").is_some() {
        let gateway = listen("CELLS_GATEWAY")?;
        let worker = hub.clone();
        thread::spawn(move || {
            let _ = serve(gateway, worker, true);
            std::process::exit(1)
        });
    }
    #[cfg(feature = "pg")]
    if env::var_os("CELLS_API").is_some() {
        if hub.writer.is_none() {
            return Err(fail("API requires PG"));
        }
        api::start(listen("CELLS_API")?, hub.clone())?;
    }
    serve(listener, hub, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_controller::rejection::no_allocation;

    #[test]
    fn uncorrelated_or_forged_refusal_cannot_release_quota() {
        let refusal = json!({"error":"insufficient host capacity"});
        assert!(agent_reply(1, 2, "run", refusal).is_err());
        let forged = json!({"error":"unknown creation outcome","admission_refused":true});
        let error = agent_reply(1, 1, "run", forged).unwrap().unwrap_err();
        assert!(error.get("admission_refused").is_none());
        assert!(!no_allocation(&error));
    }

    // Use only the disposable local store, including when a PG environment exists.
    #[cfg(not(feature = "pg"))]
    #[test]
    fn quota_decision_survives_routing_a_correlated_worker_reply() {
        let hosts = ["worker".to_owned()];
        for (reason, release) in [
            ("insufficient host capacity", true),
            ("host drained or under pressure", true),
            ("name in use", true),
            ("c-id boot failed: insufficient host capacity", false),
            ("local agent unavailable; outcome unknown", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let send = |_: &str, args: &[&str]| {
                if args == ["inspect"] {
                    return Ok(
                        json!({"host":"worker","available":cells_core::compute::POOL,
                        "supports":["microvm"],"accepting":true}),
                    );
                }
                agent_reply(7, 7, args[0], json!({"error":reason})).unwrap()
            };
            let router = Router {
                dir: dir.path(),
                hosts: &hosts,
                send: &send,
                legacy: None,
            };
            let error = router.execute(&["run", "demo"], None).unwrap_err();
            assert_eq!(error["host"], "worker");
            assert_eq!(no_allocation(&error), release);
        }
    }
}
