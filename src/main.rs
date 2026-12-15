//! Single-writer hybrid TLS controller. One pinned operator certificate, one
//! distinct pinned client certificate per Host. Identities never come from JSON.
#[cfg(feature = "pg")]
mod api;
#[cfg(feature = "pg")]
mod gateway;
#[cfg(feature = "pg")]
mod observations;
#[cfg(feature = "long-services")]
mod reconciler;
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
#[cfg(feature = "insights")]
enum StatsLink {
    Unsupported,
    Ready,
    // Keep one ordinary queue position even before the worker dequeues
    // the advisory sample. Only one exchange runs at a time.
    Sampling(Option<Box<Job>>),
}

struct Session {
    #[cfg(feature = "insights")]
    stats: StatsLink,
    #[cfg(feature = "pg")]
    inventory: observations::Inventory,
    #[cfg(feature = "pg")]
    stream_epoch: Arc<()>,
    #[cfg(feature = "pg")]
    control: Option<cells_controller::relay::Control>,
    tx: SyncSender<Job>,
    waiting: bool,
}
impl Session {
    // Under the same lock as submit, drain any queued command before
    // advertising idle. submit clears waiting before it wakes the link.
    fn prepare_wait(&mut self, rx: &mpsc::Receiver<Job>) -> Option<Job> {
        let next = rx.try_recv().ok();
        #[cfg(feature = "insights")]
        let next = next.or_else(|| {
            // A heartbeat race can leave the sample itself in rx. Only
            // restore the ordinary queue after that job has been taken.
            let StatsLink::Sampling(deferred) = &mut self.stats else {
                return None;
            };
            let next = deferred.take();
            self.stats = StatsLink::Ready;
            next.map(|job| *job)
        });
        self.waiting = next.is_none();
        next
    }

    fn submit(&mut self, job: Job) -> Result<(), Value> {
        // A preview may only wake an idle link. Leave the queue available
        // for lifecycle work while a request or heartbeat is in flight.
        let idle = std::mem::take(&mut self.waiting);
        if job.advisory && !idle {
            return Err(json!({"error":"worker busy"}));
        }
        #[cfg(feature = "insights")]
        if let StatsLink::Sampling(deferred) = &mut self.stats {
            if deferred.is_some() {
                return Err(json!({"error":"host busy or disconnected"}));
            }
            *deferred = Some(Box::new(job));
            return Ok(());
        }
        self.tx
            .try_send(job)
            .map_err(|_| json!({"error":"host busy or disconnected"}))
    }
}
struct Job {
    #[cfg(feature = "renewal")]
    renewal: Option<Box<api::renewal::Dispatch>>,
    #[cfg(feature = "schedules")]
    schedule: Option<Box<api::schedules::Dispatch>>,
    #[cfg(feature = "handoff")]
    handoff: Option<Box<api::handoff::Dispatch>>,
    #[cfg(feature = "secrets")]
    secret: Option<Box<api::secrets::Dispatch>>,
    #[cfg(feature = "lifecycle")]
    lifecycle: Option<Arc<api::lifecycle::Dispatch>>,
    #[cfg(feature = "previews")]
    preview: Option<Arc<api::previews::Permit>>,
    #[cfg(feature = "member")]
    access: Option<Arc<api::member::Dispatch>>,
    advisory: bool,
    read_timeout: Duration,
    args: Vec<String>,
    reply: SyncSender<Reply>,
    until: Instant,
}
const LINK_READ: Duration = Duration::from_secs(94);
impl Job {
    fn new(
        args: &[&str],
        bounded: bool,
        reply: SyncSender<Reply>,
        now: Instant,
    ) -> (Self, Duration) {
        // A heartbeat or step probe can start between idle preflight and
        // audit commit. Permit a task fetch to queue briefly behind it.
        // Never resend after submit, including on an ambiguous timeout.
        let (advisory, queue, read, wait) = match (bounded, args.first()) {
            (true, Some(&"fetch")) => (false, 1, 10, 12),
            (true, _) => (true, 1, 5, 6),
            (false, _) => (false, 5, LINK_READ.as_secs(), 95),
        };
        let job = Self {
            #[cfg(feature = "renewal")]
            renewal: None,
            #[cfg(feature = "schedules")]
            schedule: None,
            #[cfg(feature = "handoff")]
            handoff: None,
            #[cfg(feature = "secrets")]
            secret: None,
            #[cfg(feature = "lifecycle")]
            lifecycle: None,
            #[cfg(feature = "previews")]
            preview: None,
            #[cfg(feature = "member")]
            access: None,
            advisory,
            read_timeout: Duration::from_secs(read),
            args: args.iter().map(|s| s.to_string()).collect(),
            reply,
            until: now + Duration::from_secs(queue),
        };
        (job, Duration::from_secs(wait))
    }

    fn expired(&self, now: Instant) -> bool {
        now >= self.until
    }

    fn cancelled(&self) -> Value {
        let verb = self.args.first().map(String::as_str);
        #[cfg(feature = "snapshots")]
        let verb = if verb == Some("snapshot-v1") && self.args.get(1).is_some_and(|v| v == "launch")
        {
            Some("run")
        } else {
            verb
        };
        unsent(verb, json!({"error":"host busy; request not sent"}))
    }
}

struct Hub {
    #[cfg(feature = "containers")]
    container: std::sync::OnceLock<cells_controller::pg::containers::Enrollment>,
    #[cfg(feature = "renewal")]
    renewal: std::sync::OnceLock<api::renewal::Authority>,
    #[cfg(feature = "schedules")]
    schedule: std::sync::OnceLock<api::schedules::Authority>,
    #[cfg(feature = "secrets")]
    secret: Option<api::secrets::Authority>,
    #[cfg(feature = "snapshots")]
    snapshot: Option<cells_core::snapshot::Policy>,
    #[cfg(feature = "volumes")]
    volume: Option<cells_core::volume::Policy>,
    #[cfg(feature = "lifecycle")]
    lifecycle: api::lifecycle::Registry,
    #[cfg(feature = "policy")]
    policy: api::policy::Authority,
    hosts: Vec<String>,
    sessions: Mutex<HashMap<String, Session>>,
    #[cfg(feature = "pg")]
    preview_gate: Mutex<()>,
    #[cfg(feature = "previews")]
    app_previews: api::previews::Registry,
    #[cfg(feature = "member")]
    member_access: api::member::Registry,
    state: PathBuf,
    credentials: PathBuf,
    pins: Vec<Vec<u8>>,
    operator: Vec<u8>,
    sites: Option<cells_controller::sites::Sites>,
    #[cfg(feature = "pg")]
    writer: Option<cells_controller::pg::Writer>,
    #[cfg(feature = "long-services")]
    reconciler: reconciler::ReconcilerState,
    #[cfg(feature = "long-services")]
    ingress_gateway: gateway::ingress::GatewayState,
}

fn fail(msg: &str) -> io::Error {
    io::Error::other(msg)
}
fn missing(alias: &str) -> Value {
    json!({"error":"host disconnected or outcome unknown","host":alias})
}
// A local submission failure is distinguishable from a lost reply.
// agent_reply below never copies this marker from a worker.
fn unsent(verb: Option<&str>, mut error: Value) -> Value {
    if matches!(verb, Some("start" | "stop" | "create" | "run" | "clone")) {
        error["not_sent"] = json!(true);
    } else if verb == Some("delete") {
        return json!({"error":"delete not sent"});
    }
    error
}
fn agent_reply(sequence: u64, echo: u64, verb: &str, reply: Value) -> io::Result<Reply> {
    if echo != sequence {
        return Err(fail("bad response sequence"));
    }
    if reply.get("ok").is_some() && reply.get("error").is_some() {
        return Err(fail("ambiguous worker response"));
    }
    if let Some(v) = reply.get("ok") {
        Ok(Ok(v.clone()))
    } else if reply["error"].is_string() {
        // The guest supervisor checks the generation before begin_delete.
        // A worker must never claim a controller-side admission failure.
        if verb == "delete" && reply != json!({"error":"stale Cell generation"}) {
            return Ok(Err(json!({"error":"unconfirmed delete"})));
        }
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
        // Never silently skip startup policy when a feature or API listener
        // is missing. Unreadable files and dangling links fail closed too.
        let api = env::var_os("CELLS_API").is_some();
        for (name, enabled, message) in [
            (
                "schedule.json",
                cfg!(feature = "schedules"),
                "recurring checks require a schedules build with the private API",
            ),
            (
                "runner-events.json",
                cfg!(feature = "events"),
                "runner events require an events build with the private API",
            ),
            (
                "secret-check.json",
                cfg!(feature = "secrets"),
                "secret checks require a secrets build with the private API",
            ),
            (
                "budgets.json",
                cfg!(feature = "budgets"),
                "team budgets require a budgets build with the private API",
            ),
            (
                "handoff.json",
                cfg!(feature = "handoff"),
                "handoff requires a handoff build with the private API",
            ),
            (
                "project-readers.json",
                cfg!(feature = "project-reader"),
                "project readers require a project-reader build with the private API",
            ),
            (
                "containers.json",
                cfg!(feature = "containers"),
                "container Cells require a containers build with the private API",
            ),
            (
                "renewal.json",
                cfg!(feature = "renewal"),
                "lease renewal requires a renewal build with the private API",
            ),
            (
                "alerts.json",
                cfg!(feature = "alerts"),
                "operator alerts require an alerts build with the private API",
            ),
        ] {
            if !(enabled && api)
                && !matches!(state.join(name).symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound)
            {
                return Err(fail(message));
            }
        }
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
            #[cfg(feature = "long-services")]
            reconciler: Default::default(),
            #[cfg(feature = "long-services")]
            ingress_gateway: Default::default(),
            hosts,
            sessions: Mutex::new(HashMap::new()),
            #[cfg(feature = "pg")]
            preview_gate: Mutex::new(()),
            #[cfg(feature = "previews")]
            app_previews: Default::default(),
            #[cfg(feature = "member")]
            member_access: api::member::Registry::load(&state)?,
            #[cfg(feature = "lifecycle")]
            lifecycle: api::lifecycle::Registry::load(&state)?,
            #[cfg(feature = "policy")]
            policy: api::policy::Authority::load(&state)?,
            #[cfg(feature = "snapshots")]
            snapshot: api::snapshots::load(&state)?,
            #[cfg(feature = "secrets")]
            secret: api::secrets::load(&state)?,
            #[cfg(feature = "schedules")]
            schedule: Default::default(),
            #[cfg(feature = "renewal")]
            renewal: Default::default(),
            #[cfg(feature = "containers")]
            container: Default::default(),
            #[cfg(feature = "volumes")]
            volume: api::volumes::load(&state)?,
            state,
            credentials: dir.into(),
            pins,
            operator,
        })
    }
    fn send(&self, alias: &str, args: &[&str]) -> Reply {
        self.dispatch(alias, args, false)
    }
    #[cfg(feature = "pg")]
    fn idle(&self, host: &str) -> bool {
        self.sessions
            .lock()
            .is_ok_and(|sessions| sessions.get(host).is_some_and(|s| s.waiting))
    }
    fn dispatch(&self, alias: &str, args: &[&str], bounded: bool) -> Reply {
        let (reply, rx) = mpsc::sync_channel(1);
        let (job, timeout) = Job::new(args, bounded, reply, Instant::now());
        let submitted = self
            .sessions
            .lock()
            .unwrap()
            .get_mut(alias)
            .ok_or_else(|| missing(alias))
            .and_then(|session| session.submit(job));
        submitted.map_err(|e| unsent(args.first().copied(), e))?;
        let mut result = rx.recv_timeout(timeout).map_err(|_| missing(alias))??;
        if let Some(obj) = result.as_object_mut() {
            if matches!(args.first(), Some(&"delete" | &"inspect"))
                && obj.get("host").is_some_and(|host| host != alias)
            {
                return Err(missing(alias));
            }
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
    fn execute(&self, args: &[&str], pin: Option<&str>, principal: (&str, u16)) -> Reply {
        self.execute_bound(args, pin, principal, None)
    }
    fn microvm_hosts(&self) -> Vec<String> {
        #[cfg(feature = "containers")]
        if let Some(e) = self.container.get() {
            return self
                .hosts
                .iter()
                .filter(|h| h.as_str() != e.host.as_str())
                .cloned()
                .collect();
        }
        self.hosts.clone()
    }

    fn execute_bound(
        &self,
        args: &[&str],
        pin: Option<&str>,
        _principal: (&str, u16),
        authorized_host: Option<&str>,
    ) -> Reply {
        let vm_hosts = self.microvm_hosts();
        let router = Router {
            dir: &self.state,
            hosts: &vm_hosts,
            send: &|alias, cmd| {
                // An authorization target can narrow normal routing. Unlike
                // an operator pin, it cannot substitute for a missing assignment.
                if authorized_host.is_some_and(|expected| expected != alias) {
                    return Err(unsent(
                        cmd.first().copied(),
                        json!({"error":"assignment changed"}),
                    ));
                }
                if matches!(cmd, ["run" | "create" | "clone", ..])
                    && self
                        .sites
                        .as_ref()
                        .and_then(|s| s.get(alias))
                        .is_some_and(|s| s["arch"] == "arm64")
                {
                    let mut tagged = cmd.to_vec();
                    tagged.extend(["--arch", "arm64"]);
                    self.send(alias, &tagged)
                } else {
                    self.send(alias, cmd)
                }
            },
            legacy: None,
        };
        let local = || {
            let (forward, hosts) =
                cells_controller::sites::select(args, &vm_hosts, pin, self.sites.as_ref())
                    .map_err(|e| json!({"error":e}))?;
            Router {
                hosts: &hosts,
                ..router
            }
            .execute(&forward, pin)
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
            local()
        };
        #[cfg(not(feature = "pg"))]
        let reply = local();
        reply
    }
    fn agent(&self, alias: &str, mut conn: Server) -> io::Result<()> {
        #[cfg(feature = "pg")]
        let control = if gateway::enabled().is_some() {
            let index = self
                .hosts
                .iter()
                .position(|h| h == alias)
                .ok_or_else(|| fail("unknown host"))?;
            Some(cells_controller::relay::Control::bind(
                &self.credentials,
                alias,
                &self.pins[index],
                &conn,
            )?)
        } else {
            None
        };
        let (tx, rx) = mpsc::sync_channel::<Job>(1);
        let mut sequence = 0u64;
        #[cfg(feature = "insights")]
        let bounded_stats = std::cell::Cell::new(false);
        let mut exchange = |args: &[String], read_timeout: Duration| -> io::Result<Reply> {
            sequence += 1;
            conn.sock.set_read_timeout(Some(read_timeout))?;
            link::send(&mut conn, &(sequence, args))?;
            let (echo, reply): (u64, Value) = link::read(&mut conn, link::MAX_FRAME)?;
            #[cfg(feature = "insights")]
            if sequence == 1 {
                bounded_stats.set(reply["stats"] == "bounded-v1");
            }
            agent_reply(
                sequence,
                echo,
                args.first().map_or("", String::as_str),
                reply,
            )
        };
        if exchange(&[], Duration::from_secs(5))?.ok() != Some(json!("pong")) {
            return Err(fail("missing hello"));
        }
        {
            let mut sessions = self.sessions.lock().unwrap();
            if sessions.contains_key(alias) {
                return Err(fail("duplicate host session"));
            }
            sessions.insert(
                alias.to_owned(),
                Session {
                    #[cfg(feature = "insights")]
                    stats: if bounded_stats.get() {
                        StatsLink::Ready
                    } else {
                        StatsLink::Unsupported
                    },
                    #[cfg(feature = "pg")]
                    inventory: Default::default(),
                    #[cfg(feature = "pg")]
                    stream_epoch: Arc::new(()),
                    #[cfg(feature = "pg")]
                    control,
                    tx,
                    waiting: false,
                },
            );
        }
        eprintln!("connected {alias}: authenticated hybrid TLS 1.3");
        let started = Instant::now();
        let result = (|| {
            let mut completed: Option<(SyncSender<Reply>, Reply)> = None;
            while started.elapsed() < Duration::from_secs(3600) {
                let queued = self
                    .sessions
                    .lock()
                    .unwrap()
                    .get_mut(alias)
                    .unwrap()
                    .prepare_wait(&rx);
                // Publish idle (or take the next queued job) before waking
                // the caller. An immediate follow-up after status must not
                // race the previous exchange's busy flag. No lock is held.
                if let Some((reply, result)) = completed.take() {
                    let _ = reply.send(result);
                }
                let next = match queued {
                    Some(job) => Ok(job),
                    None => rx.recv_timeout(Duration::from_secs(5)),
                };
                match next {
                    Ok(job) => {
                        #[cfg(not(feature = "previews"))]
                        let cancelled = false;
                        #[cfg(feature = "previews")]
                        let cancelled = job.preview.as_ref().is_some_and(|p| {
                            job.expired(Instant::now())
                                || !self.app_previews.dispatch(self, alias, p)
                        });
                        let cancelled = cancelled || job.expired(Instant::now());
                        let check = job.args.first().is_some_and(|v| v == "secret-check-v1");
                        #[cfg(not(feature = "secrets"))]
                        let cancelled = cancelled || check;
                        #[cfg(feature = "secrets")]
                        let cancelled = cancelled
                            || check != job.secret.is_some()
                            || job
                                .secret
                                .as_ref()
                                .is_some_and(|d| !d.consume(self, alias, &job));
                        #[cfg(feature = "member")]
                        let cancelled = cancelled
                            || job
                                .access
                                .as_ref()
                                .is_some_and(|a| !a.dispatch(self, alias));
                        if cancelled {
                            let failure = job.cancelled();
                            let _ = job.reply.send(Err(failure));
                            continue;
                        }
                        #[cfg(feature = "schedules")]
                        if let Some(check) = &job.schedule {
                            let response = check.execute(self, alias, &job, &mut exchange)?;
                            completed = Some((job.reply, response));
                            continue;
                        }
                        #[cfg(feature = "renewal")]
                        if let Some(renew) = &job.renewal {
                            let response = renew.execute(self, alias, &job, &mut exchange)?;
                            completed = Some((job.reply, response));
                            continue;
                        }
                        #[cfg(feature = "lifecycle")]
                        if let Some(action) = &job.lifecycle {
                            let response = action.execute(self, alias, &job, &mut exchange)?;
                            completed = Some((job.reply, response));
                            continue;
                        }
                        #[cfg(feature = "pg")]
                        let sample = observations::before(self, alias, &job.args);
                        // Final command admission happens on this worker's serial
                        // queue, after any waiting and before I/O. A stale role
                        // or lease cannot authorize a delayed command.
                        #[cfg(feature = "handoff")]
                        if let Some(dispatch) = &job.handoff
                            && !dispatch.admit(self, alias, &job)
                        {
                            let _ = job.reply.send(Err(job.cancelled()));
                            continue;
                        }
                        let mut response = exchange(&job.args, job.read_timeout)?;
                        #[cfg(feature = "pg")]
                        if let Some(started) = sample {
                            observations::record(self, alias, started, &response);
                        }
                        if job.args.first().is_some_and(|s| s == "inspect")
                            && let Ok(Value::Object(ref mut obj)) = response
                        {
                            obj.insert("transport".into(), json!("mTLS/TLS1.3/X25519MLKEM768"));
                        }
                        completed = Some((job.reply, response));
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        // A sender may have won the race with the timer.
                        if !std::mem::take(
                            &mut self
                                .sessions
                                .lock()
                                .unwrap()
                                .get_mut(alias)
                                .unwrap()
                                .waiting,
                        ) {
                            continue;
                        }
                        if exchange(&[], Duration::from_secs(5))?.ok() != Some(json!("pong")) {
                            return Err(fail("heartbeat failed"));
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            if let Some((reply, result)) = completed {
                let _ = reply.send(result);
            }
            Ok(())
        })();
        {
            let mut sessions = self.sessions.lock().unwrap();
            sessions.remove(alias);
            #[cfg(feature = "pg")]
            gateway::worker_lost(alias);
        }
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
        let _ = thread::Builder::new().spawn(move || {
            let _guard = guard;
            #[cfg(feature = "pg")]
            if gateway && gateway::enabled().is_some() {
                if let Ok((conn, cert)) = link::gateway_server(&hub.credentials)
                    .and_then(|cfg| link::gateway_accept(cfg, socket))
                {
                    if conn.conn.alpn_protocol() == Some(link::DATA_PROTOCOL) {
                        let _ = gateway::data(&hub, conn, &cert);
                    } else {
                        let _ = hub.serve(conn, cert, true);
                    }
                }
                return;
            }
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
    // Validate private accounts and any ledger restrictions before
    // accepting a worker connection on the enrollment gateway.
    #[cfg(feature = "pg")]
    if env::var_os("CELLS_API").is_some() {
        if hub.writer.is_none() {
            return Err(fail("API requires PG"));
        }
        api::start(listen("CELLS_API")?, hub.clone())?;
    }
    #[cfg(feature = "long-services")]
    {
        if hub.writer.is_some() {
            reconciler::spawn(hub.clone())?;
        }
        gateway::ingress::spawn_if_configured(hub.clone())?;
    }
    if env::var_os("CELLS_GATEWAY").is_some() {
        let gateway = listen("CELLS_GATEWAY")?;
        let worker = hub.clone();
        thread::spawn(move || {
            let _ = serve(gateway, worker, true);
            std::process::exit(1)
        });
    }
    serve(listener, hub, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_controller::rejection::no_allocation;

    #[cfg(not(feature = "events"))]
    #[test]
    fn event_policy_requires_an_explicit_build() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("runner-events.json"), b"{}").unwrap();
        let error = Hub::load(dir.path(), dir.path().to_owned()).err().unwrap();
        assert!(error.to_string().contains("runner events require"));
    }

    #[cfg(not(feature = "schedules"))]
    #[test]
    fn schedule_policy_requires_an_explicit_build() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("schedule.json"), b"{}").unwrap();
        let error = Hub::load(dir.path(), dir.path().to_owned()).err().unwrap();
        assert!(error.to_string().contains("recurring checks require"));
    }

    #[cfg(not(feature = "handoff"))]
    #[test]
    fn handoff_policy_requires_an_explicit_build() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("handoff.json"), b"{}").unwrap();
        let e = Hub::load(dir.path(), dir.path().to_owned()).err().unwrap();
        assert!(e.to_string().contains("handoff requires"));
    }

    #[cfg(not(feature = "project-reader"))]
    #[test]
    fn project_reader_policy_requires_an_explicit_build() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("project-readers.json"), b"{}").unwrap();
        let error = Hub::load(dir.path(), dir.path().to_owned()).err().unwrap();
        assert!(error.to_string().contains("project readers require"));
    }

    #[cfg(not(feature = "renewal"))]
    #[test]
    fn renewal_policy_requires_an_explicit_build() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("renewal.json"), b"{}").unwrap();
        let error = Hub::load(dir.path(), dir.path().to_owned()).err().unwrap();
        assert!(error.to_string().contains("lease renewal requires"));
    }

    #[cfg(not(feature = "alerts"))]
    #[test]
    fn alert_policy_requires_an_explicit_build() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("alerts.json"), b"{}").unwrap();
        let error = Hub::load(dir.path(), dir.path().to_owned()).err().unwrap();
        assert!(error.to_string().contains("operator alerts require"));
    }

    #[cfg(feature = "pg")]
    #[test]
    fn dispatch_does_not_relabel_a_wrong_host_delete_or_inspection() {
        let hub = api::tests::isolated_hub();
        let (tx, rx) = mpsc::sync_channel(1);
        hub.sessions.lock().unwrap().insert(
            "worker-a".into(),
            Session {
                #[cfg(feature = "insights")]
                stats: StatsLink::Unsupported,
                inventory: Default::default(),
                stream_epoch: Arc::new(()),
                control: None,
                tx,
                waiting: true,
            },
        );
        let id = "c-ff000000000000000000000000000000";
        thread::scope(|s| {
            s.spawn(move || {
                let job=rx.recv_timeout(Duration::from_secs(2)).unwrap();
                job.reply.send(Ok(json!({"host":"worker-b","id":id,"state":"deleted","unit_removed":true,"disk_removed":true}))).unwrap();
                let job = rx.recv_timeout(Duration::from_secs(2)).unwrap();
                job.reply.send(Ok(json!({"host":"worker-b","accepting":true}))).unwrap();
            });
            assert_eq!(
                hub.send("worker-a", &["delete", id]),
                Err(missing("worker-a"))
            );
            assert_eq!(hub.send("worker-a", &["inspect"]), Err(missing("worker-a")));
        });
    }

    #[test]
    fn delete_refusals_require_a_correlated_generation_failure() {
        let stale = json!({"error":"stale Cell generation"});
        assert_eq!(
            agent_reply(4, 4, "delete", stale.clone()).unwrap(),
            Err(stale.clone())
        );
        assert!(agent_reply(4, 3, "delete", stale).is_err());
        for error in [
            json!({"error":"delete not sent"}),
            json!({"error":"stale Cell generation","host":"other"}),
        ] {
            let e = agent_reply(4, 4, "delete", error).unwrap().unwrap_err();
            assert!(!cells_controller::rejection::delete_refused(&e));
        }
    }

    #[test]
    fn a_worker_cannot_supply_local_non_dispatch_evidence() {
        for op in ["start", "stop", "run", "create", "clone"] {
            let claimed = unsent(Some(op), json!({"error":"busy"}));
            assert_eq!(claimed["not_sent"], true);
            assert_eq!(
                agent_reply(4, 4, op, claimed).unwrap(),
                Err(json!({"error":"busy"}))
            );
        }
        assert!(
            unsent(Some("exec"), json!({"error":"busy"}))
                .get("not_sent")
                .is_none()
        );
    }

    #[cfg(feature = "pg")]
    #[test]
    fn offline_worker_cannot_accept_a_mutation() {
        let hub = api::tests::isolated_hub();
        for op in ["create", "run", "clone", "start", "stop"] {
            let error = hub.send("offline", &[op, "missing"]).unwrap_err();
            assert_eq!(error["not_sent"], true);
        }
        assert_eq!(
            hub.send("offline", &["delete", "missing"]).unwrap_err(),
            json!({"error":"delete not sent"})
        );
        assert!(
            hub.send("offline", &["list"])
                .unwrap_err()
                .get("not_sent")
                .is_none()
        );
    }

    #[test]
    fn advisory_inspect_skips_busy_workers_and_preserves_the_queue() {
        let (tx, rx) = mpsc::sync_channel(1);
        let mut session = Session {
            #[cfg(feature = "insights")]
            stats: crate::StatsLink::Unsupported,
            #[cfg(feature = "pg")]
            inventory: Default::default(),
            #[cfg(feature = "pg")]
            stream_epoch: Arc::new(()),
            #[cfg(feature = "pg")]
            control: None,
            tx,
            waiting: false,
        };
        let job = |bounded| {
            Job::new(
                &["inspect"],
                bounded,
                mpsc::sync_channel(1).0,
                Instant::now(),
            )
            .0
        };
        assert_eq!(job(true).read_timeout, Duration::from_secs(5));
        assert!(session.submit(job(true)).is_err());
        session.submit(job(false)).unwrap();
        assert!(!session.prepare_wait(&rx).unwrap().advisory);
        assert!(session.submit(job(true)).is_err());
        assert!(session.prepare_wait(&rx).is_none());
        session.submit(job(true)).unwrap();
        assert!(rx.recv().unwrap().advisory);
        assert!(session.submit(job(true)).is_err());
        session.submit(job(false)).unwrap();
    }

    #[test]
    fn task_fetch_queues_once_with_a_short_deadline_and_bounded_link_read() {
        let (tx, rx) = mpsc::sync_channel(1);
        let mut session = Session {
            #[cfg(feature = "insights")]
            stats: crate::StatsLink::Unsupported,
            #[cfg(feature = "pg")]
            inventory: Default::default(),
            #[cfg(feature = "pg")]
            stream_epoch: Arc::new(()),
            #[cfg(feature = "pg")]
            control: None,
            tx,
            waiting: false,
        };
        let now = Instant::now();
        let fetch = ["fetch", "cell@1", "8080"];
        let (job, wait) = Job::new(&fetch, true, mpsc::sync_channel(1).0, now);
        assert_eq!(wait, Duration::from_secs(12));
        session.submit(job).unwrap();
        let job = session.prepare_wait(&rx).unwrap();
        assert!(!job.advisory);
        assert_eq!(job.read_timeout, Duration::from_secs(10));
        assert!(!job.expired(now + Duration::from_millis(999)));
        assert!(job.expired(now + Duration::from_secs(1)));
        assert!(session.prepare_wait(&rx).is_none());
        let (operator, wait) = Job::new(&fetch, false, mpsc::sync_channel(1).0, now);
        assert!(!operator.expired(now + Duration::from_secs(1)));
        assert_eq!(wait, Duration::from_secs(95));
        assert_eq!(operator.read_timeout, Duration::from_secs(94));
    }

    #[test]
    fn uncorrelated_or_forged_refusal_cannot_release_quota() {
        for error in [json!("worker failed"), Value::Null] {
            let mixed = json!({"ok":{"state":"deleted","disk_removed":true,"unit_removed":true},
                "error":error});
            assert!(agent_reply(1, 1, "delete", mixed).is_err());
        }
        let refusal = json!({"error":"insufficient host capacity"});
        assert!(agent_reply(1, 2, "run", refusal).is_err());
        let forged = json!({"error":"unknown creation outcome","admission_refused":true});
        let error = agent_reply(1, 1, "run", forged).unwrap().unwrap_err();
        assert!(error.get("admission_refused").is_none());
        assert!(!no_allocation(&error));
        for extra in ["not_sent", "id", "admission_refused", "host"] {
            let mut contradictory = json!({"error":"name in use"});
            contradictory[extra] = json!(true);
            let error = agent_reply(2, 2, "run", contradictory)
                .unwrap()
                .unwrap_err();
            assert!(error.get("admission_refused").is_none());
            assert!(error.get("not_sent").is_none());
        }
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
