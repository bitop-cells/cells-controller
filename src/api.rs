//! Private HTTPS adapter. Roles come from pinned certificates, never headers.
//! No endpoint accepts arbitrary argv. Each connection serves a single request.
mod tasks;
mod transfer;
use super::*;
use cells_controller::pg;
use cells_core::{
    compute::Launch,
    preview::{Assessment, Constraint, Preview},
};
use http_body_util::{BodyExt, Full, Limited, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response,
    body::{Bytes, Frame, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use std::{collections::BTreeMap, convert::Infallible};
use tokio::{sync::Semaphore, time::timeout};
type Body = UnsyncBoxBody<Bytes, Infallible>;
type Answer = Response<Body>;
#[derive(Clone, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Role {
    Viewer,
    Member,
    Submitter,
    Runner,
    Manager,
    Operator,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    role: Role,
    kind: String,
    quota: u16,
    #[serde(skip)]
    grant: Option<Arc<pg::tasks::Grant>>,
}
impl Account {
    fn valid_for_roster(&self) -> bool {
        matches!(self.kind.as_str(), "user" | "service")
            && match self.role {
                Role::Member => self.kind == "user" && self.quota == 0,
                Role::Submitter => self.kind == "service" && self.quota == 0,
                Role::Viewer => self.quota == 0,
                Role::Runner => (1..=8).contains(&self.quota),
                Role::Manager => self.kind == "user" && (1..=8).contains(&self.quota),
                Role::Operator => false,
            }
    }
}
impl Role {
    fn fleet(&self) -> bool {
        matches!(self, Self::Viewer | Self::Manager | Self::Operator)
    }
    // Ownership is checked separately for runner requests. Keep new verbs opt-in.
    fn may_mutate(&self, method: &str, path: &[&str]) -> bool {
        match (method, path) {
            ("POST", ["cells"] | ["cells", _, "start" | "stop"]) | ("DELETE", ["cells", _]) => {
                matches!(self, Self::Runner | Self::Manager | Self::Operator)
            }
            ("POST", ["cells", _, "exec" | "put" | "put-receipt" | "get"]) => {
                matches!(self, Self::Runner | Self::Operator)
            }
            ("POST", ["hosts", _, "drain" | "resume"]) => {
                matches!(self, Self::Manager | Self::Operator)
            }
            _ => false,
        }
    }
}
type Roster = BTreeMap<String, Account>;
fn roster(hub: &Hub) -> io::Result<Roster> {
    let dir = &hub.credentials;
    let mut map: Roster = serde_json::from_slice(&fs::read(dir.join("accounts.json"))?)?;
    if map.len() > 32 {
        return Err(fail("too many accounts"));
    }
    let mut seen = hub.pins.clone();
    seen.push(hub.operator.clone());
    for (name, acct) in &map {
        if !cells_core::compute::label(name) || name == "operator" || !acct.valid_for_roster() {
            return Err(fail("invalid account policy"));
        }
        let pin = fs::read(dir.join(format!("api-{name}.der")))?;
        if seen.contains(&pin) {
            return Err(fail("duplicate role pin"));
        }
        seen.push(pin);
    }
    tasks::configure(&mut map)?;
    map.insert(
        "operator".into(),
        Account {
            role: Role::Operator,
            kind: "user".into(),
            quota: 0,
            grant: None,
        },
    );
    Ok(map)
}
fn authenticate(hub: &Hub, map: &Roster, cert: &[u8]) -> io::Result<String> {
    let pins = link::PinSet::load(&hub.credentials)?;
    for name in map.keys() {
        let key = if name == "operator" {
            "operator".to_string()
        } else {
            format!("api-{name}")
        };
        let der = fs::read(hub.credentials.join(format!("{key}.der")))?;
        if pins.matches(&key, &der, cert) {
            return Ok(name.clone());
        }
    }
    Err(fail("invalid API certificate"))
}
fn reply(code: u16, value: Value) -> Answer {
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(value.to_string())).boxed_unsync())
        .unwrap()
}
fn error(code: u16, s: &str) -> Answer {
    reply(code, json!({"error":s}))
}
fn valid_hex(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
fn valid_id(s: &str) -> bool {
    s.strip_prefix("c-").is_some_and(valid_hex)
}
fn denied() -> Answer {
    error(403, "not authorized")
}
fn bad() -> Answer {
    error(400, "invalid request")
}
fn failed() -> Answer {
    error(503, "unavailable; reconcile before retry")
}
fn response_for(role: &Role, r: Reply) -> Answer {
    match r {
        Ok(v) => reply(200, v),
        Err(e) => reply(
            match e["error"].as_str() {
                Some("quota exceeded") => 429,
                Some("operation not found") if *role == Role::Manager => 404,
                _ if *role == Role::Manager && cells_controller::rejection::precondition(&e) => 412,
                _ => 409,
            },
            e,
        ),
    }
}
fn stream(dir: PathBuf, mut cursor: i64) -> Answer {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
    tokio::spawn(async move {
        for _ in 0..45 {
            if tx.is_closed() {
                break;
            }
            let path = dir.clone();
            let Ok(Ok(events)) =
                tokio::task::spawn_blocking(move || pg::activity(&path, cursor)).await
            else {
                break;
            };
            let mut data = String::new();
            for event in events {
                cursor = event["cursor"].as_i64().unwrap();
                data.push_str(&format!(
                    "id: {cursor}\nevent: operation\ndata: {event}\n\n"
                ));
            }
            if data.is_empty() {
                data.push_str(": keepalive\n\n")
            }
            if tx.send(Ok(Frame::data(Bytes::from(data)))).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    Response::builder()
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-store")
        .body(StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx)).boxed_unsync())
        .unwrap()
}
fn private_task_run(start: bool, arch: Option<&Value>, spec: &Launch) -> bool {
    start
        && arch.is_none_or(|a| a == "amd64")
        && spec.network == "private"
        && runner_size(spec)
        && spec.lease_seconds <= 3600
}
fn extended_task_run(start: bool, arch: Option<&Value>, spec: &Launch) -> bool {
    start
        && arch.is_none_or(|a| a == "amd64")
        && spec.network == "none"
        && runner_size(spec)
        && (3601..=7200).contains(&spec.lease_seconds)
}
fn runner_allowed(spec: &Launch) -> bool {
    runner_size(spec) && spec.network == "none" && spec.lease_seconds <= 3600
}
fn runner_size(spec: &Launch) -> bool {
    spec.resources.vcpu <= 1 && spec.resources.memory_mib <= 1024 && spec.resources.scratch_gib <= 4
}

fn preview(hub: &Hub, actor: &str, account: &Account, key: Option<&str>, body: Value) -> Answer {
    if account.role != Role::Runner {
        return denied();
    }
    if key.is_some() {
        return bad();
    }
    let Ok(request) = serde_json::from_value::<Preview>(body) else {
        return bad();
    };
    let Ok(spec) = request.launch() else {
        return bad();
    };
    if !runner_allowed(&spec) {
        return reply(200, json!(Assessment::blocked(Constraint::RunnerPolicy)));
    }
    // Bound the fanout independently of the listener's normal request budget.
    let Ok(_slot) = hub.preview_gate.try_lock() else {
        return error(503, "preview busy");
    };
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };
    let result = match writer.quota_full(actor, account.quota) {
        Err(_) => return error(503, "quota unavailable"),
        Ok(true) => Assessment::blocked(Constraint::QuotaExceeded),
        Ok(false) => Router {
            dir: &hub.state,
            hosts: &hub.hosts,
            // Inspections are advisory. Never queue a preview for a full lifecycle timeout.
            send: &|alias, cmd| hub.dispatch(alias, cmd, true),
            legacy: None,
        }
        .preview(&spec, hub.sites.as_ref()),
    };
    reply(200, json!(result))
}

fn route(
    hub: &Hub,
    actor: &str,
    account: &Account,
    method: &str,
    path: &str,
    key: Option<&str>,
    body: Value,
) -> Answer {
    if method == "POST" && path == "/v1/placements/preview" {
        return preview(hub, actor, account, key, body);
    }
    if method == "GET" && path == "/v1/me" {
        return tasks::identity(account, actor);
    }
    if path == "/v1/tasks" || path.starts_with("/v1/tasks/") {
        return tasks::handle(hub, actor, account, method, path, key, body);
    }
    if matches!(account.role, Role::Member | Role::Submitter) {
        return denied();
    }
    let key = key.unwrap_or("");
    let Ok(dir) = variable("CELLS_PG_DIR") else {
        return failed();
    };
    let outcome = |reply| response_for(&account.role, reply);
    let principal = (actor, account.quota);
    let call = |args: &[&str]| hub.execute(args, None, principal);
    let admin = account.role == Role::Operator;
    let fleet = account.role.fleet();
    let parts = path.split('/').collect::<Vec<_>>();
    let ["", "v1", tail @ ..] = parts.as_slice() else {
        return error(404, "unknown route");
    };
    if method == "GET" {
        match tail {
            ["hosts"] | ["overview"] | ["cells"] if fleet => {
                return outcome(call(&[if tail[0] == "cells" { "list" } else { tail[0] }]));
            }
            ["operations", token] if valid_hex(token) => {
                let r = call(&["operation", token]);
                if !fleet && !matches!(&r,Ok(v) if v["actor"]==actor) {
                    return denied();
                }
                return outcome(r);
            }
            _ => (),
        }
    } else if !account.role.may_mutate(method, tail) {
        return denied();
    } else if !valid_hex(key) {
        return error(400, "Idempotency-Key must be 32 lowercase hex digits");
    }
    if matches!(tail, ["cells"]) && method == "POST" {
        let Some(obj) = body.as_object() else {
            return bad();
        };
        let Some(name) = body["name"].as_str() else {
            return bad();
        };
        let start = match obj.get("start") {
            None => false,
            Some(Value::Bool(v)) => *v,
            _ => return bad(),
        };
        let mut command = vec![
            "request".to_string(),
            key.into(),
            if start { "run".into() } else { "create".into() },
            name.into(),
        ];
        let mut flags = Vec::new();
        for (k, v) in obj {
            if matches!(k.as_str(), "name" | "start") {
                continue;
            }
            if !matches!(
                k.as_str(),
                "class"
                    | "cpu"
                    | "memory"
                    | "disk"
                    | "ttl"
                    | "image"
                    | "network"
                    | "region"
                    | "zone"
                    | "pool"
                    | "arch"
                    | "trust"
            ) {
                return bad();
            }
            let val = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) if n.is_u64() => n.to_string(),
                _ => return bad(),
            };
            if matches!(k.as_str(), "region" | "zone" | "arch" | "pool" | "trust") {
                if !cells_core::compute::label(&val) {
                    return bad();
                }
                if !admin && k == "trust" && val != "private" {
                    return denied();
                }
            } else {
                flags.extend([format!("--{k}"), val.clone()]);
            }
            command.extend([format!("--{k}"), val]);
        }
        let Ok(spec) = cells_core::compute::Launch::parse(
            name,
            &flags.iter().map(String::as_str).collect::<Vec<_>>(),
        ) else {
            return bad();
        };
        if !admin && !obj.contains_key("trust") {
            // Require site metadata even if the controller has no site map.
            command.extend(["--trust".into(), "private".into()]);
        }
        if account.role == Role::Runner && !runner_allowed(&spec) {
            let (Some(g), Some(writer)) = (&account.grant, &hub.writer) else {
                return denied();
            };
            let authorized = if private_task_run(start, obj.get("arch"), &spec) {
                writer.private_launch(g, key, &spec)
            } else if extended_task_run(start, obj.get("arch"), &spec) {
                writer.extended_launch(g, key, &spec)
            } else {
                return denied();
            };
            match authorized {
                Ok(true) => (),
                Ok(false) => return denied(),
                Err(_) => return failed(),
            }
        }
        return outcome(call(
            &command.iter().map(String::as_str).collect::<Vec<_>>(),
        ));
    }
    if let ["hosts", host, action @ ("drain" | "resume")] = tail
        && method == "POST"
    {
        if !body.as_object().is_some_and(|o| o.is_empty()) || !cells_core::compute::label(host) {
            return bad();
        }
        return outcome(call(&["request", key, "host", action, host]));
    }
    if let ["cells", id, rest @ ..] = tail
        && valid_id(id)
    {
        if let ("POST", [op @ ("put" | "put-receipt" | "get")]) = (method, rest) {
            let verb = if *op == "put-receipt" { "put" } else { op };
            let Some(command) = transfer::command(verb, id, body) else {
                return bad();
            };
            let Some(writer) = &hub.writer else {
                return failed();
            };
            let args = command.iter().map(String::as_str).collect::<Vec<_>>();
            if *op == "put-receipt" {
                return match writer.put_receipt(actor, key, &args) {
                    Ok(Some(v)) => outcome(Ok(v)),
                    Ok(None) => denied(),
                    Err(_) => failed(),
                };
            }
            // The writer enforces active ownership and resolves the host together.
            return match writer.transfer(actor, key, &args, |host, cmd| {
                if !hub.hosts.iter().any(|h| h == host) {
                    return Err(missing(host));
                }
                hub.send(host, cmd)
            }) {
                Ok(None) => denied(),
                Ok(Some(v)) => outcome(Ok(v)),
                Err(e) => outcome(Err(e)),
            };
        }
        if !fleet {
            match pg::owns(&dir, actor, id) {
                Ok(true) => (),
                Ok(false) => return denied(),
                Err(_) => return failed(),
            }
        }
        let op = match (method, rest) {
            ("GET", []) => return outcome(call(&["status", id])),
            ("GET", ["metrics"]) => return outcome(call(&["stats", id])),
            ("DELETE", []) => "delete",
            ("POST", [op @ ("start" | "stop" | "exec")]) => *op,
            _ => return error(404, "unknown route"),
        };
        let Some(generation) = body["generation"].as_u64() else {
            return error(400, "generation required");
        };
        let reference = format!("{id}@{generation}");
        let mut args = vec!["request", key, op, &reference];
        if op == "exec" {
            let Some(code) = body["command"]
                .as_str()
                .filter(|c| !c.is_empty() && c.len() <= 1024 && !c.contains('\0'))
            else {
                return bad();
            };
            args.push(code);
        }
        if body
            .as_object()
            .is_none_or(|o| o.len() != if op == "exec" { 2 } else { 1 })
        {
            return bad();
        }
        return outcome(call(&args));
    }
    denied()
}

fn service_grants(roster: &Roster) -> Vec<Arc<pg::tasks::Grant>> {
    // Each grant is shared by two accounts. Count only its submitter.
    roster
        .values()
        .filter(|a| a.role == Role::Submitter)
        .filter_map(|a| a.grant.as_ref())
        .filter(|g| g.plan.service().is_some() && g.active())
        .cloned()
        .collect()
}

// This is a view of the current policy and ledger. Never issue a worker
// command or consume a task's GET to determine whether it is available.
fn services(hub: &Hub, role: &Role, roster: &Roster, method: &str, has_key: bool) -> Answer {
    if !matches!(role, Role::Manager | Role::Operator) || method != "GET" {
        return denied();
    }
    if has_key {
        return bad();
    }
    let Some(writer) = &hub.writer else {
        return failed();
    };
    let grants = service_grants(roster);
    match writer.services(&grants) {
        Ok(snapshot) => reply(200, snapshot),
        Err(_) => failed(),
    }
}

impl Account {
    /// A service runner outside any task plan. The quota bound repeats the
    /// roster check so a future role change cannot widen this read.
    fn dedicated_runner(&self) -> bool {
        self.role == Role::Runner
            && self.kind == "service"
            && self.grant.is_none()
            && (1..=8).contains(&self.quota)
    }
}

// The caller's own recorded sandboxes from one read-only ledger snapshot.
// Never a worker command, host, address or other actor's assignment.
fn sandboxes(
    hub: &Hub,
    actor: &str,
    account: &Account,
    method: &str,
    key: bool,
    body: &Value,
) -> Answer {
    if method != "GET" || !account.dedicated_runner() {
        return denied();
    }
    if key || *body != json!({}) {
        return bad();
    }
    let Some(writer) = &hub.writer else {
        return failed();
    };
    match writer.sandboxes(actor) {
        Ok(listing) => reply(200, listing),
        Err(_) => failed(),
    }
}

async fn handle(
    hub: Arc<Hub>,
    actor: String,
    roster: Arc<Roster>,
    request: Request<Incoming>,
) -> Result<Answer, Infallible> {
    let Some(account) = roster.get(&actor).cloned() else {
        return Ok(denied());
    };
    let (head, body) = request.into_parts();
    if head.uri.query().is_some()
        || head.headers.contains_key("origin")
        || head.headers.get_all("idempotency-key").iter().count() > 1
    {
        return Ok(bad());
    }
    if head.uri.path() == "/v1/events" && head.method == "GET" {
        if !account.role.fleet() {
            return Ok(denied());
        }
        let cursor = match head.headers.get("last-event-id") {
            None => 0,
            Some(v) => match v
                .to_str()
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|n| *n >= 0)
            {
                Some(n) => n,
                None => return Ok(bad()),
            },
        };
        return Ok(match variable("CELLS_PG_DIR") {
            Ok(p) => stream(p, cursor),
            Err(_) => failed(),
        });
    }
    let limit = if account.role == Role::Runner
        && account.grant.is_some()
        && head.method == "POST"
        && head
            .uri
            .path()
            .strip_prefix("/v1/tasks/")
            .and_then(|p| p.strip_suffix("/finish"))
            .is_some_and(valid_hex)
    {
        256 * 1024
    } else {
        transfer::body_limit(&account.role, head.method.as_str(), head.uri.path())
    };
    let Ok(Ok(bytes)) = timeout(Duration::from_secs(4), Limited::new(body, limit).collect()).await
    else {
        return Ok(bad());
    };
    let bytes = bytes.to_bytes();
    let obj = if bytes.is_empty() {
        json!({})
    } else {
        if head.method == "GET"
            || head
                .headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(';').next())
                != Some("application/json")
        {
            return Ok(bad());
        }
        let Ok(obj) = serde_json::from_slice(&bytes) else {
            return Ok(bad());
        };
        obj
    };
    Ok(tokio::task::spawn_blocking(move || {
        let key = head
            .headers
            .get("idempotency-key")
            .map(|v| v.to_str().unwrap_or(""));
        if head.uri.path() == "/v1/services" {
            return services(
                &hub,
                &account.role,
                &roster,
                head.method.as_str(),
                key.is_some(),
            );
        }
        if head.uri.path() == "/v1/sandboxes" {
            return sandboxes(
                &hub,
                &actor,
                &account,
                head.method.as_str(),
                key.is_some(),
                &obj,
            );
        }
        route(
            &hub,
            &actor,
            &account,
            head.method.as_str(),
            head.uri.path(),
            key,
            obj,
        )
    })
    .await
    .unwrap_or_else(|_| failed()))
}
pub(super) fn start(listener: TcpListener, hub: Arc<Hub>) -> io::Result<()> {
    let accounts = Arc::new(roster(&hub)?);
    let maintenance = Arc::downgrade(&hub);
    thread::spawn(move || {
        while let Some(hub) = maintenance.upgrade() {
            let Some(writer) = &hub.writer else { break };
            if writer.maintain_tasks().is_err() {
                eprintln!("task maintenance unavailable");
            }
            drop(hub);
            thread::sleep(Duration::from_secs(30));
        }
    });
    listener.set_nonblocking(true)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(20)
        .enable_all()
        .build()?;
    thread::spawn(move || {
        runtime.block_on(async move {
            let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                return;
            };
            let slots = Arc::new(Semaphore::new(16));
            let listener_config = Arc::new(Mutex::new(link::HttpsListener::default()));
            while let Ok((socket, _)) = listener.accept().await {
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let hub = hub.clone();
                let map = accounts.clone();
                let listener_config = listener_config.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    let credentials = hub.credentials.clone();
                    let Ok(Ok(config)) = tokio::task::spawn_blocking(move || {
                        listener_config.lock().unwrap().config(&credentials)
                    })
                    .await
                    else {
                        return;
                    };
                    let Ok(Ok(tls)) = timeout(
                        Duration::from_secs(6),
                        tokio_rustls::TlsAcceptor::from(config).accept(socket),
                    )
                    .await
                    else {
                        return;
                    };
                    let Some(cert) = tls.get_ref().1.peer_certificates().and_then(|s| s.first())
                    else {
                        return;
                    };
                    let auth_hub = hub.clone();
                    let cert = cert.clone();
                    let auth_map = map.clone();
                    let Ok(Ok(actor)) = tokio::task::spawn_blocking(move || {
                        authenticate(&auth_hub, &auth_map, cert.as_ref())
                    })
                    .await
                    else {
                        return;
                    };
                    let service =
                        service_fn(move |req| handle(hub.clone(), actor.clone(), map.clone(), req));
                    let connection = http1::Builder::new()
                        .keep_alive(false)
                        .max_headers(32)
                        .max_buf_size(32768)
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5))
                        .serve_connection(TokioIo::new(tls), service);
                    let _ = timeout(Duration::from_secs(115), connection).await;
                });
            }
        });
        std::process::exit(1)
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manager_is_a_named_human_with_a_bounded_quota() {
        let valid = |role, kind: &str, quota| {
            Account {
                role,
                kind: kind.into(),
                quota,
                grant: None,
            }
            .valid_for_roster()
        };
        assert!(valid(Role::Manager, "user", 1));
        assert!(valid(Role::Manager, "user", 8));
        assert!(!valid(Role::Manager, "service", 1));
        assert!(!valid(Role::Manager, "user", 0));
        assert!(!valid(Role::Manager, "user", 9));
        assert!(!valid(Role::Operator, "user", 1));
        assert!(valid(Role::Viewer, "service", 0));
        assert!(valid(Role::Runner, "service", 2));
    }

    #[test]
    fn ambiguous_or_wrapped_failures_are_never_safe_to_repeat() {
        for (body, code) in [
            (
                json!({"error":"request already recorded; check events"}),
                409,
            ),
            (json!({"error":"stale Cell generation"}), 412),
            (json!({"error":"operation not found"}), 404),
            (json!({"error":"name in use","host":"worker"}), 409),
            (json!({"error":"outcome unconfirmed"}), 409),
            (json!({"error":"quota exceeded"}), 429),
        ] {
            assert_eq!(
                response_for(&Role::Manager, Err(body.clone()))
                    .status()
                    .as_u16(),
                code
            );
            assert_eq!(
                response_for(&Role::Runner, Err(body)).status().as_u16(),
                if matches!(code, 404 | 412) { 409 } else { code }
            );
        }
    }
    fn isolated_hub() -> Hub {
        Hub {
            hosts: vec![],
            sessions: Default::default(),
            state: Default::default(),
            credentials: Default::default(),
            pins: vec![],
            operator: vec![],
            sites: None,
            writer: None,
            preview_gate: Default::default(),
        }
    }

    #[test]
    fn services_require_a_manager_or_operator_and_a_readable_ledger() {
        let hub = isolated_hub();
        let roster = Roster::new();
        let status = |role, method, key| {
            services(&hub, &role, &roster, method, key)
                .status()
                .as_u16()
        };
        for role in [Role::Viewer, Role::Runner, Role::Member, Role::Submitter] {
            assert_eq!(status(role, "GET", false), 403);
        }
        for role in [Role::Manager, Role::Operator] {
            for method in ["POST", "DELETE", "HEAD"] {
                assert_eq!(status(role.clone(), method, false), 403);
            }
            assert_eq!(status(role.clone(), "GET", true), 400);
            assert_eq!(status(role, "GET", false), 503);
        }
    }

    #[test]
    fn sandboxes_are_only_for_a_dedicated_service_runner() {
        let hub = isolated_hub();
        let grant: Arc<pg::tasks::Grant> = Arc::new(
            serde_json::from_value(
                json!({"owner":"nick","agent":"codex","expires_at":4102444800_i64,
                "plan":{"project":"demo","runner":"runner","revision":"a".repeat(40),
                "sha256":"b".repeat(64),"steps":["test.sh"],"artifacts":[],
                "plan_sha256":"c".repeat(64)}}),
            )
            .unwrap(),
        );
        let account = |role, kind: &str, quota, grant: Option<Arc<pg::tasks::Grant>>| Account {
            role,
            kind: kind.into(),
            quota,
            grant,
        };
        let status = |a: &Account, method, key, body: Value| {
            sandboxes(&hub, "runner", a, method, key, &body)
                .status()
                .as_u16()
        };
        let runner = account(Role::Runner, "service", 1, None);
        assert!(runner.valid_for_roster() && runner.dedicated_runner());
        for other in [
            account(Role::Runner, "user", 1, None),
            account(Role::Runner, "service", 2, Some(grant)),
            account(Role::Runner, "service", 0, None),
            account(Role::Runner, "service", 9, None),
            account(Role::Viewer, "service", 0, None),
            account(Role::Member, "user", 0, None),
            account(Role::Submitter, "service", 0, None),
            account(Role::Manager, "user", 8, None),
            account(Role::Operator, "user", 0, None),
        ] {
            assert!(!other.dedicated_runner());
            assert_eq!(status(&other, "GET", false, json!({})), 403);
        }
        for method in ["POST", "DELETE", "PUT", "HEAD"] {
            assert_eq!(status(&runner, method, false, json!({})), 403);
        }
        assert_eq!(status(&runner, "GET", true, json!({})), 400);
        assert_eq!(status(&runner, "GET", false, json!({"actor":"other"})), 400);
        assert_eq!(status(&runner, "GET", false, json!(null)), 400);
        // Authorized, but the ledger is unreadable: fail closed, never empty.
        assert_eq!(status(&runner, "GET", false, json!({})), 503);
        let eight = account(Role::Runner, "service", 8, None);
        assert_eq!(status(&eight, "GET", false, json!({})), 503);
    }

    #[test]
    fn task_only_identities_never_reach_fleet_routes() {
        let hub = isolated_hub();
        for role in [Role::Member, Role::Submitter] {
            let kind = if role == Role::Member {
                "user"
            } else {
                "service"
            };
            let account = Account {
                role,
                kind: kind.into(),
                quota: 0,
                grant: None,
            };
            assert!(account.valid_for_roster());
            assert!(!account.role.fleet());
            for (method, path) in [
                ("GET", "/v1/overview"),
                ("GET", "/v1/events"),
                ("GET", "/v1/cells"),
                ("POST", "/v1/cells"),
                ("GET", "/v1/operations/11111111111111111111111111111111"),
                ("POST", "/v1/placements/preview"),
                ("POST", "/v1/hosts/worker/drain"),
            ] {
                assert_eq!(
                    route(&hub, "one", &account, method, path, None, json!({})).status(),
                    403
                );
            }
        }
    }

    #[test]
    fn preview_route_checks_identity_key_input_and_load_before_dispatch() {
        let hub = isolated_hub();
        let call = |role, key, body| {
            route(
                &hub,
                "runner",
                &Account {
                    role,
                    kind: "service".into(),
                    quota: 1,
                    grant: None,
                },
                "POST",
                "/v1/placements/preview",
                key,
                body,
            )
            .status()
            .as_u16()
        };
        let input = json!({"class":"nano","image":"ubuntu","ttl":300});
        for role in [Role::Viewer, Role::Manager, Role::Operator] {
            assert_eq!(call(role, Some("key"), input.clone()), 403);
        }
        for key in ["", "11111111111111111111111111111111"] {
            assert_eq!(call(Role::Runner, Some(key), input.clone()), 400);
        }
        let mut extra = input.clone();
        extra["host"] = json!("bad");
        assert_eq!(call(Role::Runner, None, extra), 400);
        let _held = hub.preview_gate.lock().unwrap();
        assert_eq!(call(Role::Runner, None, input), 503);
    }

    #[test]
    fn private_task_needs_immediate_amd64_launch_and_runner_limits() {
        let spec = Launch::parse(
            "job-123",
            &["--network", "private", "--class", "nano", "--ttl", "120"],
        )
        .unwrap();
        assert!(!runner_allowed(&spec));
        assert!(!private_task_run(false, None, &spec));
        assert!(!private_task_run(true, Some(&json!("arm64")), &spec));
        assert!(private_task_run(true, Some(&json!("amd64")), &spec));
        assert!(private_task_run(true, None, &spec));
        let mut large = spec;
        large.resources.vcpu = 2;
        assert!(!private_task_run(true, None, &large));
    }

    #[test]
    fn extended_task_requires_an_offline_immediate_amd64_run() {
        let mut spec = Launch::parse(
            "job-123",
            &["--network", "none", "--class", "micro", "--ttl", "7200"],
        )
        .unwrap();
        assert!(!runner_allowed(&spec));
        assert!(!extended_task_run(false, None, &spec));
        assert!(!extended_task_run(true, Some(&json!("arm64")), &spec));
        assert!(extended_task_run(true, Some(&json!("amd64")), &spec));
        for ttl in [3600, 3601, 7200, 7201] {
            spec.lease_seconds = ttl;
            assert_eq!(
                extended_task_run(true, None, &spec),
                matches!(ttl, 3601 | 7200)
            );
        }
        spec.lease_seconds = 7200;
        spec.resources.vcpu = 2;
        assert!(!extended_task_run(true, None, &spec));
        spec.resources.vcpu = 1;
        for net in ["private", "packages"] {
            spec.network = net.into();
            assert!(!extended_task_run(true, None, &spec));
            assert!(!private_task_run(true, None, &spec));
        }
    }

    #[test]
    fn preview_enforces_runner_bounds_before_placement() {
        for (class, ttl, network, allowed) in [
            ("nano", "15", "none", true),
            ("micro", "3600", "none", true),
            ("small", "300", "none", false),
            ("micro", "3601", "none", false),
            ("nano", "300", "private", false),
            ("micro", "15", "packages", false),
        ] {
            let launch = Launch::parse(
                "preview",
                &["--class", class, "--ttl", ttl, "--network", network],
            )
            .unwrap();
            assert_eq!(runner_allowed(&launch), allowed);
        }
    }

    #[test]
    fn permissions_are_explicit_for_every_mutation() {
        for (method, path, runner, manager, operator) in [
            ("POST", "cells", true, true, true),
            ("POST", "cells/id/start", true, true, true),
            ("POST", "cells/id/stop", true, true, true),
            ("DELETE", "cells/id", true, true, true),
            ("POST", "cells/id/exec", true, false, true),
            ("POST", "cells/id/put", true, false, true),
            ("POST", "cells/id/put-receipt", true, false, true),
            ("POST", "cells/id/get", true, false, true),
            ("GET", "cells/id/get", false, false, false),
            ("POST", "hosts/h/drain", false, true, true),
            ("POST", "hosts/h/resume", false, true, true),
            ("DELETE", "hosts/h", false, false, false),
            ("POST", "cells/id/clone", false, false, false),
            ("GET", "cells/id/stop", false, false, false),
        ] {
            let parts = path.split('/').collect::<Vec<_>>();
            for (role, allowed) in [
                (Role::Viewer, false),
                (Role::Submitter, false),
                (Role::Member, false),
                (Role::Runner, runner),
                (Role::Manager, manager),
                (Role::Operator, operator),
            ] {
                assert_eq!(
                    role.may_mutate(method, &parts),
                    allowed,
                    "{role:?} {method} {path}"
                );
            }
        }
    }
}
