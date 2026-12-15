//! Private HTTPS adapter. Roles come from pinned certificates, never headers.
//! No endpoint accepts arbitrary argv. Each connection serves a single request.
#[cfg(feature = "control-plane")]
mod agent_certs;
#[cfg(feature = "alerts")]
mod alerts;
#[cfg(feature = "budgets")]
mod budgets;
#[cfg(feature = "catalog")]
mod catalog;
mod connections;
#[cfg(feature = "containers")]
mod containers;
#[cfg(feature = "control-plane")]
mod control_plane;
#[cfg(feature = "net-plane")]
mod egress_sync;
#[cfg(feature = "events")]
mod events;
#[cfg(feature = "gpu-eval")]
mod gpu;
#[cfg(feature = "handoff")]
pub(crate) mod handoff;
#[cfg(feature = "control-plane")]
mod host_enroll;
#[cfg(feature = "pinned-roster")]
mod identities;
#[cfg(feature = "catalog")]
mod image_sync;
#[cfg(feature = "insights")]
mod insights;
mod internet;
#[cfg(feature = "lifecycle")]
pub(crate) mod lifecycle;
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
mod long_services;
#[cfg(feature = "member")]
pub(crate) mod member;
#[cfg(feature = "net-plane")]
mod net_plane;
#[cfg(feature = "policy")]
pub(crate) mod policy;
#[cfg(feature = "policy-engine")]
mod policy_engine;
#[cfg(feature = "previews")]
pub(crate) mod previews;
mod project_launch;
mod projects;
#[cfg(feature = "project-reader")]
mod readers;
#[cfg(feature = "renewal")]
pub(crate) mod renewal;
#[cfg(any(
    feature = "volumes",
    feature = "snapshots",
    feature = "secrets",
    feature = "schedules",
    feature = "renewal",
    feature = "handoff"
))]
mod reserved;
#[cfg(feature = "schedules")]
pub(crate) mod schedules;
#[cfg(any(feature = "project-reader", feature = "handoff"))]
mod scoped;
#[cfg(feature = "sdn")]
mod sdn;
#[cfg(feature = "secrets")]
pub(crate) mod secrets;
#[cfg(feature = "snapshots")]
pub(crate) mod snapshots;
#[cfg(feature = "storage-catalog")]
mod storage_catalog;
#[cfg(feature = "storage-catalog")]
mod storage_dataplane;
mod streams;
#[cfg(feature = "suspend")]
mod suspend;
mod tasks;
#[cfg(feature = "terminal")]
mod terminal;
mod transfer;
#[cfg(feature = "volumes")]
pub(crate) mod volumes;
use super::*;
use cells_controller::pg;
use cells_core::{
    compute::Launch,
    preview::{Assessment, Constraint, PolicyReason, Preview},
};
use http_body_util::{BodyExt, Full, Limited, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    Request, Response,
    body::{Bytes, Frame},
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
fn optional_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    role: Role,
    kind: String,
    quota: u16,
    #[serde(default, deserialize_with = "optional_string")]
    compute_owner: Option<String>,
    /// Optional, exactly one of "internet" or "project", only with an
    /// explicit compute_owner. Absent keeps the offline dedicated runner
    /// unchanged. The two approvals are distinct and never combine.
    #[serde(default, deserialize_with = "optional_string")]
    compute_network: Option<String>,
    #[serde(skip)]
    grant: Option<Arc<pg::tasks::Grant>>,
}
impl Account {
    fn valid_for_roster(&self) -> bool {
        matches!(self.kind.as_str(), "user" | "service")
            && self.compute_owner.as_deref().is_none_or(|owner| {
                self.role == Role::Runner
                    && self.kind == "service"
                    && cells_core::compute::label(owner)
                    && owner != "operator"
            })
            && self
                .compute_network
                .as_deref()
                .is_none_or(|n| approved_network(n) && self.compute_owner.is_some())
            && match self.role {
                Role::Member => self.kind == "user" && self.quota == 0,
                Role::Submitter => self.kind == "service" && self.quota == 0,
                Role::Viewer => self.quota == 0,
                Role::Runner => (1..=8).contains(&self.quota),
                Role::Manager => self.kind == "user" && (1..=8).contains(&self.quota),
                Role::Operator => false,
            }
    }

    fn member(&self) -> bool {
        self.role == Role::Member
            && self.kind == "user"
            && self.quota == 0
            && self.compute_owner.is_none()
            && self.compute_network.is_none()
            && self.grant.is_none()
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
/// The only roster values of `compute_network`. Exact, case-sensitive.
fn approved_network(n: &str) -> bool {
    n == internet::NETWORK || n == project_launch::NETWORK
}
fn validate_compute_owners(map: &Roster) -> io::Result<()> {
    for (name, acct) in map {
        let Some(owner) = acct.compute_owner.as_deref() else {
            if acct.compute_network.is_some() {
                return Err(fail("invalid compute_network"));
            }
            continue;
        };
        if !acct.dedicated_runner()
            || acct
                .compute_network
                .as_deref()
                .is_some_and(|n| !approved_network(n))
            || !cells_core::compute::label(owner)
            || owner == name
            || !map.get(owner).is_some_and(Account::member)
        {
            return Err(fail("invalid compute_owner"));
        }
    }
    Ok(())
}
struct Accounts {
    #[cfg(feature = "handoff")]
    handoff: Option<pg::handoff::Pair>,
    roster: Arc<Roster>,
    #[cfg(feature = "project-reader")]
    readers: BTreeMap<String, pg::readers::Binding>,
    #[cfg(feature = "pinned-roster")]
    initial: BTreeMap<String, Vec<u8>>,
    #[cfg(feature = "pinned-roster")]
    rotation: Option<Vec<u8>>,
}
#[cfg(feature = "pinned-roster")]
fn calendar(dir: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(dir.join("rotation.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

fn roster(hub: &Hub) -> io::Result<Accounts> {
    let dir = &hub.credentials;
    let bytes = fs::read(dir.join("accounts.json"))?;
    #[cfg(feature = "pinned-roster")]
    let mut map = identities::decode(&bytes)?;
    #[cfg(not(feature = "pinned-roster"))]
    let mut map: Roster = serde_json::from_slice(&bytes)?;
    if map.len() > 32 {
        return Err(fail("too many accounts"));
    }
    let mut seen = hub.pins.clone();
    seen.push(hub.operator.clone());
    #[cfg(feature = "pinned-roster")]
    let mut initial = hub
        .hosts
        .iter()
        .cloned()
        .zip(hub.pins.clone())
        .collect::<BTreeMap<_, _>>();
    #[cfg(feature = "pinned-roster")]
    if initial
        .insert("operator".into(), hub.operator.clone())
        .is_some()
    {
        return Err(fail("ambiguous credential name"));
    }
    for (name, acct) in &map {
        if !cells_core::compute::label(name) || name == "operator" || !acct.valid_for_roster() {
            return Err(fail("invalid account policy"));
        }
        let pin = fs::read(dir.join(format!("api-{name}.der")))?;
        if seen.contains(&pin) {
            return Err(fail("duplicate role pin"));
        }
        #[cfg(feature = "pinned-roster")]
        if initial.insert(format!("api-{name}"), pin.clone()).is_some() {
            return Err(fail("ambiguous credential name"));
        }
        seen.push(pin);
    }
    #[cfg(feature = "pinned-roster")]
    let rotation = calendar(dir)?;
    #[cfg(feature = "pinned-roster")]
    identities::validate_calendar(rotation.as_deref().unwrap_or(b"{}"), &initial)?;
    tasks::configure(&mut map)?;
    validate_compute_owners(&map)?;
    map.insert(
        "operator".into(),
        Account {
            role: Role::Operator,
            kind: "user".into(),
            quota: 0,
            compute_owner: None,
            compute_network: None,
            grant: None,
        },
    );
    #[cfg(feature = "project-reader")]
    let readers = readers::load(hub, &map, &initial, rotation.as_deref())?;
    #[cfg(feature = "handoff")]
    let handoff = handoff::load(hub, &map, &initial, rotation.as_deref())?;
    #[cfg(all(feature = "handoff", feature = "project-reader"))]
    if handoff
        .as_ref()
        .is_some_and(|p| readers.contains_key(&p.sender) || readers.contains_key(&p.recipient))
    {
        return Err(fail(
            "handoff credentials must be separate from project readers",
        ));
    }
    Ok(Accounts {
        #[cfg(feature = "project-reader")]
        readers,
        #[cfg(feature = "handoff")]
        handoff,
        roster: Arc::new(map),
        #[cfg(feature = "pinned-roster")]
        initial,
        #[cfg(feature = "pinned-roster")]
        rotation,
    })
}
fn authenticate(hub: &Hub, accounts: &Accounts, cert: &[u8]) -> io::Result<String> {
    let pins = link::PinSet::load(&hub.credentials)?;
    // Scheduled activation still uses the current time. Replacing an
    // identity or its calendar requires revalidating the account roster.
    #[cfg(feature = "pinned-roster")]
    if calendar(&hub.credentials)? != accounts.rotation {
        return Err(fail("credential calendar changed"));
    }
    for name in accounts.roster.keys() {
        let key = if name == "operator" {
            "operator".to_string()
        } else {
            format!("api-{name}")
        };
        let der = fs::read(hub.credentials.join(format!("{key}.der")))?;
        #[cfg(feature = "pinned-roster")]
        if accounts.initial.get(&key) != Some(&der) {
            return Err(fail("credential pin changed"));
        }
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
                Some("quota exceeded" | "launches paused") => 429,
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
const RUNNER_MAX_TTL_SECONDS: u32 = 3600;

fn runner_policy_refusal(spec: &Launch) -> Option<(PolicyReason, String)> {
    if !runner_size(spec) {
        return Some((
            PolicyReason::ClassNotAllowed,
            format!(
                "Requested size ({} vCPU, {} MiB RAM, {} GiB disk) is not allowed by runner policy (max 1 vCPU, 1024 MiB RAM, 4 GiB disk; use nano or micro).",
                spec.resources.vcpu, spec.resources.memory_mib, spec.resources.scratch_gib
            ),
        ));
    }
    if spec.lease_seconds > RUNNER_MAX_TTL_SECONDS {
        return Some((
            PolicyReason::TtlExceedsLimit,
            format!(
                "Requested TTL {}s exceeds runner max TTL of {}s. Reduce ttl to {} seconds or less.",
                spec.lease_seconds, RUNNER_MAX_TTL_SECONDS, RUNNER_MAX_TTL_SECONDS
            ),
        ));
    }
    if spec.network != "none" {
        return Some((
            PolicyReason::NetworkNotApproved,
            format!(
                "Network mode '{}' is not approved for this runner policy (allowed: 'none').",
                spec.network
            ),
        ));
    }
    None
}
fn runner_allowed(spec: &Launch) -> bool {
    runner_policy_refusal(spec).is_none()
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
    assess(hub, actor, account, request, |router, spec| {
        router.preview(spec, hub.sites.as_ref())
    })
}

// An explicit architecture is only available to a dedicated compute runner.
// The ordinary preview contract remains unchanged, including its AMD64 default.
#[cfg(feature = "templates")]
fn template_preview(
    hub: &Hub,
    actor: &str,
    account: &Account,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    use cells_core::preview::{Class, Image};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Qualified<'a> {
        arch: &'a str,
        class: &'a str,
        image: &'a str,
        ttl: u32,
    }
    if !account.dedicated_runner() {
        return denied();
    }
    if key.is_some() || bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return bad();
    }
    // Parse the original object to reject duplicate keys before selecting a site.
    let Ok(q) = serde_json::from_slice::<Qualified<'_>>(bytes) else {
        return bad();
    };
    if !matches!(q.arch, "amd64" | "arm64") {
        return bad();
    }
    let class = match q.class {
        "nano" => Class::Nano,
        "micro" => Class::Micro,
        _ => return bad(),
    };
    let image = match q.image {
        "ubuntu" => Image::Ubuntu,
        "busybox" => Image::Busybox,
        _ => return bad(),
    };
    let request = Preview {
        class,
        image,
        ttl: q.ttl,
    };
    assess(hub, actor, account, request, |router, spec| {
        router.preview_arch(spec, hub.sites.as_ref(), q.arch)
    })
}

fn assess(
    hub: &Hub,
    actor: &str,
    account: &Account,
    request: Preview,
    placement: impl FnOnce(&Router<'_>, &Launch) -> Assessment,
) -> Answer {
    let Ok(spec) = request.launch() else {
        return bad();
    };
    if let Some((policy_reason, detail)) = runner_policy_refusal(&spec) {
        return reply(
            200,
            json!(Assessment::blocked_policy(
                Constraint::RunnerPolicy,
                policy_reason,
                detail,
            )),
        );
    }
    // Bound the fanout independently of the listener's normal request budget.
    let Ok(_slot) = hub.preview_gate.try_lock() else {
        return error(503, "preview busy");
    };
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };
    let result = match writer.preview_admission(actor, account.quota, &spec) {
        Err(_) => return error(503, "quota unavailable"),
        Ok((cap, _)) if cap.paused => Assessment::blocked_policy(
            Constraint::RunnerPolicy,
            PolicyReason::RunnerPaused,
            "Runner launches are currently paused by policy. Wait for an operator to resume this runner.",
        ),
        Ok((cap, fits)) if !fits || cap.used >= i64::from(cap.quota) => {
            let detail = if cap.used >= i64::from(cap.quota) {
                format!(
                    "Runner active Cell quota is exhausted ({}/{} active Cells). Delete an existing Cell before launching another.",
                    cap.used, cap.quota
                )
            } else {
                "Runner or team resource quota is exhausted for this request. Reduce requested resources or delete an existing Cell."
                    .into()
            };
            Assessment::blocked_policy(
                Constraint::QuotaExceeded,
                PolicyReason::QuotaExhausted,
                detail,
            )
        }
        Ok(_) => {
            let vm_hosts = hub.microvm_hosts();
            placement(
                &Router {
                    dir: &hub.state,
                    hosts: &vm_hosts,
                    // Inspections are advisory. Never queue a preview for a full lifecycle timeout.
                    send: &|alias, cmd| hub.dispatch(alias, cmd, true),
                    legacy: None,
                },
                &spec,
            )
        }
    };
    reply(200, json!(result))
}

/// Decide a launch before any intent is recorded or worker is called.
#[allow(clippy::too_many_arguments)]
fn authorize_launch(
    hub: &Hub,
    account: &Account,
    admin: bool,
    key: &str,
    name: &str,
    start: bool,
    obj: &serde_json::Map<String, Value>,
    spec: &Launch,
) -> Result<(), Answer> {
    if spec.network == internet::NETWORK {
        // Never a task, project or manager launch. The operator keeps root authority.
        if !admin && !internet::launch_allowed(account, key, name, start, obj, spec) {
            return Err(denied());
        }
    } else if spec.network == project_launch::NETWORK {
        // A separate approval with the same shape. Internet approval never applies.
        if !admin && !project_launch::launch_allowed(account, key, name, start, obj, spec) {
            return Err(denied());
        }
    } else if account.role == Role::Runner && !runner_allowed(spec) {
        let (Some(g), Some(writer)) = (&account.grant, &hub.writer) else {
            return Err(denied());
        };
        let authorized = if private_task_run(start, obj.get("arch"), spec) {
            writer.private_launch(g, key, spec)
        } else if extended_task_run(start, obj.get("arch"), spec) {
            writer.extended_launch(g, key, spec)
        } else {
            return Err(denied());
        };
        match authorized {
            Ok(true) => (),
            Ok(false) => return Err(denied()),
            Err(_) => return Err(failed()),
        }
    }
    Ok(())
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
        #[cfg(feature = "policy")]
        if account.dedicated_runner() && account.compute_owner.is_some() {
            let Some(limit) = hub
                .writer
                .as_ref()
                .and_then(|w| w.runner_admission(actor, account.quota).ok())
            else {
                return failed();
            };
            let mut effective = account.clone();
            effective.quota = limit.quota;
            return tasks::identity(&effective, actor);
        }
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
        if let Err(answer) = authorize_launch(hub, account, admin, key, name, start, obj, &spec) {
            return answer;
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
            let approval = if admin {
                pg::Approval::OPERATOR
            } else {
                account.approval()
            };
            return match writer.transfer(actor, key, &args, approval, |host, cmd| {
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
        // A start or exec can resume use of an internet or network project
        // guest. Check its recorded launch network together with ownership in
        // one ledger read.
        let guarded = matches!((method, rest), ("POST", ["start" | "exec"]));
        let authorized_host = if !admin && (!fleet || guarded) {
            match pg::access_target(&dir, actor, id) {
                Ok((a, Some(host)))
                    if project_launch::permits(fleet, account.approval(), guarded, a) =>
                {
                    Some(host)
                }
                Ok(_) => return denied(),
                Err(_) => return failed(),
            }
        } else {
            None
        };
        let call =
            |args: &[&str]| hub.execute_bound(args, None, principal, authorized_host.as_deref());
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

    /// An explicitly member-linked dedicated runner approved for internet.
    /// Repeats every roster condition so a later change cannot widen it.
    fn internet_runner(&self) -> bool {
        self.compute_network.as_deref() == Some(internet::NETWORK)
            && self
                .compute_owner
                .as_deref()
                .is_some_and(|o| cells_core::compute::label(o) && o != "operator")
            && self.dedicated_runner()
    }

    /// An explicitly member-linked dedicated runner approved for a network
    /// project. Exclusive with internet_runner: the roster holds one string.
    fn project_runner(&self) -> bool {
        self.compute_network.as_deref() == Some(project_launch::NETWORK)
            && self
                .compute_owner
                .as_deref()
                .is_some_and(|o| cells_core::compute::label(o) && o != "operator")
            && self.dedicated_runner()
    }

    /// Current roster approvals, read from the account, never from a request.
    fn approval(&self) -> pg::Approval {
        pg::Approval {
            internet: self.internet_runner(),
            project: self.project_runner(),
        }
    }

    /// The approved network to advertise, exactly as the roster states it.
    fn approved_network(&self) -> Option<&'static str> {
        match self.approval() {
            pg::Approval {
                internet: true,
                project: false,
            } => Some(internet::NETWORK),
            pg::Approval {
                internet: false,
                project: true,
            } => Some(project_launch::NETWORK),
            _ => None,
        }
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
        #[allow(unused_mut)]
        Ok(mut listing) => {
            #[cfg(feature = "containers")]
            {
                let Ok(extra) = writer.container_sandboxes(actor) else {
                    return failed();
                };
                if let Some(arr) = listing.get_mut("cells").and_then(Value::as_array_mut) {
                    arr.extend(extra);
                }
            }
            reply(200, listing)
        }
        Err(_) => failed(),
    }
}

fn workspace_agents(actor: &str, roster: &Roster) -> Result<Vec<pg::WorkspaceAgent>, ()> {
    if !cells_core::compute::label(actor)
        || actor == "operator"
        || !roster.get(actor).is_some_and(Account::member)
    {
        return Err(());
    }
    let mut agents = Vec::new();
    for (name, acct) in roster {
        let Some(owner) = acct.compute_owner.as_deref() else {
            continue;
        };
        if owner != actor {
            continue;
        }
        if !cells_core::compute::label(name) || name == "operator" || !acct.dedicated_runner() {
            return Err(());
        }
        agents.push(pg::WorkspaceAgent {
            name: name.clone(),
            quota: acct.quota,
        });
    }
    if agents.len() > pg::WORKSPACE_AGENT_LIMIT {
        return Err(());
    }
    Ok(agents)
}

// The authenticated member's explicitly owned dedicated service runners and
// their recorded sandbox assignments from one read-only ledger snapshot.
fn workspace(
    hub: &Hub,
    actor: &str,
    account: &Account,
    roster: &Roster,
    route: (&str, &str),
    key: bool,
    body: &Value,
) -> Answer {
    if route.0 != "GET" || !account.member() {
        return denied();
    }
    if key || *body != json!({}) {
        return bad();
    }
    let Ok(agents) = workspace_agents(actor, roster) else {
        return failed();
    };
    let Some(writer) = &hub.writer else {
        return failed();
    };
    if route.1 == streams::WORKSPACE_PATH {
        return match streams::workspace(hub, writer, actor, &agents, roster) {
            Ok(value) => reply(200, value),
            Err(_) => failed(),
        };
    }
    let result = if route.1 == observations::PATH {
        observations::read(hub, writer, actor, &agents)
    } else {
        writer.workspace(actor, &agents)
    };
    match result {
        Ok(listing) => reply(200, listing),
        Err(_) => failed(),
    }
}

async fn handle<B>(
    hub: Arc<Hub>,
    actor: String,
    roster: Arc<Roster>,
    request: Request<B>,
) -> Result<Answer, Infallible>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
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
        #[cfg(feature = "containers")]
        if head.method == "POST"
            && head.uri.path() == "/v1/placements/preview"
            && let Some(ans) = containers::preview(&hub, &actor, &account, key, &bytes, &obj)
        {
            return ans;
        }
        #[cfg(feature = "containers")]
        if head.method == "POST"
            && head.uri.path() == "/v1/cells"
            && let Some(ans) = containers::launch(&hub, &actor, &account, key, &bytes, &obj)
        {
            return ans;
        }
        #[cfg(feature = "containers")]
        if let Some(ans) = containers::cell_route(
            &hub,
            &actor,
            &account,
            head.method.as_str(),
            head.uri.path(),
            key,
            &bytes,
            &obj,
        ) {
            return ans;
        }
        #[cfg(feature = "alerts")]
        if alerts::route(head.uri.path()) {
            return alerts::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "control-plane")]
        if control_plane::route(head.uri.path()) {
            return control_plane::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "control-plane")]
        if host_enroll::route(head.uri.path()) {
            return host_enroll::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "catalog")]
        if catalog::route(head.uri.path()) {
            return catalog::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "sdn")]
        if sdn::route(head.uri.path()) {
            return sdn::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "net-plane")]
        if net_plane::route(head.uri.path()) {
            return net_plane::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "storage-catalog")]
        if storage_catalog::route(head.uri.path()) {
            return storage_catalog::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "long-services")]
        if long_services::route(head.uri.path()) {
            return long_services::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "gpu-eval")]
        if gpu::route(head.uri.path()) {
            return gpu::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "policy-engine")]
        if policy_engine::route(head.uri.path()) {
            return policy_engine::serve(
                &hub,
                &actor,
                &roster,
                head.method.as_str(),
                head.uri.path(),
                key,
                &bytes,
            );
        }
        #[cfg(feature = "schedules")]
        if schedules::route(head.uri.path()) {
            return schedules::serve(&hub, &actor, &roster, &head, &bytes, key);
        }
        #[cfg(feature = "renewal")]
        if renewal::route(head.uri.path()) {
            return renewal::serve(&hub, &actor, &roster, &head, &bytes, key);
        }
        #[cfg(feature = "suspend")]
        if let Some(route) = suspend::Route::parse(head.uri.path()) {
            return route.serve(&hub, &actor, &roster, &head, key, &bytes);
        }
        #[cfg(feature = "events")]
        if head.uri.path().starts_with(events::PREFIX) {
            return events::serve(&hub, &actor, &roster, &head, &bytes);
        }
        #[cfg(feature = "templates")]
        if head.method == "POST"
            && head.uri.path() == "/v1/placements/preview"
            && obj.get("arch").is_some()
        {
            return template_preview(&hub, &actor, &account, key, &bytes);
        }
        #[cfg(feature = "secrets")]
        if let Some(route) = secrets::Route::parse(head.uri.path()) {
            return route.serve(&hub, &actor, &roster, head.method.as_str(), key, &bytes);
        }
        #[cfg(feature = "snapshots")]
        if let Some(route) = snapshots::Route::parse(head.uri.path()) {
            return route.serve(&hub, &actor, &roster, head.method.as_str(), key, &bytes);
        }
        #[cfg(feature = "volumes")]
        if let Some(route) = volumes::Route::parse(head.uri.path()) {
            return route.serve(&hub, &actor, &roster, head.method.as_str(), key, &bytes);
        }
        #[cfg(feature = "policy")]
        if head.uri.path() == policy::PATH {
            return policy::serve(&hub, &actor, &roster, head.method.as_str(), key, &bytes);
        }
        #[cfg(feature = "lifecycle")]
        if let Some(route) = lifecycle::Route::parse(head.uri.path()) {
            return route.serve(&hub, &actor, &roster, head.method.as_str(), key, &bytes);
        }
        #[cfg(feature = "member")]
        if let Some(route) = member::Route::parse(head.uri.path()) {
            return route.serve(&hub, &actor, &roster, head.method.as_str(), key, &bytes);
        }
        #[cfg(feature = "previews")]
        if let Some(route) = previews::Route::parse(head.uri.path()) {
            return route.serve(&hub, &actor, &roster, head.method.as_str(), key, &bytes);
        }
        #[cfg(feature = "terminal")]
        if let Some(id) = terminal::target(head.uri.path()) {
            return terminal::serve(
                &hub,
                &actor,
                &account,
                id,
                head.method.as_str(),
                key,
                &bytes,
            );
        }
        if head.uri.path() == "/v1/services" {
            return services(
                &hub,
                &account.role,
                &roster,
                head.method.as_str(),
                key.is_some(),
            );
        }
        #[cfg(feature = "insights")]
        if let Some(id) = head.uri.path().strip_prefix(insights::PREFIX) {
            return insights::serve(&hub, &actor, &roster, head.method.as_str(), id, key);
        }
        if head.uri.path() == streams::PATH {
            return streams::serve(&hub, &actor, &account, head.method.as_str(), key, &bytes);
        }
        if head.uri.path() == connections::PATH {
            return connections::serve(&hub, &actor, &account, head.method.as_str(), key, &bytes);
        }
        if head.uri.path() == projects::PATH {
            // Decode from bytes, not the generic JSON map, to reject duplicate keys.
            return projects::serve(&hub, &actor, &account, head.method.as_str(), key, &bytes);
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
        if matches!(
            head.uri.path(),
            "/v1/workspace" | observations::PATH | streams::WORKSPACE_PATH
        ) {
            return workspace(
                &hub,
                &actor,
                &account,
                &roster,
                (head.method.as_str(), head.uri.path()),
                key.is_some(),
                &obj,
            );
        }
        #[cfg(feature = "containers")]
        let mut obj = obj;
        #[cfg(feature = "containers")]
        if head.method == "POST"
            && matches!(head.uri.path(), "/v1/placements/preview" | "/v1/cells")
            && obj.get("isolation").and_then(Value::as_str) == Some("microvm")
            && let Some(map) = obj.as_object_mut()
        {
            map.remove("isolation");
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
    let identities = Arc::new(roster(&hub)?);
    #[cfg(feature = "policy")]
    hub.policy
        .validate(&identities.roster, hub.writer.as_ref())?;
    #[cfg(feature = "snapshots")]
    snapshots::validate(&hub, &identities.roster)?;
    #[cfg(feature = "secrets")]
    secrets::validate(&hub, &identities.roster)?;
    #[cfg(feature = "volumes")]
    volumes::validate(&hub, &identities.roster)?;
    #[cfg(feature = "budgets")]
    {
        let writer = hub
            .writer
            .as_ref()
            .ok_or_else(|| fail("team budgets require PostgreSQL"))?;
        let teams = budgets::load(&hub.state, &identities.roster, &writer.budget_ledger()?)?;
        writer.configure_budgets(teams.as_deref())?;
    }
    #[cfg(feature = "events")]
    events::configure(&hub, &identities)?;
    #[cfg(feature = "schedules")]
    schedules::configure(&hub, &identities)?;
    #[cfg(feature = "renewal")]
    renewal::configure(&hub, &identities)?;
    #[cfg(feature = "containers")]
    containers::configure(&hub, &identities)?;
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
    #[cfg(feature = "schedules")]
    schedules::run(&hub)?;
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
                #[cfg(not(any(feature = "project-reader", feature = "handoff")))]
                let map = identities.roster.clone();
                #[cfg(any(feature = "project-reader", feature = "handoff"))]
                let map = identities.clone();
                let auth_map = identities.clone();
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
                    #[cfg(any(feature = "project-reader", feature = "handoff"))]
                    let auth_result = tokio::task::spawn_blocking(move || {
                        scoped::authenticate(&auth_hub, &auth_map, cert.as_ref())
                    })
                    .await;
                    #[cfg(not(any(feature = "project-reader", feature = "handoff")))]
                    let auth_result = tokio::task::spawn_blocking(move || {
                        match authenticate(&auth_hub, &auth_map, cert.as_ref()) {
                            Ok(actor) => Ok((actor, auth_map.roster.clone())),
                            Err(e) => {
                                #[cfg(feature = "control-plane")]
                                if let Some((agent_id, account)) =
                                    agent_certs::authenticate_dynamic_agent(
                                        &auth_hub,
                                        &auth_map.roster,
                                        cert.as_ref(),
                                    )
                                {
                                    let mut dynamic_roster = (*auth_map.roster).clone();
                                    dynamic_roster.insert(agent_id.clone(), account);
                                    return Ok((agent_id, Arc::new(dynamic_roster)));
                                }
                                Err(e)
                            }
                        }
                    })
                    .await;
                    let Ok(Ok(authenticated)) = auth_result else {
                        return;
                    };
                    #[cfg(any(feature = "project-reader", feature = "handoff"))]
                    let service = service_fn(move |req| {
                        scoped::serve(hub.clone(), authenticated.clone(), map.clone(), req)
                    });
                    #[cfg(not(any(feature = "project-reader", feature = "handoff")))]
                    let service = {
                        let (actor, effective_roster) = authenticated;
                        let _ = map;
                        service_fn(move |req| {
                            handle(hub.clone(), actor.clone(), effective_roster.clone(), req)
                        })
                    };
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
pub(crate) mod tests {
    use super::*;

    #[test]
    fn manager_is_a_named_human_with_a_bounded_quota() {
        let valid = |role, kind: &str, quota| {
            Account {
                role,
                kind: kind.into(),
                quota,
                compute_owner: None,
                compute_network: None,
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
    pub(crate) fn isolated_hub() -> Hub {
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
            #[cfg(feature = "previews")]
            app_previews: Default::default(),
            #[cfg(feature = "member")]
            member_access: Default::default(),
            #[cfg(feature = "lifecycle")]
            lifecycle: Default::default(),
            #[cfg(feature = "policy")]
            policy: Default::default(),
            #[cfg(feature = "snapshots")]
            snapshot: None,
            #[cfg(feature = "secrets")]
            secret: None,
            #[cfg(feature = "schedules")]
            schedule: Default::default(),
            #[cfg(feature = "renewal")]
            renewal: Default::default(),
            #[cfg(feature = "volumes")]
            volume: None,
            #[cfg(feature = "containers")]
            container: Default::default(),
            #[cfg(feature = "long-services")]
            reconciler: Default::default(),
            #[cfg(feature = "long-services")]
            ingress_gateway: Default::default(),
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
            compute_owner: None,
            compute_network: None,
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
                compute_owner: None,
                compute_network: None,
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
                    compute_owner: None,
                    compute_network: None,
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
        let mut qualified = input.clone();
        qualified["arch"] = json!("arm64");
        // Only the opt-in parser can accept this field.
        assert_eq!(call(Role::Runner, None, qualified), 400);
        let _held = hub.preview_gate.lock().unwrap();
        assert_eq!(call(Role::Runner, None, input), 503);
    }

    #[test]
    #[cfg(feature = "templates")]
    fn qualified_preview_requires_exact_shape_and_dedicated_runner() {
        let hub = isolated_hub();
        let mut service = Account {
            role: Role::Runner,
            kind: "service".into(),
            quota: 1,
            compute_owner: None,
            compute_network: None,
            grant: None,
        };
        let check = |who: &Account, key: Option<&str>, body: &str| {
            template_preview(&hub, "compute-one", who, key, body.as_bytes())
                .status()
                .as_u16()
        };
        let normal = r#"{"class":"nano","image":"ubuntu","ttl":300,"arch":"arm64"}"#;
        let _busy = hub.preview_gate.lock().unwrap();
        for arch in ["amd64", "arm64"] {
            assert_eq!(check(&service, None, &normal.replace("arm64", arch)), 503);
        }
        for wrong in [
            normal.replace("arm64", "any"),
            normal.replace("nano", "small"),
            normal.replace("ubuntu", "custom"),
            normal.replace("300", "14"),
            normal.replace("300", "300.0"),
            normal.replace("300", "300,\"host\":\"worker\""),
            normal.replace("300", "300,\"network\":\"none\""),
            normal.replace("300", "300,\"arch\":\"amd64\""),
            normal.replace("\"arm64\"", "null"),
            r#"["arm64","nano","ubuntu",300]"#.into(),
        ] {
            assert_eq!(check(&service, None, &wrong), 400);
        }
        assert_eq!(check(&service, Some("unexpected"), normal), 400);
        service.quota = 0;
        assert_eq!(check(&service, None, normal), 403);
        service.quota = 1;
        for role in [
            Role::Manager,
            Role::Operator,
            Role::Viewer,
            Role::Member,
            Role::Submitter,
        ] {
            service.role = role;
            assert_eq!(check(&service, None, normal), 403);
        }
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

    #[tokio::test]
    async fn preview_returns_specific_policy_reason_and_detail() {
        let ttl_launch = Launch::parse("preview", &["--class", "micro", "--ttl", "7200"]).unwrap();
        let (reason, detail) = runner_policy_refusal(&ttl_launch).unwrap();
        assert_eq!(reason, PolicyReason::TtlExceedsLimit);
        assert!(detail.contains("7200") && detail.contains("3600"));

        let class_launch = Launch::parse("preview", &["--class", "small", "--ttl", "300"]).unwrap();
        let (reason, detail) = runner_policy_refusal(&class_launch).unwrap();
        assert_eq!(reason, PolicyReason::ClassNotAllowed);
        assert!(detail.contains("nano or micro"));

        let net_launch = Launch::parse(
            "preview",
            &[
                "--class",
                "nano",
                "--image",
                "ubuntu",
                "--ttl",
                "300",
                "--network",
                "internet",
            ],
        )
        .unwrap();
        let (reason, detail) = runner_policy_refusal(&net_launch).unwrap();
        assert_eq!(reason, PolicyReason::NetworkNotApproved);
        assert!(detail.contains("internet"));

        let hub = isolated_hub();
        let runner = Account {
            role: Role::Runner,
            kind: "service".into(),
            quota: 1,
            compute_owner: None,
            compute_network: None,
            grant: None,
        };
        let call = |body: Value| {
            route(
                &hub,
                "runner",
                &runner,
                "POST",
                "/v1/placements/preview",
                None,
                body,
            )
        };
        let ttl_resp = call(json!({"class": "nano", "image": "ubuntu", "ttl": 7200}));
        assert_eq!(ttl_resp.status(), 200);
        let ttl_bytes = ttl_resp.into_body().collect().await.unwrap().to_bytes();
        let ttl_json: Value = serde_json::from_slice(&ttl_bytes).unwrap();
        assert_eq!(ttl_json["decision"], "blocked");
        assert_eq!(ttl_json["reasons"], json!(["runner_policy"]));
        assert_eq!(ttl_json["policy_reason"], "ttl_exceeds_limit");
        assert!(
            ttl_json["detail"]
                .as_str()
                .is_some_and(|d| d.contains("3600"))
        );

        let class_resp = call(json!({"class": "large", "image": "ubuntu", "ttl": 300}));
        assert_eq!(class_resp.status(), 200);
        let class_bytes = class_resp.into_body().collect().await.unwrap().to_bytes();
        let class_json: Value = serde_json::from_slice(&class_bytes).unwrap();
        assert_eq!(class_json["decision"], "blocked");
        assert_eq!(class_json["reasons"], json!(["runner_policy"]));
        assert_eq!(class_json["policy_reason"], "class_not_allowed");
        assert!(class_json["detail"].is_string());

        #[cfg(feature = "containers")]
        {
            let body =
                json!({"isolation": "container", "class": "nano", "image": "ubuntu", "ttl": 300});
            let bytes = serde_json::to_vec(&body).unwrap();
            let iso_resp =
                containers::preview(&hub, "runner", &runner, None, &bytes, &body).unwrap();
            assert_eq!(iso_resp.status(), 200);
            let iso_bytes = iso_resp.into_body().collect().await.unwrap().to_bytes();
            let iso_json: Value = serde_json::from_slice(&iso_bytes).unwrap();
            assert_eq!(iso_json["decision"], "blocked");
            assert_eq!(iso_json["reasons"], json!(["runner_policy"]));
            assert_eq!(iso_json["policy_reason"], "isolation_not_allowed");
            assert!(iso_json["detail"].is_string());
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

    #[test]
    fn compute_owner_requires_a_dedicated_service_runner_and_existing_member() {
        // Old configs without compute_owner still deserialize and validate cleanly.
        let legacy: Roster = serde_json::from_value(json!({
            "alice": {"role":"member","kind":"user","quota":0},
            "agent-a": {"role":"runner","kind":"service","quota":2},
            "mgr": {"role":"manager","kind":"user","quota":4}
        }))
        .unwrap();
        assert!(legacy.values().all(Account::valid_for_roster));
        assert!(validate_compute_owners(&legacy).is_ok());

        // Valid explicit mapping: dedicated service runners pointing to existing members.
        let mut valid: Roster = serde_json::from_value(json!({
            "alice": {"role":"member","kind":"user","quota":0},
            "bob": {"role":"member","kind":"user","quota":0},
            "agent-b": {"role":"runner","kind":"service","quota":4,"compute_owner":"alice"},
            "agent-a": {"role":"runner","kind":"service","quota":1,"compute_owner":"alice"},
            "bob-agent": {"role":"runner","kind":"service","quota":8,"compute_owner":"bob"},
            "unmapped": {"role":"runner","kind":"service","quota":2},
            "task-runner": {"role":"runner","kind":"service","quota":1},
            "mgr": {"role":"manager","kind":"user","quota":2}
        }))
        .unwrap();
        assert!(valid.values().all(Account::valid_for_roster));
        assert!(validate_compute_owners(&valid).is_ok());

        // Never infer ownership from task grants or unmapped dedicated runners.
        let grant: Arc<pg::tasks::Grant> = Arc::new(
            serde_json::from_value(json!({
                "owner":"alice","agent":"sub","expires_at":4102444800_i64,
                "plan":{"project":"demo","runner":"task-runner","revision":"a".repeat(40),
                "sha256":"b".repeat(64),"steps":["test.sh"],"artifacts":["report.txt"],
                "plan_sha256":"c".repeat(64)}
            }))
            .unwrap(),
        );
        valid.get_mut("task-runner").unwrap().grant = Some(grant.clone());
        assert!(validate_compute_owners(&valid).is_ok());
        assert_eq!(
            workspace_agents("alice", &valid).unwrap(),
            vec![
                pg::WorkspaceAgent {
                    name: "agent-a".into(),
                    quota: 1,
                },
                pg::WorkspaceAgent {
                    name: "agent-b".into(),
                    quota: 4,
                },
            ]
        );
        assert_eq!(
            workspace_agents("bob", &valid).unwrap(),
            vec![pg::WorkspaceAgent {
                name: "bob-agent".into(),
                quota: 8,
            }]
        );

        // Once tasks::configure attaches a grant, a runner with compute_owner is rejected.
        let mut granted_owner = valid.clone();
        granted_owner.get_mut("agent-a").unwrap().grant = Some(grant);
        assert!(validate_compute_owners(&granted_owner).is_err());
        assert!(workspace_agents("alice", &granted_owner).is_err());

        // Malformed JSON types for compute_owner fail deserialization.
        for bad_json in [
            json!({"r":{"role":"runner","kind":"service","quota":1,"compute_owner":null}}),
            json!({"r":{"role":"runner","kind":"service","quota":1,"compute_owner":42}}),
            json!({"r":{"role":"runner","kind":"service","quota":1,"compute_owner":["alice"]}}),
            json!({"r":{"role":"runner","kind":"service","quota":1,"extra":true}}),
        ] {
            assert!(serde_json::from_value::<Roster>(bad_json).is_err());
        }

        // Malformed targets or non-dedicated accounts fail validation.
        for bad_roster in [
            // Missing target member
            json!({"r":{"role":"runner","kind":"service","quota":1,"compute_owner":"ghost"}}),
            // Empty or invalid label
            json!({"alice":{"role":"member","kind":"user","quota":0},
                   "r":{"role":"runner","kind":"service","quota":1,"compute_owner":""}}),
            json!({"alice":{"role":"member","kind":"user","quota":0},
                   "r":{"role":"runner","kind":"service","quota":1,"compute_owner":"BAD"}}),
            // Points to operator
            json!({"r":{"role":"runner","kind":"service","quota":1,"compute_owner":"operator"}}),
            // Points to non-member roles
            json!({"mgr":{"role":"manager","kind":"user","quota":2},
                   "r":{"role":"runner","kind":"service","quota":1,"compute_owner":"mgr"}}),
            json!({"v":{"role":"viewer","kind":"service","quota":0},
                   "r":{"role":"runner","kind":"service","quota":1,"compute_owner":"v"}}),
            json!({"s":{"role":"submitter","kind":"service","quota":0},
                   "r":{"role":"runner","kind":"service","quota":1,"compute_owner":"s"}}),
            json!({"r2":{"role":"runner","kind":"service","quota":1},
                   "r":{"role":"runner","kind":"service","quota":1,"compute_owner":"r2"}}),
            // Set on non-dedicated-service-runner accounts
            json!({"alice":{"role":"member","kind":"user","quota":0},
                   "r":{"role":"runner","kind":"user","quota":1,"compute_owner":"alice"}}),
            json!({"alice":{"role":"member","kind":"user","quota":0},
                   "r":{"role":"runner","kind":"service","quota":0,"compute_owner":"alice"}}),
            json!({"alice":{"role":"member","kind":"user","quota":0},
                   "r":{"role":"runner","kind":"service","quota":9,"compute_owner":"alice"}}),
            json!({"alice":{"role":"member","kind":"user","quota":0},
                   "m":{"role":"member","kind":"user","quota":0,"compute_owner":"alice"}}),
            json!({"alice":{"role":"member","kind":"user","quota":0},
                   "s":{"role":"submitter","kind":"service","quota":0,"compute_owner":"alice"}}),
            json!({"alice":{"role":"member","kind":"user","quota":0},
                   "v":{"role":"viewer","kind":"service","quota":0,"compute_owner":"alice"}}),
            json!({"alice":{"role":"member","kind":"user","quota":0},
                   "mgr":{"role":"manager","kind":"user","quota":2,"compute_owner":"alice"}}),
        ] {
            let map: Roster = serde_json::from_value(bad_roster.clone()).unwrap();
            let ok = map.values().all(Account::valid_for_roster)
                && validate_compute_owners(&map).is_ok();
            assert!(!ok, "expected rejection for {bad_roster}");
        }
    }

    #[tokio::test]
    async fn workspace_is_read_only_and_scoped_to_member_identity() {
        let hub = Arc::new(isolated_hub());
        let grant: Arc<pg::tasks::Grant> = Arc::new(
            serde_json::from_value(json!({
                "owner":"alice","agent":"sub","expires_at":4102444800_i64,
                "plan":{"project":"demo","runner":"task-runner","revision":"a".repeat(40),
                "sha256":"b".repeat(64),"steps":["test.sh"],"artifacts":["report.txt"],
                "plan_sha256":"c".repeat(64)}
            }))
            .unwrap(),
        );
        let acct = |role, kind: &str, quota, compute_owner: Option<&str>, grant| Account {
            role,
            kind: kind.into(),
            quota,
            compute_owner: compute_owner.map(str::to_owned),
            compute_network: None,
            grant,
        };
        let mut map = Roster::new();
        map.insert("alice".into(), acct(Role::Member, "user", 0, None, None));
        map.insert("bob".into(), acct(Role::Member, "user", 0, None, None));
        map.insert(
            "runner".into(),
            acct(Role::Runner, "service", 2, Some("alice"), None),
        );
        map.insert(
            "task-runner".into(),
            acct(Role::Runner, "service", 1, None, Some(grant.clone())),
        );
        map.insert(
            "sub".into(),
            acct(Role::Submitter, "service", 0, None, Some(grant)),
        );
        map.insert(
            "viewer".into(),
            acct(Role::Viewer, "service", 0, None, None),
        );
        map.insert("manager".into(), acct(Role::Manager, "user", 2, None, None));
        map.insert(
            "operator".into(),
            acct(Role::Operator, "user", 0, None, None),
        );
        let roster = Arc::new(map);

        let send = |actor: &str, req: Request<Full<Bytes>>| {
            let hub = hub.clone();
            let roster = roster.clone();
            let actor = actor.to_owned();
            async move {
                handle(hub, actor, roster, req)
                    .await
                    .unwrap()
                    .status()
                    .as_u16()
            }
        };

        for path in ["/v1/workspace", observations::PATH, streams::WORKSPACE_PATH] {
            // Every non-member role is refused.
            for actor in [
                "runner",
                "task-runner",
                "sub",
                "viewer",
                "manager",
                "operator",
                "ghost",
            ] {
                let req = Request::builder()
                    .method("GET")
                    .uri(path)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                assert_eq!(send(actor, req).await, 403, "actor {actor}");
            }
            // Non-GET methods are refused for members.
            for method in ["POST", "PUT", "DELETE", "PATCH", "HEAD"] {
                let req = Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                assert_eq!(send("alice", req).await, 403, "method {method}");
            }
            // Subpaths under /v1/workspace are refused.
            let subpath = Request::builder()
                .method("GET")
                .uri(format!("{path}/extra"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send("alice", subpath).await, 403);

            // Queries, Origin header, Idempotency-Key and any GET body are rejected with 400.
            let with_query = Request::builder()
                .method("GET")
                .uri(format!("{path}?owner=bob"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send("alice", with_query).await, 400);

            let with_origin = Request::builder()
                .method("GET")
                .uri(path)
                .header("origin", "https://example.invalid")
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send("alice", with_origin).await, 400);

            let with_key = Request::builder()
                .method("GET")
                .uri(path)
                .header("idempotency-key", "1".repeat(32))
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send("alice", with_key).await, 400);

            let with_body = Request::builder()
                .method("GET")
                .uri(path)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap();
            assert_eq!(send("alice", with_body).await, 400);

            // Authorized member with unreadable ledger fails closed (503, never empty 200).
            for member in ["alice", "bob"] {
                let ok_req = Request::builder()
                    .method("GET")
                    .uri(path)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                assert_eq!(send(member, ok_req).await, 503, "member {member}");
            }
        }
        // Direct workspace() check for non-empty parsed body and malformed member account.
        let alice = roster.get("alice").unwrap();
        assert_eq!(
            workspace(
                &hub,
                "alice",
                alice,
                &roster,
                ("GET", "/v1/workspace"),
                false,
                &json!({"task_owner":"bob"})
            )
            .status()
            .as_u16(),
            400
        );
        let bad_member = acct(Role::Member, "service", 0, None, None);
        assert_eq!(
            workspace(
                &hub,
                "alice",
                &bad_member,
                &roster,
                ("GET", "/v1/workspace"),
                false,
                &json!({})
            )
            .status()
            .as_u16(),
            403
        );
    }
}
