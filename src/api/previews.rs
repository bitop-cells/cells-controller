//! An agent can authorize one fixed loopback read by its linked member.
//! The ephemeral grant never acts as a credential. No document is stored.
use super::*;
use live::{clock, lease, send_with};
use pg::previews::{Action, Target};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};

mod render;
#[cfg(test)]
mod tests;

pub(super) enum Route {
    Share,
    Revoke,
    List,
    Open,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Share {
    cell_id: String,
    generation: u64,
    port: u16,
    ttl_seconds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    preview_id: String,
}

fn object<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
    // Require a map even for Serde structs, and parse the original bytes
    // so duplicate keys remain visible.
    if body.len() > 256 || body.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(body).ok()
}

impl Share {
    fn parse(body: &[u8]) -> Option<Self> {
        let s: Self = object(body)?;
        (valid_id(&s.cell_id)
            && (1..=9_007_199_254_740_991).contains(&s.generation)
            && s.port >= 1024
            && s.port != 3128
            && (5..=60).contains(&s.ttl_seconds))
        .then_some(s)
    }
}

impl Selection {
    fn parse(body: &[u8]) -> Option<String> {
        let s: Self = object(body)?;
        valid_hex(&s.preview_id).then_some(s.preview_id)
    }
}

// A grant cannot outlive a control session, a lease, either clock's
// deadline or an explicit withdrawal. Queued jobs check it again at send.
pub(crate) struct Permit {
    epoch: Arc<()>,
    deadline: Instant,
    issued: u64,
    expires: u64,
    cancelled: AtomicBool,
}
impl Permit {
    fn active(&self, now: u64, tick: Instant) -> bool {
        now >= self.issued
            && now < self.expires
            && tick < self.deadline
            && !self.cancelled.load(Ordering::Acquire)
    }
    pub(crate) fn current(&self, hub: &Hub, host: &str) -> bool {
        clock().is_some_and(|t| self.active(t, Instant::now()))
            && hub.sessions.lock().ok().and_then(|s| {
                s.get(host)
                    .map(|x| Arc::ptr_eq(&self.epoch, &x.stream_epoch))
            }) == Some(true)
    }
}

struct Grant {
    key: String,
    owner: String,
    target: Target,
    port: u16,
    lease: u64,
    permit: Arc<Permit>,
}
impl Grant {
    fn summary(&self) -> Value {
        json!({"preview_id":self.key, "agent":self.target.runner(), "cell_id":self.target.cell(),
            "generation":self.target.generation(), "port":self.port, "expires_at":self.permit.expires})
    }
    fn current(&self, hub: &Hub) -> bool {
        self.permit.current(hub, self.target.host())
    }
    fn linked(&self, owner: &str, roster: &Roster) -> bool {
        self.owner == owner
            && roster
                .get(self.target.runner())
                .and_then(|a| a.project_owner(self.target.runner()))
                == Some(owner)
    }
}

#[derive(Default)]
pub(crate) struct Registry {
    // Keep a spent grant visible to the issuer until delivery completes.
    // Revocation can then invalidate a response while the renderer works.
    grants: Mutex<BTreeMap<String, Entry>>,
    renderer: Mutex<()>,
    attempts: Mutex<HashMap<String, Vec<Instant>>>,
}
struct Entry {
    grant: Arc<Grant>,
    phase: Phase,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Reserving,
    Ready,
    Fetching,
    Dispatched,
}
impl Registry {
    fn allow(&self, actor: &str, now: Instant) -> bool {
        let Ok(mut budgets) = self.attempts.lock() else {
            return false;
        };
        let attempts = budgets.entry(actor.to_owned()).or_default();
        attempts.retain(|t| now.saturating_duration_since(*t) < Duration::from_secs(10));
        if attempts.len() >= 8 {
            return false;
        }
        attempts.push(now);
        true
    }

    fn install(&self, hub: &Hub, grant: Grant) -> Option<Arc<Grant>> {
        let mut all = self.grants.lock().ok()?;
        all.retain(|_, e| e.grant.current(hub));
        if !grant.current(hub)
            || all.len() >= 64
            || all.contains_key(&grant.key)
            || all
                .values()
                .filter(|e| e.grant.owner == grant.owner)
                .count()
                >= 8
            || all
                .values()
                .any(|e| e.grant.target.cell() == grant.target.cell())
        {
            return None;
        }
        let grant = Arc::new(grant);
        all.insert(
            grant.key.clone(),
            Entry {
                grant: grant.clone(),
                phase: Phase::Reserving,
            },
        );
        Some(grant)
    }

    fn spend(&self, key: &str, owner: &str, roster: &Roster) -> Option<Arc<Grant>> {
        let mut all = self.grants.lock().ok()?;
        let entry = all.get_mut(key)?;
        if entry.phase != Phase::Ready || !entry.grant.linked(owner, roster) {
            return None;
        }
        entry.phase = Phase::Fetching;
        Some(entry.grant.clone())
    }

    // Cancellation, the single send decision and delivery all serialize
    // here. Once dispatched, a GET may finish but cancellation withholds it.
    pub(crate) fn dispatch(&self, hub: &Hub, host: &str, permit: &Arc<Permit>) -> bool {
        let Ok(mut all) = self.grants.lock() else {
            return false;
        };
        let Some(e) = all
            .values_mut()
            .find(|e| Arc::ptr_eq(&e.grant.permit, permit))
        else {
            return false;
        };
        if e.phase != Phase::Fetching || e.grant.target.host() != host || !permit.current(hub, host)
        {
            return false;
        }
        e.phase = Phase::Dispatched;
        true
    }
    fn activate(&self, hub: &Hub, grant: &Arc<Grant>) -> Option<()> {
        let mut all = self.grants.lock().ok()?;
        let e = all.get_mut(&grant.key)?;
        if e.phase != Phase::Reserving || !Arc::ptr_eq(&e.grant, grant) || !grant.current(hub) {
            return None;
        }
        e.phase = Phase::Ready;
        Some(())
    }

    fn remove(&self, grant: &Arc<Grant>, delivery: Option<&Hub>) -> Option<()> {
        let mut all = self.grants.lock().ok()?;
        let e = all.get(&grant.key)?;
        if !Arc::ptr_eq(&e.grant, grant) {
            return None;
        }
        let valid = delivery.is_none_or(|hub| e.phase == Phase::Dispatched && grant.current(hub));
        grant.permit.cancelled.store(true, Ordering::Release);
        all.remove(&grant.key);
        valid.then_some(())
    }
}

// Only idle workers can start a preview. The caller stops waiting after
// nine seconds and both vsock connections share four seconds. A slow sweep
// must still be allowed to drain its reply without disconnecting the
// control link and revoking unrelated project streams.
fn advisory(job: &mut Job) {
    job.advisory = true;
    job.read_timeout = LINK_READ;
    job.until = Instant::now() + Duration::from_millis(500);
}

fn status(hub: &Hub, target: &Target, epoch: &Arc<()>) -> Option<u64> {
    let reference = format!("{}@{}", target.cell(), target.generation());
    let v = send_with(
        hub,
        target.host(),
        epoch,
        &["status", target.cell()],
        advisory,
    )?;
    lease(&v, &reference, target.name(), "none", clock()?)
}

fn share(
    hub: &Hub,
    writer: &pg::Writer,
    runner: &str,
    owner: &str,
    key: &str,
    req: Share,
) -> Option<Value> {
    if !render::ready(&hub.state) {
        return None;
    }
    let issued = clock()?;
    let start = Instant::now();
    let target = writer.preview_target(runner, &req.cell_id, req.generation)?;
    let epoch = hub
        .sessions
        .lock()
        .ok()?
        .get(target.host())?
        .stream_epoch
        .clone();
    // Reserve before the audit can confirm success. A pending entry
    // cannot be listed or spent. Roll it back on any ledger ambiguity.
    let mut pending = None;
    let committed = writer.preview_event(&target, Action::Share, key, || {
        let end = status(hub, &target, &epoch)?;
        let expires = issued.checked_add(req.ttl_seconds)?.min(end);
        let deadline = start + Duration::from_secs(expires.checked_sub(issued)?);
        pending = hub.app_previews.install(
            hub,
            Grant {
                key: key.into(),
                owner: owner.into(),
                target: target.clone(),
                port: req.port,
                lease: end,
                permit: Arc::new(Permit {
                    epoch,
                    deadline,
                    issued,
                    expires,
                    cancelled: AtomicBool::new(false),
                }),
            },
        );
        pending.as_ref().map(|_| ())
    });
    let grant = pending?;
    if committed.is_none() || hub.app_previews.activate(hub, &grant).is_none() {
        hub.app_previews.remove(&grant, None);
        return None;
    }
    let expires = grant.permit.expires;
    Some(
        json!({"request_id":key,"preview_id":key,"cell_id":grant.target.cell(),
        "generation":grant.target.generation(),"port":grant.port,"expires_at":expires}),
    )
}

fn revoke(
    reg: &Registry,
    writer: &pg::Writer,
    runner: &str,
    owner: &str,
    key: &str,
    id: &str,
) -> Option<Value> {
    let grant = reg.grants.lock().ok()?.get(id)?.grant.clone();
    if grant.target.runner() != runner || grant.owner != owner {
        return None;
    }
    writer.preview_event(&grant.target, Action::Revoke, key, || {
        reg.remove(&grant, None)
    })?;
    Some(json!({"request_id":key,"preview_id":id,"revoked":true}))
}

fn list(hub: &Hub, writer: &pg::Writer, owner: &str, roster: &Roster) -> Option<Value> {
    let candidates: Vec<_> = hub
        .app_previews
        .grants
        .lock()
        .ok()?
        .values()
        .filter(|e| e.phase == Phase::Ready && e.grant.linked(owner, roster))
        .map(|e| e.grant.clone())
        .collect();
    let mut available = Vec::new();
    for g in candidates {
        let t = &g.target;
        if g.current(hub)
            && writer
                .preview_target(t.runner(), t.cell(), t.generation())
                .as_ref()
                == Some(t)
        {
            available.push(g);
        }
    }
    let all = hub.app_previews.grants.lock().ok()?;
    let now = clock()?;
    let previews: Vec<_> = available
        .iter()
        .filter(|g| {
            g.current(hub)
                && all
                    .get(&g.key)
                    .is_some_and(|e| e.phase == Phase::Ready && Arc::ptr_eq(&e.grant, g))
        })
        .map(|g| g.summary())
        .collect();
    Some(json!({"task_owner":owner,"observed_at":now,"previews":previews}))
}

fn capture(hub: &Hub, grant: &Grant) -> Option<String> {
    let t = &grant.target;
    let epoch = &grant.permit.epoch;
    if !grant.current(hub) || status(hub, t, epoch)? != grant.lease || !grant.current(hub) {
        return None;
    }
    let reference = format!("{}@{}", t.cell(), t.generation());
    let result = send_with(
        hub,
        t.host(),
        epoch,
        &[
            "app-preview",
            &reference,
            &grant.port.to_string(),
            &grant.permit.expires.to_string(),
        ],
        |job| {
            advisory(job);
            job.until = job.until.min(grant.permit.deadline);
            job.preview = Some(grant.permit.clone());
        },
    )?;
    if !grant.current(hub) || result.as_object()?.len() != 2 || result["id"] != t.cell() {
        return None;
    }
    let png = render::snapshot(&hub.state, result["html"].as_str()?, grant.permit.deadline)?;
    if !grant.current(hub) || status(hub, t, epoch)? != grant.lease {
        return None;
    }
    Some(png)
}

fn open(hub: &Hub, writer: &pg::Writer, owner: &str, roster: &Roster, id: &str) -> Option<Value> {
    let reg = &hub.app_previews;
    // A busy renderer cannot initiate a second guest GET.
    let _slot = reg.renderer.try_lock().ok()?;
    let grant = reg.spend(id, owner, roster)?;
    let audit: String = Sha256::digest(format!("cells/member-preview/v1/{id}"))[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let result = writer.preview_event(&grant.target, Action::Open, &audit, || capture(hub, &grant));
    reg.remove(&grant, Some(hub))?;
    let now = clock()?;
    if now >= grant.permit.expires || Instant::now() >= grant.permit.deadline {
        return None;
    }
    Some(json!({"task_owner":owner,"observed_at":now,"preview":grant.summary(),"png":result?}))
}

impl Route {
    pub(super) fn parse(path: &str) -> Option<Self> {
        match path {
            "/v1/compute/previews" => Some(Self::Share),
            "/v1/compute/previews/revoke" => Some(Self::Revoke),
            "/v1/workspace/previews" => Some(Self::List),
            "/v1/workspace/previews/open" => Some(Self::Open),
            _ => None,
        }
    }
    pub(super) fn serve(
        self,
        hub: &Hub,
        actor: &str,
        roster: &Roster,
        method: &str,
        key: Option<&str>,
        body: &[u8],
    ) -> Answer {
        let Some(account) = roster.get(actor) else {
            return denied();
        };
        let result = match self {
            Self::Share | Self::Revoke => {
                let Some(owner) = account.project_owner(actor) else {
                    return denied();
                };
                if method != "POST" || !roster.get(owner).is_some_and(Account::member) {
                    return denied();
                }
                let Some(key) = key.filter(|s| valid_hex(s)) else {
                    return bad();
                };
                let Some(writer) = &hub.writer else {
                    return failed();
                };
                if matches!(self, Self::Share) {
                    let Some(req) = Share::parse(body) else {
                        return bad();
                    };
                    if !hub.app_previews.allow(actor, Instant::now()) {
                        return error(429, "preview rate exceeded");
                    }
                    share(hub, writer, actor, owner, key, req)
                } else {
                    let Some(id) = Selection::parse(body).filter(|s| s != key) else {
                        return bad();
                    };
                    revoke(&hub.app_previews, writer, actor, owner, key, &id)
                }
            }
            Self::List | Self::Open => {
                if !account.member() || workspace_agents(actor, roster).is_err() {
                    return denied();
                }
                if key.is_some() {
                    return bad();
                }
                let Some(writer) = &hub.writer else {
                    return failed();
                };
                if matches!(self, Self::List) {
                    if method != "GET" || !body.is_empty() {
                        return bad();
                    }
                    list(hub, writer, actor, roster)
                } else {
                    if method != "POST" {
                        return bad();
                    }
                    let Some(id) = Selection::parse(body) else {
                        return bad();
                    };
                    open(hub, writer, actor, roster, &id)
                }
            }
        };
        result.map_or_else(|| error(409, "preview unavailable"), |v| reply(200, v))
    }
}
