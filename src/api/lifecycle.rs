//! Single-use approval for one linked member, one isolated Ubuntu Cell,
//! one generation and one explicit action. The ordinary member role never
//! receives an unrestricted lifecycle route.
use super::*;
use cells_core::member::{
    MAX, MAX_OFFERS, PortalKey, WINDOW,
    lifecycle::{Action, Claim, Command, Offer},
};
use live::clock;
use pg::lifecycle::Binding;

mod registry;
#[cfg(test)]
mod tests;
pub(crate) use registry::Registry;

pub(super) enum Route {
    Approve,
    Revoke,
    Workspace,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    cell_id: String,
    generation: u64,
    action: Action,
    ttl_seconds: u64,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    approval_id: String,
}

fn object<T: serde::de::DeserializeOwned + serde::Serialize>(body: &[u8]) -> Option<T> {
    if body.len() > 256 {
        return None;
    }
    let raw: Value = serde_json::from_slice(body).ok()?;
    let decoded: T = serde_json::from_slice(body).ok()?;
    (raw.is_object() && raw == json!(decoded)).then_some(decoded)
}

struct Grant {
    id: String,
    owner: String,
    target: Binding,
    epoch: Arc<()>,
    issued: u64,
    lease: u64,
    expires: u64,
    deadline: Instant,
}
impl Grant {
    fn current(&self, hub: &Hub, now: u64, tick: Instant) -> bool {
        self.issued <= now
            && now < self.expires
            && tick < self.deadline
            && hub.sessions.lock().ok().and_then(|s| {
                s.get(self.target.host())
                    .map(|x| Arc::ptr_eq(&self.epoch, &x.stream_epoch))
            }) == Some(true)
    }
    fn linked(&self, owner: &str, roster: &Roster) -> bool {
        let actor = self.target.runner();
        self.owner == owner && roster.get(actor).and_then(|a| a.project_owner(actor)) == Some(owner)
    }
    fn offer(&self, end: u64) -> Offer {
        Offer {
            approval_id: self.id.clone(),
            agent: self.target.runner().into(),
            cell_id: self.target.cell().into(),
            generation: self.target.generation(),
            action: self.target.action(),
            expires_at: self.expires.min(end),
        }
    }
}

fn probe(hub: &Hub, target: &Binding, epoch: &Arc<()>) -> Option<u64> {
    let reference = format!("{}@{}", target.cell(), target.generation());
    // A legacy worker cannot establish the capability. No fallback to
    // status without the tag, or to the ordinary runner commands.
    let v = live::send_with(
        hub,
        target.host(),
        epoch,
        &["status", &reference, "member-v1"],
        |job| {
            job.advisory = true;
            job.until = Instant::now() + Duration::from_millis(500);
        },
    )?;
    target.lease(&v, clock()?)
}

fn approve(
    hub: &Hub,
    w: &pg::Writer,
    actor: &str,
    owner: &str,
    key: &str,
    a: Approve,
) -> Option<Value> {
    let registry = &hub.lifecycle;
    let issued = clock()?;
    let tick = Instant::now();
    let t = w.lifecycle_target(actor, &a.cell_id, a.generation, a.action)?;
    let epoch = hub
        .sessions
        .lock()
        .ok()?
        .get(t.host())?
        .stream_epoch
        .clone();
    let mut reserved = None;
    let recorded = w.lifecycle_event(&t, key, false, || {
        let lease = probe(hub, &t, &epoch)?;
        let expires = issued.checked_add(a.ttl_seconds)?.min(lease);
        let g = Arc::new(Grant {
            id: key.into(),
            owner: owner.into(),
            target: t.clone(),
            epoch,
            issued,
            lease,
            expires,
            deadline: tick + Duration::from_secs(expires.checked_sub(issued)?),
        });
        registry.reserve(hub, &g)?;
        reserved = Some(g);
        Some(())
    });
    let g = reserved?;
    if recorded.is_none() || registry.activate(hub, &g).is_none() {
        registry.remove(&g);
        return None;
    }
    Some(
        json!({"request_id":key,"approval_id":key,"cell_id":a.cell_id,
        "generation":a.generation,"action":a.action,"expires_at":g.expires}),
    )
}

fn revoke(
    hub: &Hub,
    w: &pg::Writer,
    actor: &str,
    owner: &str,
    key: &str,
    id: &str,
) -> Option<Value> {
    let registry = &hub.lifecycle;
    let g = registry.lookup(id)?;
    if g.owner != owner || g.target.runner() != actor {
        return None;
    }
    w.lifecycle_event(&g.target, key, true, || registry.remove(&g))?;
    Some(json!({"request_id":key,"approval_id":id,"revoked":true}))
}

pub(crate) struct Dispatch {
    grant: Arc<Grant>,
    request: String,
    login: String,
    signed_at: u64,
    expires: u64,
    deadline: Instant,
}

impl Dispatch {
    fn args(&self) -> Vec<String> {
        let t = &self.grant.target;
        vec![
            t.action().as_str().into(),
            format!("{}@{}", t.cell(), t.generation()),
            "member-v1".into(),
            t.name().into(),
            self.grant.lease.to_string(),
            self.expires.to_string(),
        ]
    }

    fn submit(self: &Arc<Self>, hub: &Hub, w: &pg::Writer) -> Option<Value> {
        let g = &self.grant;
        if !g.current(hub, clock()?, Instant::now())
            || !g.target.current(w)
            || probe(hub, &g.target, &g.epoch)? != g.lease
        {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let command = self.args();
        let args: Vec<_> = command.iter().map(String::as_str).collect();
        let now = Instant::now();
        let (mut job, _) = Job::new(&args, false, tx, now);
        job.advisory = true;
        job.lifecycle = Some(self.clone());
        job.until = self.deadline.min(now + Duration::from_secs(1));
        {
            let mut sessions = hub.sessions.lock().ok()?;
            let s = sessions.get_mut(g.target.host())?;
            if job.expired(Instant::now()) || !Arc::ptr_eq(&s.stream_epoch, &g.epoch) {
                return None;
            }
            s.submit(job).ok()?;
        }
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        let receipt = rx
            .recv_timeout(remaining.min(Duration::from_secs(15)))
            .ok()?
            .ok()?;
        (Instant::now() < self.deadline && clock()? < self.expires).then_some(receipt)
    }

    // The same serial link claims, executes and records the result, even
    // if the client has disconnected. A successful lifecycle request
    // invalidates its own inventory epoch, so check it before rotation.
    pub(crate) fn execute(
        &self,
        hub: &Hub,
        alias: &str,
        job: &Job,
        exchange: &mut impl FnMut(&[String], Duration) -> io::Result<Reply>,
    ) -> io::Result<Reply> {
        let unavailable = || Err(json!({"error":"action unavailable"}));
        let g = &self.grant;
        if alias != g.target.host() || job.args != self.args() {
            return Ok(unavailable());
        }
        let Some(w) = &hub.writer else {
            return Ok(unavailable());
        };
        let Some(ticket) = w.begin_lifecycle(&g.target, &g.owner, &self.request, g.lease, || {
            hub.lifecycle.dispatch(hub, self, job.until)
        }) else {
            return Ok(unavailable());
        };
        // Invalidate old inventory first. Acquiring the session mutex can
        // itself consume the remainder of the dispatch or proof budget.
        observations::before(hub, alias, &job.args);
        if job.expired(Instant::now())
            || Instant::now() >= self.deadline
            || clock().is_none_or(|at| !may_transmit(g.issued, self.signed_at, self.expires, at))
        {
            w.unsent_lifecycle(ticket);
            return Ok(unavailable());
        }
        let result = exchange(&job.args, job.read_timeout);
        let projected =
            w.finish_lifecycle(ticket, result.as_ref().ok().and_then(|r| r.as_ref().ok()));
        // Propagate transport loss to the link and discard all untrusted
        // worker error text. Only the checked two-field receipt can leave.
        result.map(|_| projected.map_or_else(unavailable, Ok))
    }
}

fn may_transmit(issued: u64, signed_at: u64, expires: u64, now: u64) -> bool {
    issued <= now && now < expires && now.abs_diff(signed_at) <= 5
}

fn workspace(hub: &Hub, w: &pg::Writer, c: &Claim, roster: &Roster) -> Option<Value> {
    let reg = &hub.lifecycle;
    reg.accept(c)?;
    let mut response = json!({"task_owner":c.owner,"login":c.login,"request_id":c.request_id});
    match &c.command {
        Command::Logout {} => return Some(json!({"signed_out":true})),
        Command::Offers {} => {
            let mut grants = reg.listing(hub, c, roster)?;
            grants.retain(|g| g.target.current(w));
            let at = clock()?;
            let tick = Instant::now();
            let offers: Vec<_> = grants
                .iter()
                .filter(|g| {
                    g.current(hub, at, tick)
                        && reg.lookup(&g.id).is_some_and(|e| Arc::ptr_eq(&e, g))
                })
                .map(|g| g.offer(c.ends_at))
                .collect();
            response["observed_at"] = json!(at);
            response["offers"] = json!(offers);
        }
        Command::Confirm { .. } => {
            let dispatch = reg.spend(hub, c, roster)?;
            let result = dispatch.submit(hub, w);
            reg.remove(&dispatch.grant);
            response["result"] = result?;
            response["observed_at"] = json!(clock()?);
            response["offer"] = json!(dispatch.grant.offer(dispatch.expires));
        }
    }
    (reg.active_login(c) && c.project(&response, clock()?).is_some()).then_some(response)
}

impl Route {
    pub(super) fn parse(path: &str) -> Option<Self> {
        match path {
            "/v1/compute/lifecycle" => Some(Self::Approve),
            "/v1/compute/lifecycle/revoke" => Some(Self::Revoke),
            "/v1/workspace/lifecycle" => Some(Self::Workspace),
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
        let Some(acct) = roster.get(actor) else {
            return denied();
        };
        if method != "POST" {
            return denied();
        }
        let reg = &hub.lifecycle;
        let outcome = match self {
            Self::Approve | Self::Revoke => {
                let Some(owner) = acct.project_owner(actor) else {
                    return denied();
                };
                if !roster.get(owner).is_some_and(Account::member) {
                    return denied();
                }
                let Some(key) = key.filter(|v| valid_hex(v)) else {
                    return bad();
                };
                let Some(w) = &hub.writer else {
                    return failed();
                };
                if matches!(self, Self::Approve) {
                    let Some(a) = object::<Approve>(body) else {
                        return bad();
                    };
                    if !valid_id(&a.cell_id)
                        || !(1..MAX).contains(&a.generation)
                        || !(15..=WINDOW).contains(&a.ttl_seconds)
                    {
                        return bad();
                    }
                    if reg.proof.is_none() {
                        return failed();
                    }
                    if reg.issuing(actor).is_none() {
                        return error(429, "approval rate exceeded");
                    }
                    approve(hub, w, actor, owner, key, a)
                } else {
                    let Some(Revoke { approval_id }) = object(body) else {
                        return bad();
                    };
                    if !valid_hex(&approval_id) || approval_id == key {
                        return bad();
                    }
                    revoke(hub, w, actor, owner, key, &approval_id)
                }
            }
            Self::Workspace => {
                if !acct.member() || key.is_some() || workspace_agents(actor, roster).is_err() {
                    return denied();
                }
                let Some(c) = reg
                    .proof
                    .as_ref()
                    .and_then(|p| p.open_lifecycle(body, actor, clock()?))
                else {
                    return denied();
                };
                let Some(w) = &hub.writer else {
                    return failed();
                };
                workspace(hub, w, &c, roster)
            }
        };
        outcome.map_or_else(|| error(409, "action unavailable"), |v| reply(200, v))
    }
}
