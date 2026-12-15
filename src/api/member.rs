//! A linked agent grants one specific member time on one offline Ubuntu
//! generation. A portal proof binds the first connection to one OIDC login.
//! Terminal bytes, paths, file data and channel keys never enter the ledger.
use super::*;
use cells_core::member::{Access, Claim, Command, MAX, MAX_OFFERS, Offer, PortalKey, WINDOW};
use live::{clock, lease, send_with};
use pg::shared::{AccessEvent as Event, Action, Target};
use sha2::{Digest, Sha256};

mod registry;
pub(crate) use registry::{Dispatch, Registry};
#[cfg(test)]
mod tests;

pub(super) enum Route {
    Share,
    Revoke,
    Workspace,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Share {
    cell_id: String,
    generation: u64,
    access: Access,
    ttl_seconds: u64,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    access_id: String,
}

fn object<T: serde::de::DeserializeOwned + serde::Serialize>(bytes: &[u8]) -> Option<T> {
    if bytes.len() > 256 || bytes.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let parsed: T = serde_json::from_slice(bytes).ok()?;
    (serde_json::from_slice::<Value>(bytes).ok()? == json!(parsed)).then_some(parsed)
}

impl Share {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let s: Self = object(bytes)?;
        (valid_id(&s.cell_id)
            && (1..=MAX).contains(&s.generation)
            && (15..=WINDOW).contains(&s.ttl_seconds))
        .then_some(s)
    }
}

struct Grant {
    key: String,
    owner: String,
    target: Target,
    access: Access,
    epoch: Arc<()>,
    issued: u64,
    lease: u64,
    expires: u64,
    deadline: Instant,
}
impl Grant {
    fn linked(&self, owner: &str, roster: &Roster) -> bool {
        let runner = self.target.runner();
        self.owner == owner
            && roster.get(runner).and_then(|a| a.project_owner(runner)) == Some(owner)
    }
    fn assigned(&self, writer: &pg::Writer) -> bool {
        let t = &self.target;
        writer
            .shared_target(t.runner(), t.cell(), t.generation())
            .as_ref()
            == Some(t)
    }
    fn current(&self, hub: &Hub, now: u64, tick: Instant) -> bool {
        now >= self.issued
            && now < self.expires
            && tick < self.deadline
            && hub.sessions.lock().ok().and_then(|s| {
                s.get(self.target.host())
                    .map(|x| Arc::ptr_eq(&self.epoch, &x.stream_epoch))
            }) == Some(true)
    }
    fn channel(&self) -> String {
        // Never accept a guest channel from either endpoint. This namespace
        // cannot collide with agent terminal requests or operator keys by
        // reusing a caller-controlled identifier.
        let t = &self.target;
        Sha256::digest(format!(
            "cells/member-tty/v1/{}/{}/{}@{}/{}",
            t.runner(),
            self.owner,
            t.cell(),
            t.generation(),
            self.key
        ))[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    fn cleanup(&self, hub: &Hub, until: Instant) {
        if self.access != Access::Terminal {
            return;
        }
        let Some(now) = clock() else { return };
        if now >= self.lease {
            return;
        }
        // Cleanup can only drop the exact member channel. It is safe to
        // enqueue behind an already admitted input. An unavailable link
        // leaves cleanup to the independent guest deadline.
        let t = &self.target;
        let reference = format!("{}@{}", t.cell(), t.generation());
        let end = self.lease.min(now.saturating_add(5)).to_string();
        let _ = live::send_before(
            hub,
            t.host(),
            &self.epoch,
            &["member", &reference, &end, "drop", &self.channel()],
            until,
            |job| {
                job.until = Instant::now() + Duration::from_secs(1);
            },
        );
    }
}

fn idle(job: &mut Job) {
    job.advisory = true;
    job.until = Instant::now() + Duration::from_millis(500);
    job.read_timeout = LINK_READ;
}

fn status(hub: &Hub, t: &Target, epoch: &Arc<()>) -> Option<u64> {
    let v = send_with(hub, t.host(), epoch, &["status", t.cell()], idle)?;
    lease(
        &v,
        &format!("{}@{}", t.cell(), t.generation()),
        t.name(),
        "none",
        clock()?,
    )
}

fn share(
    hub: &Hub,
    writer: &pg::Writer,
    runner: &str,
    owner: &str,
    key: &str,
    s: Share,
) -> Option<Value> {
    let reg = &hub.member_access;
    let start = Instant::now();
    let issued = clock()?;
    let t = writer.shared_target(runner, &s.cell_id, s.generation)?;
    let epoch = hub
        .sessions
        .lock()
        .ok()?
        .get(t.host())?
        .stream_epoch
        .clone();
    let mut reserved = None;
    let committed = writer.shared_event(&t, Action::Member(Event::Share), key, || {
        let lease = status(hub, &t, &epoch)?;
        let expires = lease.min(issued.checked_add(s.ttl_seconds)?);
        let g = Arc::new(Grant {
            key: key.into(),
            owner: owner.into(),
            target: t.clone(),
            access: s.access,
            epoch,
            issued,
            lease,
            expires,
            deadline: start + Duration::from_secs(expires.checked_sub(issued)?),
        });
        reg.install(hub, g.clone())?;
        reserved = Some(g);
        Some(())
    });
    let g = reserved?;
    if committed.is_none() || reg.activate(hub, &g).is_none() {
        reg.remove(&g);
        return None;
    }
    Some(json!({"request_id":key,"access_id":key,"cell_id":s.cell_id,
        "generation":s.generation,"access":s.access,"expires_at":g.expires}))
}

fn revoke(
    hub: &Hub,
    writer: &pg::Writer,
    runner: &str,
    owner: &str,
    key: &str,
    id: &str,
) -> Option<Value> {
    let reg = &hub.member_access;
    let g = reg.get(id)?;
    if g.target.runner() != runner || g.owner != owner {
        return None;
    }
    writer.shared_event(&g.target, Action::Member(Event::Revoke), key, || {
        reg.remove(&g)
    })?;
    g.cleanup(hub, Instant::now() + Duration::from_secs(2));
    Some(json!({"request_id":key,"access_id":id,"revoked":true}))
}

fn action(cmd: &Command) -> Option<Action> {
    use Command::*;
    Some(Action::Member(match cmd {
        ConnectTerminal { .. } | ConnectFiles { .. } => Event::Connect,
        Resume { .. } => Event::Resume,
        Entries { .. } => Event::Entries,
        File { .. } => Event::File,
        Read { .. } => Event::Read,
        Input { .. } => Event::Input,
        Resize { .. } => Event::Resize,
        Close { .. } => Event::Close,
        Offers {} | Logout {} => return None,
    }))
}

fn command(d: &Dispatch, cmd: &Command) -> Option<Vec<String>> {
    use Command::*;
    let g = &d.grant;
    let channel = g.channel();
    Some(match cmd {
        Entries { path, .. } => vec!["entries".into(), path.clone()],
        File { path, .. } => vec!["file".into(), path.clone()],
        ConnectTerminal { rows, cols, .. } => vec![
            "agent-open".into(),
            channel,
            rows.to_string(),
            cols.to_string(),
        ],
        Read { .. } | Resume { .. } if g.access == Access::Terminal => {
            vec!["agent-read".into(), channel, d.cursor.to_string()]
        }
        Input { sequence, data, .. } => vec![
            "agent-input".into(),
            channel,
            sequence.to_string(),
            data.clone(),
        ],
        Resize {
            sequence,
            rows,
            cols,
            ..
        } => vec![
            "agent-resize".into(),
            channel,
            sequence.to_string(),
            rows.to_string(),
            cols.to_string(),
        ],
        ConnectFiles { .. } | Resume { .. } if g.access == Access::Files => vec![],
        _ => return None,
    })
}

fn guest(hub: &Hub, d: &Arc<Dispatch>, cmd: &Command) -> Option<Value> {
    let g = &d.grant;
    let t = &g.target;
    if !d.current(hub, t.host())
        || status(hub, t, &g.epoch)? != g.lease
        || !d.current(hub, t.host())
    {
        return None;
    }
    let op = command(d, cmd)?;
    if op.is_empty() {
        return Some(json!({}));
    }
    let reference = format!("{}@{}", t.cell(), t.generation());
    let end = d.expires.to_string();
    let mut args = vec!["member", reference.as_str(), end.as_str()];
    args.extend(op.iter().map(String::as_str));
    let mut v = send_with(hub, t.host(), &g.epoch, &args, |job| {
        idle(job);
        job.until = job.until.min(d.deadline);
        job.access = Some(d.clone());
    })?;
    if v.as_object_mut()?.remove("id")? != t.cell()
        || !cmd.result_ok(g.access, &v)
        || (g.access == Access::Terminal
            && matches!(cmd, Command::Resume { .. } | Command::Read { .. })
            && v["cursor"] != d.cursor)
        || !d.current(hub, t.host())
    {
        return None;
    }
    Some(v)
}

fn workspace(hub: &Hub, writer: &pg::Writer, c: &Claim, roster: &Roster) -> Option<Value> {
    let r = &hub.member_access;
    r.accept(c)?;
    match &c.command {
        Command::Offers {} => r.offers(hub, writer, c, roster),
        Command::Logout {} => {
            // Invalidate all bindings together before attempting guest cleanup.
            let expired = r.logout(c)?;
            // A worker has one serial queue slot. Never let simultaneous
            // cleanup requests from this logout compete for that slot.
            let mut by_host: std::collections::BTreeMap<String, Vec<_>> = Default::default();
            for g in expired.into_iter().take(MAX_OFFERS) {
                by_host.entry(g.target.host().into()).or_default().push(g);
            }
            let until = Instant::now() + Duration::from_secs(2);
            thread::scope(|scope| {
                for grants in by_host.into_values() {
                    scope.spawn(move || {
                        for g in grants {
                            g.cleanup(hub, until)
                        }
                    });
                }
            });
            Some(json!({"signed_out":true}))
        }
        Command::Close { access_id, .. } => {
            let g = r.get(access_id)?;
            if !g.linked(&c.owner, roster) {
                return None;
            }
            let offer = writer.shared_event(
                &g.target,
                Action::Member(Event::Close),
                &c.request_id,
                || r.close(hub, c, roster, &g),
            )?;
            g.cleanup(hub, Instant::now() + Duration::from_secs(2));
            Some(json!({"task_owner":c.owner,"request_id":c.request_id,
                "observed_at":clock()?,"offer":offer,"result":{"closed":true}}))
        }
        cmd => {
            let verb = action(cmd)?;
            let d = r.begin(hub, c, roster)?;
            let mut guest_replied = false;
            let result = writer.shared_event(&d.grant.target, verb, &c.request_id, || {
                let reply = guest(hub, &d, cmd);
                guest_replied = reply.is_some();
                reply
            });
            // Once the assignment no longer matches, restoring the same
            // database row must not restore access. A discarded successful
            // guest reply also means the final ledger check did not hold.
            if result.is_none() && (guest_replied || !d.grant.assigned(writer)) {
                r.remove(&d.grant);
                return None;
            }
            r.finish(hub, &d, c, result)
        }
    }
}

impl Route {
    pub(super) fn parse(path: &str) -> Option<Self> {
        match path {
            "/v1/compute/access" => Some(Self::Share),
            "/v1/compute/access/revoke" => Some(Self::Revoke),
            "/v1/workspace/access" => Some(Self::Workspace),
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
        let reg = &hub.member_access;
        let result = match self {
            Self::Share | Self::Revoke => {
                let Some(owner) = acct.project_owner(actor) else {
                    return denied();
                };
                if !roster.get(owner).is_some_and(Account::member) {
                    return denied();
                }
                let Some(key) = key.filter(|s| valid_hex(s)) else {
                    return bad();
                };
                let Some(writer) = &hub.writer else {
                    return failed();
                };
                if matches!(self, Self::Share) {
                    let Some(s) = Share::parse(body) else {
                        return bad();
                    };
                    if reg.proof.is_none() {
                        return failed();
                    }
                    if !reg.allow_share(actor) {
                        return error(429, "access rate exceeded");
                    }
                    share(hub, writer, actor, owner, key, s)
                } else {
                    let Some(Revoke { access_id }) = object(body) else {
                        return bad();
                    };
                    if !valid_hex(&access_id) || access_id == key {
                        return bad();
                    }
                    revoke(hub, writer, actor, owner, key, &access_id)
                }
            }
            Self::Workspace => {
                if !acct.member() || key.is_some() || workspace_agents(actor, roster).is_err() {
                    return denied();
                }
                let Some(c) = reg
                    .proof
                    .as_ref()
                    .and_then(|p| p.open(body, actor, clock()?))
                else {
                    return denied();
                };
                let Some(writer) = &hub.writer else {
                    return failed();
                };
                workspace(hub, writer, &c, roster).filter(|v| {
                    matches!(c.command, Command::Logout {})
                        || clock().and_then(|t| c.project(v, t)).is_some()
                })
            }
        };
        result.map_or_else(|| error(409, "access unavailable"), |v| reply(200, v))
    }
}
