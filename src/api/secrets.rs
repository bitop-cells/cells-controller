//! One explicit owner approval for a fixed job on a dedicated test worker.
//! No agent-supplied installation paths, programs, keys or output.
use super::*;
use cells_core::secret::{Approval, Policy, VERSION, key};
use pg::secrets::Target;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const BASE: &str = "/v1/compute/secret-check";

pub(crate) struct Authority {
    policy: Policy,
    // Never restore live capabilities from the ledger. A fresh controller
    // or replacement link can read the receipt but cannot resume a grant.
    pending: Mutex<HashMap<String, (Arc<()>, Instant)>>,
}

pub(crate) fn load(dir: &Path) -> io::Result<Option<Authority>> {
    Ok(
        reserved::load(dir, "secret-check.json", Policy::parse)?.map(|policy| Authority {
            policy,
            pending: Mutex::default(),
        }),
    )
}

pub(super) fn validate(hub: &Hub, roster: &Roster) -> io::Result<()> {
    if let Some(authority) = &hub.secret {
        let p = &authority.policy;
        if !reserved::linked(roster, &p.runner, &p.owner) || !reserved::private_arm(hub, &p.host) {
            return Err(fail(
                "synthetic checks require the linked runner and a private ARM64 test host",
            ));
        }
    }
    Ok(())
}

fn current(hub: &Hub, p: &Policy, epoch: &Arc<()>) -> bool {
    hub.sessions.lock().ok().is_some_and(|all| {
        all.get(&p.host)
            .is_some_and(|s| Arc::ptr_eq(&s.stream_epoch, epoch))
    })
}

fn expiry(a: &Approval) -> Option<Instant> {
    let first = Instant::now();
    let unix = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    if !a.active(unix.as_secs()) {
        return None;
    }
    first.checked_add(Duration::from_secs(a.valid_until).checked_sub(unix)?)
}

impl Authority {
    fn eligible(&self, id: &str, epoch: &Arc<()>) -> Option<Instant> {
        let map = self.pending.lock().ok()?;
        let (approved, until) = map.get(id)?;
        (Arc::ptr_eq(epoch, approved) && Instant::now() < *until).then_some(*until)
    }

    fn lookup(&self, hub: &Hub, writer: &pg::Writer, id: &str) -> io::Result<Option<Value>> {
        // Observe continuity first, in the same lock order as issuance.
        // Consumption and revocation commit before removing their binding,
        // so a missing binding can never hide either committed transition.
        let map = self
            .pending
            .lock()
            .map_err(|_| fail("check state unavailable"))?;
        let live = map.get(id).is_some_and(|(epoch, until)| {
            current(hub, &self.policy, epoch) && Instant::now() < *until
        });
        let mut result = writer.secret_result(&self.policy, id)?;
        if let Some(v) = &mut result
            && !live
            && v["state"] == "approved"
        {
            v["state"] = json!("expired");
        }
        Ok(result)
    }
}

pub(super) enum Route<'a> {
    Check,
    Approve,
    Revoke,
    Status(&'a str),
}

impl<'a> Route<'a> {
    pub(super) fn parse(path: &'a str) -> Option<Self> {
        match path.strip_prefix(BASE)? {
            "" => Some(Self::Check),
            "/approve" => Some(Self::Approve),
            "/revoke" => Some(Self::Revoke),
            rest => rest
                .strip_prefix('/')
                .filter(|id| key(id))
                .map(Self::Status),
        }
    }

    pub(super) fn serve(
        self,
        hub: &Hub,
        actor: &str,
        roster: &Roster,
        method: &str,
        id: Option<&str>,
        raw: &[u8],
    ) -> Answer {
        let (Some(s), Some(w)) = (&hub.secret, &hub.writer) else {
            return denied();
        };
        let p = &s.policy;
        if !reserved::linked(roster, &p.runner, &p.owner)
            || !(match self {
                Self::Check => actor == p.runner,
                Self::Approve | Self::Revoke => actor == p.owner,
                Self::Status(_) => actor == p.owner || actor == p.runner,
            })
        {
            return denied();
        }
        if method == "GET" && id.is_none() && raw.is_empty() {
            return match self {
                Self::Check => reply(200, json!({"runner":p.runner,"workload":p.workload})),
                Self::Status(id) => match s.lookup(hub, w, id) {
                    Ok(Some(v)) => reply(200, v),
                    Ok(None) => error(404, "unknown check"),
                    Err(_) => error(
                        503,
                        "Check result unavailable. Preserve the original IDs and do not replay.",
                    ),
                },
                _ => bad(),
            };
        }
        let (Some(request), Some(a)) = (id.filter(|k| key(k)), Approval::parse(raw)) else {
            return bad();
        };
        if method != "POST"
            || matches!(self, Self::Status(_))
            || matches!(self, Self::Approve) != (a.approval_id == request)
        {
            return bad();
        }
        if !a.matches(p) {
            return denied();
        }
        let result = match self {
            Self::Revoke => {
                if w.revoke_secret(p, &a, request) {
                    if let Ok(mut map) = s.pending.lock() {
                        map.remove(&a.approval_id);
                    }
                    Some(json!({"approval":a,"state":"revoked","request_id":null}))
                } else {
                    None
                }
            }
            Self::Approve => s.issue(hub, w, &a),
            Self::Check => s.check(hub, w, &a, request),
            Self::Status(_) => None,
        };
        result.map_or_else(
            || error(409, "Check unavailable or outcome uncertain. Inspect the original approval without retrying."),
            |v| reply(200,v),
        )
    }
}

impl Authority {
    fn issue(&self, hub: &Hub, w: &pg::Writer, a: &Approval) -> Option<Value> {
        let p = &self.policy;
        let until = expiry(a)?;
        let epoch = hub.sessions.lock().ok()?.get(&p.host)?.stream_epoch.clone();
        let probe = Dispatch {
            epoch: epoch.clone(),
            approval: a.clone(),
            target: w.secret_target(p, a)?,
            request: None,
            spent: Arc::default(),
        };
        probe.send(hub, p, until)?;
        if !current(hub, p, &epoch) || Instant::now() >= until {
            return None;
        }
        let mut map = self.pending.lock().ok()?;
        map.retain(|_, (_, end)| *end > Instant::now());
        if map.len() >= 64 || !w.approve_secret(p, a, &probe.target) {
            return None;
        }
        if !current(hub, p, &epoch) || Instant::now() >= until {
            return None;
        }
        map.insert(a.approval_id.clone(), (epoch, until));
        Some(json!({"approval":a,"state":"approved","request_id":null}))
    }

    fn check(&self, hub: &Hub, w: &pg::Writer, a: &Approval, request: &str) -> Option<Value> {
        let p = &self.policy;
        let epoch = hub.sessions.lock().ok()?.get(&p.host)?.stream_epoch.clone();
        let until = expiry(a)?.min(self.eligible(&a.approval_id, &epoch)?);
        let op = Dispatch {
            epoch,
            approval: a.clone(),
            target: w.secret_target(p, a)?,
            request: Some(request.into()),
            spent: Arc::default(),
        };
        if op.send(hub, p, until).is_some() && w.confirm_secret(p, a, request) {
            return Some(json!({"approval":a,"request_id":request,"outcome":"verified"}));
        }
        // A duplicate request that lost admission must never resolve the
        // winning request's in-flight operation, even with the same key.
        if op.spent.load(Ordering::Acquire) {
            w.unconfirmed_secret(p, a, request);
        }
        None
    }
}

#[derive(Clone)]
pub(crate) struct Dispatch {
    epoch: Arc<()>,
    approval: Approval,
    target: Target,
    request: Option<String>,
    spent: Arc<AtomicBool>,
}

impl Dispatch {
    fn args(&self, p: &Policy) -> Option<[String; 6]> {
        Some([
            VERSION.into(),
            if self.request.is_none() {
                "ready"
            } else {
                "verify"
            }
            .into(),
            serde_json::to_string(p).ok()?,
            serde_json::to_string(&self.approval).ok()?,
            self.target.launch().into(),
            self.request
                .clone()
                .unwrap_or_else(|| self.approval.approval_id.clone()),
        ])
    }

    fn send(&self, hub: &Hub, p: &Policy, until: Instant) -> Option<()> {
        let args = self.args(p)?;
        let end = until.min(Instant::now() + Duration::from_secs(7));
        let v = live::send_before(
            hub,
            &p.host,
            &self.epoch,
            &args.each_ref().map(String::as_str),
            end,
            |job| {
                job.secret = Some(Box::new(self.clone()));
                job.advisory = true;
                job.until = Instant::now() + Duration::from_millis(900);
                job.read_timeout = Duration::from_secs(6);
            },
        )?;
        let outcome = if self.request.is_some() {
            "verified"
        } else {
            "ready"
        };
        (Instant::now() < end
            && self.approval.active(live::clock()?)
            && v == json!({"protocol":VERSION,"policy":p,"approval":self.approval,
              "launch":self.target.launch(),"request_id":args[5],"outcome":outcome}))
        .then_some(())
    }

    // This runs on the serial worker link, after dequeue, before any bytes
    // are forwarded. Revocation and release contend for the same ledger row.
    pub(crate) fn consume(&self, hub: &Hub, alias: &str, job: &Job) -> bool {
        let (Some(s), Some(w)) = (&hub.secret, &hub.writer) else {
            return false;
        };
        let p = &s.policy;
        let a = &self.approval;
        let fresh = || {
            current(hub, p, &self.epoch)
                && !job.expired(Instant::now())
                && live::clock().is_some_and(|now| a.active(now))
        };
        if p.host != alias
            || !a.matches(p)
            || !fresh()
            || !self.args(p).is_some_and(|args| job.args == args)
        {
            return false;
        }
        let Some(request) = &self.request else {
            return true;
        };
        let Some(until) = s.eligible(&a.approval_id, &self.epoch) else {
            return false;
        };
        if !w.consume_secret(p, a, &self.target, request) {
            return false;
        }
        self.spent.store(true, Ordering::Release);
        if let Ok(mut map) = s.pending.lock() {
            map.remove(&a.approval_id);
        }
        fresh() && Instant::now() < until
    }
}
