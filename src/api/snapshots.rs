//! One operator-selected scratch image. A controller policy and an
//! independently provisioned supervisor policy must both name the caller.
use super::*;
use cells_core::snapshot::{Policy, Save, Select, Slot, VERSION, key};
use pg::snapshots::Mutation;

mod launch;

pub(crate) fn load(dir: &Path) -> io::Result<Option<Policy>> {
    reserved::load(dir, "snapshot.json", Policy::parse)
}

pub(super) fn validate(hub: &Hub, roster: &Roster) -> io::Result<()> {
    if let Some(p) = &hub.snapshot
        && (!reserved::linked(roster, &p.runner, &p.owner) || !reserved::private_arm(hub, &p.host))
    {
        return Err(fail(
            "snapshot needs a linked runner, ledger and enrolled private ARM64 host",
        ));
    }
    Ok(())
}

pub(super) enum Route {
    Inspect,
    Save,
    Launch,
    Delete,
}

impl Route {
    pub(super) fn parse(path: &str) -> Option<Self> {
        Some(match path {
            "/v1/compute/snapshot" => Self::Inspect,
            "/v1/compute/snapshot/save" => Self::Save,
            "/v1/compute/snapshot/launch" => Self::Launch,
            "/v1/compute/snapshot/delete" => Self::Delete,
            _ => return None,
        })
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
        let Some(p) = hub
            .snapshot
            .as_ref()
            .filter(|p| p.runner == actor && reserved::linked(roster, actor, &p.owner))
        else {
            return denied();
        };
        let Some(writer) = &hub.writer else {
            return failed();
        };
        if matches!(self, Self::Inspect) {
            if method != "GET" || id.is_some() || !raw.is_empty() {
                return bad();
            }
            return Worker::open(hub, p)
                .and_then(|w| w.inspect())
                .map_or_else(failed, |s| reply(200, json!(s)));
        }
        let Some(request) = id.filter(|k| method == "POST" && key(k)) else {
            return bad();
        };
        let result = match self {
            Self::Inspect => unreachable!(),
            Self::Save => {
                let Some(c) = Save::parse(raw) else {
                    return bad();
                };
                if c.snapshot_id != p.snapshot_id {
                    return denied();
                }
                Worker::open(hub, p).and_then(|w| w.save(writer, &c, request))
            }
            Self::Delete | Self::Launch => {
                let Some(c) = Select::parse(raw) else {
                    return bad();
                };
                if c.snapshot_id != p.snapshot_id {
                    return denied();
                }
                let Some(w) = Worker::open(hub, p) else {
                    return failed();
                };
                if matches!(self, Self::Launch) {
                    return w.launch(writer, roster[actor].quota, &c, request);
                }
                w.delete(writer, &c, request)
            }
        };
        match result {
            Some(s) => reply(200, json!({"request_id":request,"snapshot":s})),
            None => error(
                409,
                "snapshot change unconfirmed, inspect the original request before proceeding",
            ),
        }
    }
}

fn report(v: &Value, p: &Policy) -> Option<Slot> {
    let slot = Slot::checked(&v["snapshot"], &p.snapshot_id)?;
    (*v == json!({"protocol":VERSION,"policy":p,"snapshot":slot})).then_some(slot)
}

fn nano(v: &Value) -> bool {
    v["runtime"] == "firecracker"
        && v["image"] == "ubuntu:24.04"
        && v["network"] == "none"
        && v["vcpu"] == 1
        && v["memory_mib"] == 512
        && v["disk_mib"] == 1024
        && v["disk_allocated_bytes"]
            .as_u64()
            .is_some_and(|b| b >= 1 << 30)
        && v.get("error").is_none()
}

fn stopped(v: &Value, c: &Save, name: &str, host: &str, at: u64) -> bool {
    nano(v)
        && v.get("host").is_none_or(|h| h == host)
        && v.get("arch").is_none_or(|x| x == "arm64")
        && v.get("trust").is_none_or(|x| x == "private")
        && v["id"] == c.cell_id
        && v["name"] == name
        && v["state"] == "stopped"
        && v["generation"] == c.generation
        && v["expires_at"] == c.expires_at
        && c.expires_at > at
}

struct Worker<'a> {
    hub: &'a Hub,
    policy: &'a Policy,
    epoch: Arc<()>,
    until: Instant,
}

impl<'a> Worker<'a> {
    fn open(hub: &'a Hub, policy: &'a Policy) -> Option<Self> {
        let epoch = hub
            .sessions
            .lock()
            .ok()?
            .get(&policy.host)?
            .stream_epoch
            .clone();
        Some(Self {
            hub,
            policy,
            epoch,
            until: Instant::now() + Duration::from_secs(25),
        })
    }

    fn send(&self, args: &[&str]) -> Option<Value> {
        let v = live::send_before(
            self.hub,
            &self.policy.host,
            &self.epoch,
            args,
            self.until,
            |job| {
                job.advisory = true;
                job.until = Instant::now() + Duration::from_millis(500);
            },
        )?;
        (Instant::now() < self.until).then_some(v)
    }

    fn slot(&self, verb: &str, tail: &[&str]) -> Option<Slot> {
        let p = self.policy;
        let mut args = vec![VERSION, verb, &p.runner, &p.owner, &p.host, &p.snapshot_id];
        args.extend_from_slice(tail);
        report(&self.send(&args)?, p)
    }

    fn inspect(&self) -> Option<Slot> {
        self.slot("status", &[])
    }

    fn save(&self, w: &pg::Writer, c: &Save, request: &str) -> Option<Slot> {
        let p = self.policy;
        let target = w.snapshot_source(p, c)?;
        let prior = self.inspect()?;
        if prior.revision != c.revision
            || prior.source.is_some()
            || prior.last_request_id.as_deref() == Some(request)
        {
            return None;
        }
        let reference = format!("{}@{}", c.cell_id, c.generation);
        if !stopped(
            &self.send(&["status", &reference])?,
            c,
            target.name(),
            &p.host,
            live::clock()?,
        ) {
            return None;
        }
        w.change_snapshot(p, Mutation::Save(&target, c), request, || {
            let started = live::clock()?;
            if started >= c.expires_at {
                return None;
            }
            let slot = self.slot(
                "save",
                &[
                    &c.revision.to_string(),
                    request,
                    &reference,
                    target.name(),
                    &c.expires_at.to_string(),
                ],
            )?;
            let at = live::clock()?;
            let source = slot.source.as_ref()?;
            (started <= at
                && source.created_at >= started.saturating_sub(5)
                && source.created_at <= at.checked_add(5)?
                && source.expires_at > at)
                .then_some(slot)
        })
    }

    fn delete(&self, w: &pg::Writer, c: &Select, request: &str) -> Option<Slot> {
        let prior = self.inspect()?;
        if prior.revision != c.revision
            || prior.source.is_none()
            || prior.last_request_id.as_deref() == Some(request)
        {
            return None;
        }
        w.change_snapshot(self.policy, Mutation::Delete(c), request, || {
            self.slot("delete", &[&c.revision.to_string(), request])
        })
    }
}
