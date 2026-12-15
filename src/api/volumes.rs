//! One independently configured, private worker disk. No caller chooses a
//! host, runner, account, mount location, capacity or provisioning action.
use super::*;
use cells_core::volume::{Action, Change, Policy, VERSION, Volume, key};
use std::os::unix::fs::MetadataExt;

pub(crate) fn load(dir: &Path) -> io::Result<Option<Policy>> {
    let path = dir.join("volume.json");
    let meta = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || meta.uid() != dir.metadata()?.uid()
        || meta.len() > 512
    {
        return Err(fail("invalid volume policy file"));
    }
    Policy::parse(&fs::read(path)?)
        .map(Some)
        .ok_or_else(|| fail("invalid volume policy"))
}

fn linked(policy: &Policy, roster: &Roster) -> bool {
    roster
        .get(&policy.runner)
        .is_some_and(|a| a.dedicated_runner() && a.compute_owner.as_ref() == Some(&policy.owner))
        && roster.get(&policy.owner).is_some_and(Account::member)
}

pub(super) fn validate(hub: &Hub, roster: &Roster) -> io::Result<()> {
    if let Some(policy) = &hub.volume
        && (hub.writer.is_none()
            || !linked(policy, roster)
            || !hub
                .sites
                .as_ref()
                .and_then(|s| s.get(&policy.host))
                .is_some_and(|s| s["arch"] == "arm64" && s["trust"] == "private"))
    {
        return Err(fail(
            "volume needs a linked runner, ledger and enrolled private ARM64 host",
        ));
    }
    Ok(())
}

pub(super) enum Route {
    Inspect,
    Change(Action),
}

impl Route {
    pub(super) fn parse(path: &str) -> Option<Self> {
        match path {
            "/v1/compute/volume" => Some(Self::Inspect),
            _ => Action::parse(path.strip_prefix("/v1/compute/volume/")?).map(Self::Change),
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
        let Some(policy) = hub
            .volume
            .as_ref()
            .filter(|p| p.runner == actor && linked(p, roster))
        else {
            return denied();
        };
        let Some(writer) = &hub.writer else {
            return failed();
        };
        match (self, method, id) {
            (Self::Inspect, "GET", None) if raw.is_empty() => {
                let result = Worker::open(hub, policy).and_then(|worker| worker.inspect());
                match result {
                    Some(v) => reply(200, json!(v)),
                    None => failed(),
                }
            }
            (Self::Change(action), "POST", Some(request)) if key(request) => {
                let Some(c) = Change::parse(raw) else {
                    return bad();
                };
                if c.volume_id != policy.volume_id {
                    return denied();
                }
                let result = Worker::open(hub, policy)
                    .and_then(|worker| worker.change(writer, action, &c, request));
                match result {
                    Some(v) => reply(200, json!({"request_id":request,"volume":v})),
                    None => error(
                        409,
                        "volume change unconfirmed; check the current revision and last request before proceeding",
                    ),
                }
            }
            _ => bad(),
        }
    }
}

struct Worker<'a> {
    hub: &'a Hub,
    policy: &'a Policy,
    epoch: Arc<()>,
    until: Instant,
}

fn report(value: &Value, policy: &Policy) -> Option<Volume> {
    let volume = Volume::checked(&value["volume"], &policy.volume_id)?;
    (*value == json!({"protocol":VERSION,"policy":policy,"volume":volume})).then_some(volume)
}

fn stopped(status: &Value, c: &Change, name: &str, host: &str, now: u64) -> bool {
    status.get("error").is_none()
        && status.get("host").is_none_or(|v| v == host)
        && status.get("arch").is_none_or(|v| v == "arm64")
        && status.get("trust").is_none_or(|v| v == "private")
        && status["id"] == c.cell_id
        && status["name"] == name
        && status["generation"] == c.generation
        && status["expires_at"] == c.expires_at
        && c.expires_at > now
        && status["state"] == "stopped"
        && status["network"] == "none"
        && status["image"] == "ubuntu:24.04"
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
            until: Instant::now() + Duration::from_secs(9),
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

    fn inspect(&self) -> Option<Volume> {
        let p = self.policy;
        let msg = self.send(&[
            VERSION,
            "status",
            &p.runner,
            &p.owner,
            &p.host,
            &p.volume_id,
        ])?;
        report(&msg, p)
    }

    fn change(&self, w: &pg::Writer, action: Action, c: &Change, request: &str) -> Option<Volume> {
        let p = self.policy;
        let target = w.volume_target(p, c)?;
        let v = self.inspect()?;
        if !v.permits(action, c) || v.last_request_id.as_deref() == Some(request) {
            return None;
        }
        let reference = format!("{}@{}", c.cell_id, c.generation);
        let status = self.send(&["status", &reference])?;
        if !stopped(&status, c, target.name(), &p.host, live::clock()?) {
            return None;
        }
        w.change_volume(p, &target, action, c, request, || {
            if live::clock()? >= c.expires_at {
                return None;
            }
            let reply = self.send(&[
                VERSION,
                action.name(),
                &p.runner,
                &p.owner,
                &p.host,
                &p.volume_id,
                &c.revision.to_string(),
                &reference,
                target.name(),
                &c.expires_at.to_string(),
                request,
            ])?;
            report(&reply, p)
        })
    }
}

#[cfg(test)]
mod tests;
