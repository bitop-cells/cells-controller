//! One status observation and at most one generation-qualified command on
//! the same authenticated serial worker link.
use super::*;
use cells_core::schedule::Run;

fn reference(plan: &Plan) -> String {
    format!("{}@{}", plan.cell_id, plan.generation)
}

pub(super) fn matches(status: &Value, b: &Binding, name: &str, now: u64) -> bool {
    status.get("host").is_none_or(|h| h == &b.host)
        && live::lease(status, &reference(&b.plan), name, "none", now) == Some(b.plan.expires_at)
}

pub(super) fn probe(hub: &Hub, w: &pg::Writer, b: &Binding) -> Result<Arc<()>, Error> {
    if !hub
        .schedule
        .get()
        .is_some_and(|a| a.binding == *b && a.approved(hub))
    {
        return Err(Error::Denied);
    }
    let name = w.schedule_target(b)?;
    let epoch = hub
        .sessions
        .lock()
        .map_err(|_| Error::Unavailable)?
        .get(&b.host)
        .ok_or(Error::Unavailable)?
        .stream_epoch
        .clone();
    let target = reference(&b.plan);
    let until = Instant::now() + Duration::from_secs(6);
    let v = live::send_before(hub, &b.host, &epoch, &["status", &target], until, |job| {
        job.advisory = true;
        job.read_timeout = Duration::from_secs(5);
    })
    .ok_or(Error::Unavailable)?;
    if Instant::now() >= until || !matches(&v, b, &name, live::clock().ok_or(Error::Unavailable)?) {
        return Err(Error::Denied);
    }
    Ok(epoch)
}

pub(super) fn tick(hub: &Hub, w: &pg::Writer, a: &Authority) {
    let b = &a.binding;
    let Ok(Some(slot)) = w.schedule_due(b) else {
        return;
    };
    let epoch = match probe(hub, w, b) {
        Ok(epoch) => epoch,
        Err(Error::Denied | Error::Conflict) => {
            // A confirmed change to the original assignment, boot or lease
            // invalidates all future work, even if the name is later reused.
            let _ = w.block_schedule(b, slot.number);
            return;
        }
        // A disconnected worker cannot consume a slot. The database will
        // skip it if the worker cannot be reached during the open window.
        Err(_) => return,
    };
    let job = Dispatch {
        epoch: epoch.clone(),
        slot,
    };
    let target = reference(&b.plan);
    let now = Instant::now();
    // The worker queue settles the claim even if this local waiter goes away.
    let _ = live::send_before(
        hub,
        &b.host,
        &epoch,
        &["exec", &target, &a.code],
        now + Duration::from_secs(20),
        |j| {
            // Never take the waiting position away from lifecycle requests.
            j.advisory = true;
            j.schedule = Some(Box::new(job));
            j.until = now + Duration::from_secs(1);
            j.read_timeout = Duration::from_secs(17);
        },
    );
}

pub(crate) struct Dispatch {
    epoch: Arc<()>,
    slot: Run,
}

pub(super) fn exit_code(value: &Value, b: &Binding) -> Option<u8> {
    if value["id"] != b.plan.cell_id
        || value.get("host").is_some_and(|h| h != &b.host)
        || value
            .as_object()?
            .keys()
            .any(|k| !matches!(k.as_str(), "host" | "id" | "exit_code" | "output"))
        || value["output"].as_str()?.len() > 8192
    {
        return None;
    }
    u8::try_from(value["exit_code"].as_u64()?).ok()
}

impl Dispatch {
    fn current(&self, hub: &Hub, alias: &str) -> bool {
        hub.sessions.lock().ok().is_some_and(|sessions| {
            sessions
                .get(alias)
                .is_some_and(|s| Arc::ptr_eq(&self.epoch, &s.stream_epoch))
        })
    }

    pub(crate) fn execute(
        &self,
        hub: &Hub,
        alias: &str,
        job: &Job,
        exchange: &mut impl FnMut(&[String], Duration) -> io::Result<Reply>,
    ) -> io::Result<Reply> {
        let denied = || Err(json!({"error":"recurring check unavailable"}));
        let (Some(w), Some(a)) = (&hub.writer, hub.schedule.get()) else {
            return Ok(denied());
        };
        let b = &a.binding;
        let p = &b.plan;
        let [verb, target, code] = job.args.as_slice() else {
            return Ok(denied());
        };
        let open =
            self.slot.due_at..(self.slot.due_at + p.interval_seconds.min(15)).min(p.expires_at);
        let fresh = || {
            !job.expired(Instant::now())
                && self.current(hub, alias)
                && live::clock().is_some_and(|now| open.contains(&now))
        };
        if alias != b.host
            || verb != "exec"
            || *target != reference(p)
            || *code != a.code
            || !a.approved(hub)
            || !fresh()
        {
            return Ok(denied());
        }
        let Ok(id) = w.admit_schedule(b, self.slot.number, fresh) else {
            return Ok(denied());
        };
        if !fresh() {
            // The slot is already spent. Never turn it back into pending.
            a.finish(w, &id, None);
            return Ok(denied());
        }
        let until = Instant::now() + job.read_timeout;
        let response = exchange(&job.args, job.read_timeout);
        let exit = response
            .as_ref()
            .ok()
            .and_then(|reply| reply.as_ref().ok())
            .filter(|_| {
                Instant::now() < until
                    && self.current(hub, alias)
                    && live::clock().is_some_and(|now| now < p.expires_at)
            })
            .and_then(|value| exit_code(value, b));
        let settled = a.finish(w, &id, exit);
        // Propagate transport failure so the owner of the link disconnects.
        // Never forward response bytes, guest output or error text.
        let _ = response?;
        if settled && exit.is_some() {
            Ok(Ok(json!({"recorded":true})))
        } else {
            Ok(denied())
        }
    }
}
