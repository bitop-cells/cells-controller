//! Validate the lease on the same authenticated worker that will receive
//! the command. The PostgreSQL admission decision runs at dequeue.
use super::*;
use cells_core::handoff::{ExecReply, Receipt};
use pg::handoff::Target;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub(super) struct Live {
    pub(super) target: Target,
    epoch: Arc<()>,
    expires: u64,
    until: Instant,
}

impl Live {
    pub(super) fn check(
        hub: &Hub,
        w: &pg::Writer,
        p: &Pair,
        cid: &str,
        expires: u64,
    ) -> Result<Self, Error> {
        let begin = Instant::now();
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?;
        let left = Duration::from_secs(expires)
            .checked_sub(unix)
            .filter(|d| !d.is_zero() && *d <= Duration::from_secs(3600))
            .ok_or(Error::Denied)?;
        let target = w.handoff_target(p, cid)?;
        let epoch = hub
            .sessions
            .lock()
            .map_err(|_| Error::Unavailable)?
            .get(&p.host)
            .ok_or(Error::Unavailable)?
            .stream_epoch
            .clone();
        let reference = format!("{cid}@1");
        let until = begin + left.min(Duration::from_secs(6));
        let v = live::send_before(
            hub,
            &p.host,
            &epoch,
            &["status", &reference],
            until,
            |job| {
                job.advisory = true;
                job.read_timeout = Duration::from_secs(5);
            },
        )
        .ok_or(Error::Unavailable)?;
        if Instant::now() >= until
            || v.get("error").is_some()
            || v.get("host").is_some_and(|h| h != &p.host)
            || v.get("arch").is_some_and(|a| a != "arm64")
            || v.get("trust").is_some_and(|t| t != "private")
            || live::lease(
                &v,
                &reference,
                target.name(),
                "none",
                live::clock().ok_or(Error::Unavailable)?,
            ) != Some(expires)
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            target,
            epoch,
            expires,
            until: begin + left.min(Duration::from_secs(20)),
        })
    }

    pub(super) fn run(
        self,
        hub: &Hub,
        w: &pg::Writer,
        p: &Pair,
        change: Change,
        code: &str,
    ) -> Result<Value, Error> {
        let reference = format!("{}@1", self.target.cell());
        let claim = Arc::new(OnceLock::new());
        let dispatch = Dispatch {
            live: self.clone(),
            p: p.clone(),
            change,
            claim: claim.clone(),
        };
        let reply = live::send_before(
            hub,
            &p.host,
            &self.epoch,
            &["exec", &reference, code],
            self.until,
            |job| {
                job.handoff = Some(Box::new(dispatch));
                job.until = Instant::now() + Duration::from_secs(1);
                job.read_timeout = Duration::from_secs(17);
            },
        );
        let Some(pending) = claim.get() else {
            return Err(Error::Unavailable);
        };
        let Some((exit_code, output)) =
            reply.and_then(|v| response(&v, self.target.cell(), &p.host))
        else {
            // An interrupted request stays spent. Do not infer that the guest
            // did nothing from a timeout, a changed link or a corrupt reply.
            let _ = w.uncertain_handoff(p, &pending.request_id);
            return Err(Error::Unavailable);
        };
        let receipt = w.confirm_handoff(p, pending, exit_code)?;
        Ok(json!(ExecReply {
            receipt,
            untrusted_output: output
        }))
    }
}

fn response(v: &Value, cell: &str, host: &str) -> Option<(u8, String)> {
    if v["id"] != cell
        || v.get("host").is_some_and(|h| h != host)
        || v.as_object()?
            .keys()
            .any(|key| !matches!(key.as_str(), "id" | "output" | "exit_code" | "host"))
    {
        return None;
    }
    let code = u8::try_from(v["exit_code"].as_u64()?).ok()?;
    let output = v["output"].as_str().filter(|v| v.len() <= 8192)?;
    Some((code, output.to_owned()))
}

pub(crate) struct Dispatch {
    live: Live,
    p: Pair,
    change: Change,
    claim: Arc<OnceLock<Receipt>>,
}
impl Dispatch {
    pub(crate) fn admit(&self, hub: &Hub, alias: &str, job: &Job) -> bool {
        let Some(w) = &hub.writer else { return false };
        let Operation::Exec { command_sha256 } = &self.change.operation else {
            return false;
        };
        let [op, reference, code] = job.args.as_slice() else {
            return false;
        };
        let fresh = || {
            hub.sessions.lock().ok().is_some_and(|all| {
                all.get(alias)
                    .is_some_and(|s| Arc::ptr_eq(&self.live.epoch, &s.stream_epoch))
            }) && !job.expired(Instant::now())
                && Instant::now() < self.live.until
                && live::clock().is_some_and(|now| now < self.live.expires)
        };
        if alias != self.p.host
            || op != "exec"
            || *reference != format!("{}@1", self.live.target.cell())
            || !command(code)
            || *command_sha256 != digest(code.as_bytes())
            || !fresh()
        {
            return false;
        }
        let Ok(receipt) = w.handoff_apply(&self.p, &self.change, Some(&self.live.target)) else {
            return false;
        };
        if !fresh() {
            if w.cancel_unsent_handoff(&self.p, &receipt).is_err() {
                let _ = w.uncertain_handoff(&self.p, &receipt.request_id);
            }
            return false;
        }
        self.claim.set(receipt).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exec_requires_a_closed_receipt_for_the_authenticated_guest() {
        let v = json!({"id":"one","exit_code":17,"output":"demo"});
        assert_eq!(response(&v, "one", "worker"), Some((17, "demo".into())));
        for (k, value) in [
            ("error", json!(null)),
            ("id", json!("two")),
            ("host", json!("other")),
            ("output", json!("a".repeat(8193))),
            ("exit_code", json!(256)),
            ("exit_code", json!(true)),
            ("output", json!(null)),
        ] {
            let mut changed = v.clone();
            changed[k] = value;
            assert_eq!(response(&changed, "one", "worker"), None);
        }
    }
}
