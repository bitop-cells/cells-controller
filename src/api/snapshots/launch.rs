//! Only the final, already placed run changes on the wire. The ledger, quota
//! admission, occupied-name check and scheduler all see a normal isolated run.
use super::*;

#[cfg(test)]
mod tests;

const PROFILE: &[&str] = &[
    "--class",
    "nano",
    "--image",
    "ubuntu:24.04",
    "--ttl",
    "300",
    "--network",
    "none",
];

fn unknown() -> Value {
    json!({"error":"snapshot launch unconfirmed"})
}

fn failure(err: Value) -> Value {
    // The worker envelope decoder strips any remote not_sent field. Only
    // expiry in the local job queue provides this proof after submission.
    if err["not_sent"] == true {
        super::unsent(Some("run"), unknown())
    } else {
        unknown()
    }
}

fn check_receipt(
    raw: &Value,
    p: &Policy,
    selected: &Slot,
    request: &str,
    started: u64,
    now: u64,
) -> Option<Value> {
    let mut cell = raw["cell"].clone();
    let image = selected.source.as_ref()?;
    let cid = cell["id"].as_str()?;
    let expires = cell["expires_at"].as_u64()?;
    if !key(request)
        || !selected.valid()
        || selected.snapshot_id != p.snapshot_id
        || *raw
            != json!({"protocol":VERSION,"policy":p,"snapshot":selected,"request_id":request,"cell":cell})
        || !cid.strip_prefix("c-").is_some_and(key)
        || cid == image.cell_id
        || cell["name"] != format!("sandbox-{}", &request[..12])
        || !nano(&cell)
        || cell["state"] != "running"
        || cell["generation"] != 1
        || cell["max_run_seconds"] != 300
        || now < started
        || expires < started.checked_add(295)?
        || expires <= now
        || expires > now.checked_add(305)?
        || cell.as_object()?.keys().any(|s| {
            !matches!(
                s.as_str(),
                "id" | "name"
                    | "runtime"
                    | "image"
                    | "state"
                    | "network"
                    | "generation"
                    | "expires_at"
                    | "vcpu"
                    | "memory_mib"
                    | "disk_mib"
                    | "disk_allocated_bytes"
                    | "max_run_seconds"
            )
        })
    {
        return None;
    }
    cell["snapshot_id"] = json!(p.snapshot_id);
    cell["revision"] = json!(selected.revision);
    cell["sha256"] = json!(image.sha256);
    cell["arch"] = json!("arm64");
    cell["trust"] = json!("private");
    Some(cell)
}

impl Worker<'_> {
    pub(super) fn launch(
        &self,
        writer: &pg::Writer,
        quota: u16,
        c: &Select,
        request: &str,
    ) -> Answer {
        let p = self.policy;
        let Some(slot) = self.inspect().filter(|s| s.revision == c.revision) else {
            return error(409, "snapshot unavailable");
        };
        let Some(image) = &slot.source else {
            return failed();
        };
        if !live::clock()
            .is_some_and(|at| image.created_at <= at.saturating_add(5) && image.expires_at > at)
        {
            return error(409, "snapshot expired or clock unavailable");
        }
        let Some(path) = env::var_os("CELLS_PG_DIR") else {
            return failed();
        };
        let name = format!("sandbox-{}", &request[..12]);
        let mut command = vec!["request", request, "run", &name];
        command.extend_from_slice(PROFILE);
        command.extend(["--arch", "arm64", "--trust", "private"]);
        let send = |alias: &str, cmd: &[&str]| {
            if alias != p.host {
                return Err(unsent(cmd.first().copied(), unknown()));
            }
            match cmd {
                ["inspect"] | ["list"] => self.hub.send(alias, cmd),
                ["run", n, flags @ ..] if *n == name && flags == PROFILE => {
                    if !writer.bind_snapshot_launch(p, &slot, request) {
                        return Err(unsent(Some("run"), unknown()));
                    }
                    self.boot(&slot, request)
                }
                _ => Err(unsent(cmd.first().copied(), unknown())),
            }
        };
        let router = Router {
            dir: &self.hub.state,
            hosts: &self.hub.hosts,
            send: &send,
            legacy: None,
        };
        writer.check();
        let response = pg::operate(
            Path::new(&path),
            &command,
            Some(&p.host),
            &router,
            self.hub.sites.as_ref(),
            (&p.runner, quota),
        );
        match response {
            Ok(value) => reply(200, value),
            Err(e)
                if matches!(
                    e["error"].as_str(),
                    Some("quota exceeded" | "launches paused")
                ) =>
            {
                error(429, "allocation unavailable")
            }
            Err(_) => error(409, "inspect the original launch request before proceeding"),
        }
    }

    fn boot(&self, slot: &Slot, request: &str) -> Reply {
        let unsent = || super::unsent(Some("run"), unknown());
        let p = self.policy;
        let image = slot.source.as_ref().ok_or_else(unsent)?;
        let (tx, rx) = mpsc::sync_channel(1);
        let (job, wait) = Job::new(
            &[
                VERSION,
                "launch",
                &p.runner,
                &p.owner,
                &p.host,
                &p.snapshot_id,
                &slot.revision.to_string(),
                request,
                &image.sha256,
                "--arch",
                "arm64",
            ],
            false,
            tx,
            Instant::now(),
        );
        let started;
        {
            let mut sessions = self.hub.sessions.lock().map_err(|_| unsent())?;
            let session = sessions.get_mut(&p.host).ok_or_else(unsent)?;
            started = live::clock().ok_or_else(unsent)?;
            if !Arc::ptr_eq(&session.stream_epoch, &self.epoch)
                || Instant::now() >= self.until
                || started >= image.expires_at
            {
                return Err(unsent());
            }
            session.submit(job).map_err(|_| unsent())?;
        }
        // The serial loop invalidates cached observations and rotates the epoch
        // for this run. Correlate by this one reply channel and the full key.
        let raw = rx
            .recv_timeout(wait)
            .map_err(|_| unknown())?
            .map_err(failure)?;
        check_receipt(
            &raw,
            p,
            slot,
            request,
            started,
            live::clock().ok_or_else(unknown)?,
        )
        .ok_or_else(unknown)
    }
}
