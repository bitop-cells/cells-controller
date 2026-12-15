//! A fresh lease and guest job must use the same authenticated worker link.
use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn clock() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

#[cfg(any(
    feature = "terminal",
    feature = "member",
    feature = "previews",
    feature = "schedules",
    feature = "handoff"
))]
pub(super) fn lease(
    status: &Value,
    reference: &str,
    name: &str,
    network: &str,
    now: u64,
) -> Option<u64> {
    let (id, generation) = reference.split_once('@')?;
    let end = status["expires_at"].as_u64()?;
    (status["id"] == id
        && status["name"] == name
        && status["image"] == "ubuntu:24.04"
        && status["state"] == "running"
        && status["network"] == network
        && matches!(network, "none" | "internet" | "project")
        && status["generation"] == generation.parse::<u64>().ok()?
        && end > now
        && end <= now.checked_add(3605)?)
    .then_some(end)
}

// Bind the status and guest jobs to one authenticated worker session.
// Never let a job migrate onto a replacement link between these two reads.
#[cfg(feature = "terminal")]
pub(super) fn send(hub: &Hub, host: &str, epoch: &Arc<()>, args: &[&str]) -> Option<Value> {
    send_with(hub, host, epoch, args, |_| {})
}

#[cfg(any(
    feature = "terminal",
    feature = "member",
    feature = "previews",
    feature = "lifecycle"
))]
pub(super) fn send_with(
    hub: &Hub,
    host: &str,
    epoch: &Arc<()>,
    args: &[&str],
    setup: impl FnOnce(&mut Job),
) -> Option<Value> {
    send_before(
        hub,
        host,
        epoch,
        args,
        Instant::now() + Duration::from_secs(9),
        setup,
    )
}

// Dropping a group of grants at sign-out shares one caller deadline.
// Never leave a queued request eligible after the caller budget is spent.
pub(super) fn send_before(
    hub: &Hub,
    host: &str,
    epoch: &Arc<()>,
    args: &[&str],
    until: Instant,
    setup: impl FnOnce(&mut Job),
) -> Option<Value> {
    let (tx, rx) = mpsc::sync_channel(1);
    let (mut job, _) = Job::new(args, false, tx, Instant::now());
    job.until = Instant::now() + Duration::from_secs(2);
    setup(&mut job);
    job.until = job.until.min(until);
    {
        let mut sessions = hub.sessions.lock().ok()?;
        let s = sessions.get_mut(host)?;
        if job.expired(Instant::now()) || !Arc::ptr_eq(epoch, &s.stream_epoch) {
            return None;
        }
        s.submit(job).ok()?;
    }
    // A slow exchange can finish after the caller times out. Never resubmit
    // it here, even when the job has a shorter link deadline.
    let v = rx
        .recv_timeout(until.saturating_duration_since(Instant::now()))
        .ok()?
        .ok()?;
    Arc::ptr_eq(epoch, &hub.sessions.lock().ok()?.get(host)?.stream_epoch).then_some(v)
}
