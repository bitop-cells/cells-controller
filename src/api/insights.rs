//! A member can inspect their own assignment, never a fleet account or a
//! chosen worker. Keep ledger events useful even without a current sample.
use super::*;
use pg::History;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const PREFIX: &str = "/v1/workspace/insights/";
const MAX_COUNTER: u64 = (1 << 53) - 1;
const WAIT: Duration = Duration::from_millis(1500);
const INTERVAL: Duration = Duration::from_secs(2);

struct Sample {
    epoch: Arc<()>,
    started: Instant,
    at: u64,
    raw: Value,
}

fn clock() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

// One existing managed stats command. Never reconcile inventory, fetch
// guest data, read fleet events or displace a lifecycle job in the queue.
fn probe(hub: &Hub, target: &History) -> Option<Sample> {
    let generation = target.running.filter(|n| (1..=MAX_COUNTER).contains(n))?;
    let reference = format!("{}@{generation}", target.cell_id);
    let (tx, rx) = mpsc::sync_channel(1);
    let started = Instant::now();
    // Both displayed timestamps come from the ledger clock. Use the
    // earlier snapshot as a conservative lower bound on observation time.
    let at = target.observed_at;
    if at.abs_diff(clock()?) > 5 || at < target.created_at {
        return None;
    }
    let (mut job, _) = Job::new(&["stats", &reference, "bounded-v1"], true, tx, started);
    // Only ask a link which bounds this local exchange to 1.2 seconds.
    // Shortening the TLS timeout instead would tear down the control link
    // and unrelated projects when a supervisor takes too long.
    job.read_timeout = LINK_READ;
    job.until = started + Duration::from_millis(500);
    let epoch = {
        let mut sessions = hub.sessions.lock().ok()?;
        let session = sessions.get_mut(&target.host)?;
        if !matches!(session.stats, crate::StatsLink::Ready)
            || session
                .inventory
                .last_stats
                .is_some_and(|last| started.saturating_duration_since(last) < INTERVAL)
            || job.expired(Instant::now())
        {
            return None;
        }
        session.submit(job).ok()?;
        session.stats = crate::StatsLink::Sampling(None);
        session.inventory.last_stats = Some(started);
        session.stream_epoch.clone()
    };
    let raw = rx
        .recv_timeout(WAIT.saturating_sub(started.elapsed()))
        .ok()?
        .ok()?;
    if started.elapsed() >= WAIT {
        return None;
    }
    Some(Sample {
        epoch,
        started,
        at,
        raw,
    })
}

fn same_cell(a: &History, b: &History) -> bool {
    a.cell_id == b.cell_id
        && a.agent == b.agent
        && a.name == b.name
        && a.host == b.host
        && a.created_at == b.created_at
        && a.launch_key == b.launch_key
}

fn counters(s: &Sample, target: &History, now: u64) -> Option<Value> {
    let v = &s.raw;
    let generation = target.running?;
    let expires = v["expires_at"].as_u64()?;
    if v["id"] != target.cell_id
        || v["name"] != target.name
        || v["state"] != "running"
        || v["generation"].as_u64() != Some(generation)
        || !(1..=MAX_COUNTER).contains(&generation)
        || s.at < target.created_at
        || s.at > target.observed_at
        || target.observed_at - s.at > 5
        || s.at.abs_diff(now) > 5
        || s.started.elapsed() >= Duration::from_secs(3)
        || expires <= target.observed_at.max(now)
        || expires > s.at.saturating_add(86405)
        || expires > 253_402_300_799
    {
        return None;
    }
    let counter = |field: &str| v[field].as_u64().filter(|x| *x <= MAX_COUNTER);
    Some(
        json!({"generation":generation,"observed_at":s.at,"expires_at":expires,
            "cpu_usage_ns":counter("cpu_usage_ns")?,"host_memory_bytes":counter("host_memory_bytes")?,
            "host_tasks":counter("host_tasks")?}),
    )
}

fn project(
    hub: &Hub,
    owner: &str,
    first: &History,
    last: &History,
    sample: Option<&Sample>,
) -> Option<Value> {
    if !same_cell(first, last) || last.observed_at < first.observed_at {
        return None;
    }
    let metrics = sample.and_then(|s| {
        if first.running != last.running {
            return None;
        }
        let sessions = hub.sessions.lock().ok()?;
        let current = sessions.get(&last.host)?;
        if !Arc::ptr_eq(&current.stream_epoch, &s.epoch) {
            return None;
        }
        counters(s, last, clock()?)
    });
    Some(json!({"task_owner":owner,"observed_at":last.observed_at,
            "agent":last.agent,"cell_id":last.cell_id,"name":last.name,
            "created_at":last.created_at,"events":last.events,"truncated":last.truncated,"metrics":metrics}))
}

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    method: &str,
    id: &str,
    key: Option<&str>,
) -> Answer {
    if method != "GET" || !roster.get(actor).is_some_and(Account::member) {
        return denied();
    }
    if key.is_some() || !valid_id(id) {
        return bad();
    }
    let Ok(agents) = workspace_agents(actor, roster) else {
        return failed();
    };
    let Some(writer) = &hub.writer else {
        return failed();
    };
    let history = || writer.cell_history(actor, &agents, id);
    let absent = || error(404, "Cell unavailable");
    let first = match history() {
        Ok(Some(h)) => h,
        Ok(None) => return absent(),
        Err(_) => return failed(),
    };
    let sample = probe(hub, &first);
    // Even a failed probe can cost 1.5 seconds. Recheck after the wait
    // without holding a database connection or a worker lock across I/O.
    let last = match history() {
        Ok(Some(h)) => h,
        Ok(None) => return absent(),
        Err(_) => return failed(),
    };
    project(hub, actor, &first, &last, sample.as_ref()).map_or_else(absent, |v| reply(200, v))
}

#[cfg(test)]
mod tests;
