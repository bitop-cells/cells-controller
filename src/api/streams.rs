//! Short-lived observations of established streams. Receipts are available
//! independently, including after a worker or network approval goes away.
use super::*;
use cells_core::project::network::Policy;
use pg::{connections::StreamTarget, projects::Error};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub(super) const PATH: &str = "/v1/compute/streams";
const WAIT: Duration = Duration::from_millis(1500);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    streams: Vec<Reading>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reading {
    key: String,
    digest: String,
    counts: Vec<usize>,
}

struct Sample {
    epoch: Arc<()>,
    readings: BTreeMap<String, Vec<usize>>,
}

fn hosts(p: &Policy) -> BTreeSet<&str> {
    p.endpoints.iter().map(|e| e.host.as_str()).collect()
}

fn observable(target: &StreamTarget) -> bool {
    target.current
        && (hosts(&target.policy).len() == 1 || gateway::installed(&target.key, &target.policy))
}

// Reject the entire batch on ambiguity. An omitted grant is unknown, never zero.
fn parse(body: Value, wanted: &BTreeMap<&str, &Policy>) -> Option<BTreeMap<String, Vec<usize>>> {
    if !body["streams"].as_array()?.iter().all(Value::is_object) {
        return None;
    }
    let batch: Batch = serde_json::from_value(body).ok()?;
    let mut out = BTreeMap::new();
    for row in batch.streams {
        let policy = wanted.get(row.key.as_str())?;
        let digest: String = Sha256::digest(serde_json::to_vec(policy).ok()?)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if row.digest != digest || row.counts.len() != policy.rules.len() {
            return None;
        }
        let mut by_source = BTreeMap::new();
        let mut total = 0;
        for (count, rule) in row.counts.iter().zip(&policy.rules) {
            if *count > 10 {
                return None;
            }
            total += count;
            let source = by_source.entry(&rule.from).or_insert(0usize);
            *source += count;
            if *source > 10 || total > 16 {
                return None;
            }
        }
        if out.insert(row.key, row.counts).is_some() {
            return None;
        }
    }
    Some(out)
}

fn probe<'a>(hub: &Hub, targets: &'a [StreamTarget]) -> BTreeMap<&'a str, Sample> {
    let mut requests: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
    for target in targets.iter().filter(|t| observable(t)) {
        for host in hosts(&target.policy) {
            requests
                .entry(host)
                .or_default()
                .insert(target.key.as_str(), &target.policy);
        }
    }
    let mut pending = Vec::new();
    let start = Instant::now();
    // Use the existing advisory slot on each idle link. No reconciliation,
    // retry, or database/session lock across the wait for any worker.
    if let Ok(mut sessions) = hub.sessions.lock() {
        for (host, wanted) in requests {
            let Some(session) = sessions.get_mut(host) else {
                continue;
            };
            let mut args = vec!["project-streams"];
            args.extend(wanted.keys().copied());
            let (tx, rx) = mpsc::sync_channel(1);
            let (mut job, _) = Job::new(&args, true, tx, start);
            // End the API wait independently. A late reply must not tear down
            // a healthy control session or revive an expired observation.
            job.read_timeout = LINK_READ;
            if session.submit(job).is_ok() {
                pending.push((host, session.stream_epoch.clone(), wanted, rx));
            }
        }
    }
    let mut samples = BTreeMap::new();
    for (host, epoch, wanted, rx) in pending {
        if let Ok(Ok(body)) = rx.recv_timeout(WAIT.saturating_sub(start.elapsed()))
            && let Some(readings) = parse(body, &wanted)
        {
            samples.insert(host, Sample { epoch, readings });
        }
    }
    samples
}

// Each half of a split stream is counted on its own worker. All workers must
// agree, even on zero. A new session, intervening lifecycle operation or
// replacement grant invalidates a sample rather than inheriting its counts.
fn counts<'a>(
    target: &StreamTarget,
    initial: &[StreamTarget],
    sessions: &HashMap<String, Session>,
    samples: &'a BTreeMap<&str, Sample>,
) -> Option<&'a [usize]> {
    if !initial.contains(target) || !observable(target) {
        return None;
    }
    let mut result = None;
    for host in hosts(&target.policy) {
        let sample = samples.get(host)?;
        if !Arc::ptr_eq(&sample.epoch, &sessions.get(host)?.stream_epoch) {
            return None;
        }
        let local = sample.readings.get(&target.key)?.as_slice();
        if result.is_some_and(|previous| previous != local) {
            return None;
        }
        result = Some(local);
    }
    result
}

fn project(p: &Policy, counts: Option<&[usize]>) -> Value {
    let rules: Vec<_> = p
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| json!({"from":r.from, "to":r.to, "port":r.port, "open":counts.map(|v| v[i])}))
        .collect();
    json!({"name":p.project.name,"revision":p.project.revision,"expires_at":p.expires_at,"rules":rules})
}

fn read(hub: &Hub, actor: &str, owner: &str, approved: bool) -> Result<Value, Error> {
    let writer = hub.writer.as_ref().ok_or(Error::Unavailable)?;
    let (at, initial) = writer.stream_targets(actor, owner)?;
    if !approved || !initial.iter().any(observable) {
        let projects: Vec<_> = initial.iter().map(|t| project(&t.policy, None)).collect();
        return Ok(json!({"observed_at":at, "projects":projects}));
    }
    let start = Instant::now();
    let samples = probe(hub, &initial);
    let (at, latest) = writer.stream_targets(actor, owner)?;
    let sessions = hub.sessions.lock().ok();
    let projects: Vec<_> = latest
        .iter()
        .map(|target| {
            let reading = sessions
                .as_ref()
                .filter(|_| start.elapsed() < Duration::from_secs(3))
                .and_then(|s| counts(target, &initial, s, &samples));
            project(&target.policy, reading)
        })
        .collect();
    Ok(json!({"observed_at":at, "projects":projects}))
}

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    account: &Account,
    method: &str,
    key: Option<&str>,
    body: &[u8],
) -> Answer {
    let Some(owner) = account.project_owner(actor) else {
        return denied();
    };
    if method != "GET" || key.is_some() || !body.is_empty() {
        return bad();
    }
    match read(hub, actor, owner, account.project_runner()) {
        Ok(value) => reply(200, value),
        Err(Error::Denied) => denied(),
        Err(_) => failed(),
    }
}

#[cfg(test)]
mod tests;
