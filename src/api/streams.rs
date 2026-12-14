//! Short-lived observations of established streams. Receipts are available
//! independently, including after a worker or network approval goes away.
use super::*;
use cells_core::project::network::Policy;
use pg::{connections::StreamTarget, projects::Error};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub(super) const PATH: &str = "/v1/compute/streams";
pub(super) const WORKSPACE_PATH: &str = "/v1/workspace/streams";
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
    target.confirmed
        && target.current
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
            // Each worker accepts at most eight grant keys. A member can
            // own several runners. Never truncate their batch or queue a
            // second request behind the first one on the control link.
            if wanted.len() > pg::projects::LIMIT {
                continue;
            }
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

struct Observed {
    at: u64,
    targets: Vec<StreamTarget>,
    readings: BTreeMap<String, Vec<usize>>,
}

// Both API projections use the same worker observations. Approval gates
// sampling, not receipt discovery. Keep the requests scoped to a single
// authenticated owner and never cache a reading across requests.
fn observe(
    hub: &Hub,
    snapshot: impl Fn() -> Result<(u64, Vec<StreamTarget>), Error>,
    approved: impl Fn(&str) -> bool,
) -> Result<Observed, Error> {
    let (at, mut initial) = snapshot()?;
    for target in &mut initial {
        target.current &= approved(&target.policy.runner);
    }
    let mut readings = BTreeMap::new();
    if !initial.iter().any(observable) {
        return Ok(Observed {
            at,
            targets: initial,
            readings,
        });
    }
    let start = Instant::now();
    let samples = probe(hub, &initial);
    let (at, targets) = snapshot()?;
    if let Ok(sessions) = hub.sessions.lock() {
        for target in &targets {
            if start.elapsed() < Duration::from_secs(3)
                && approved(&target.policy.runner)
                && let Some(values) = counts(target, &initial, &sessions, &samples)
            {
                readings.insert(target.key.clone(), values.to_vec());
            }
        }
    }
    Ok(Observed {
        at,
        targets,
        readings,
    })
}

fn read(hub: &Hub, actor: &str, owner: &str, approved: bool) -> Result<Value, Error> {
    let writer = hub.writer.as_ref().ok_or(Error::Unavailable)?;
    let view = observe(hub, || writer.stream_targets(actor, owner), |_| approved)?;
    let projects: Vec<_> = view
        .targets
        .iter()
        .map(|t| project(&t.policy, view.readings.get(&t.key).map(Vec::as_slice)))
        .collect();
    Ok(json!({"observed_at":view.at, "projects":projects}))
}

// A member receives only the receipt and a total. Do not forward endpoints,
// rules, request keys, worker names or per-connection data to the portal.
fn summaries(owner: &str, runners: &[String], view: Observed) -> Result<Value, Error> {
    let mut groups: BTreeMap<_, Vec<Value>> =
        runners.iter().map(|name| (name, Vec::new())).collect();
    for target in view.targets {
        let p = target.policy;
        if p.owner != owner || p.expires_at <= view.at {
            return Err(Error::Unavailable);
        }
        let group = groups.get_mut(&p.runner).ok_or(Error::Unavailable)?;
        let open = view
            .readings
            .get(&target.key)
            .map(|counts| counts.iter().sum::<usize>());
        group.push(json!({"name":p.project.name,"revision":p.project.revision,
            "state":if target.confirmed {"confirmed"} else {"unconfirmed"},
            "expires_at":p.expires_at,"open":open}));
    }
    let agents: Vec<_> = groups
        .into_iter()
        .map(|(name, projects)| json!({"name":name,"projects":projects}))
        .collect();
    Ok(json!({"task_owner":owner,"observed_at":view.at,"agents":agents}))
}

pub(super) fn workspace(
    hub: &Hub,
    writer: &pg::Writer,
    owner: &str,
    agents: &[pg::WorkspaceAgent],
    roster: &Roster,
) -> Result<Value, Error> {
    // workspace_agents derives this sorted list solely from the roster.
    let runners: Vec<_> = agents.iter().map(|agent| agent.name.clone()).collect();
    let view = observe(
        hub,
        || writer.workspace_stream_targets(owner, &runners),
        |name| {
            roster
                .get(name)
                .is_some_and(|a| a.project_owner(name) == Some(owner) && a.project_runner())
        },
    )?;
    summaries(owner, &runners, view)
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
