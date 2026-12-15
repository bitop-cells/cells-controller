//! Advisory power and lease samples belong to the authenticated worker session.
//! The ledger alone determines which assignments the caller may see.
use super::*;
use cells_controller::pg::{WorkspaceAgent, Writer, tasks::Error};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) const PATH: &str = "/v1/workspace/observed";
const REFRESH: Duration = Duration::from_secs(10);
const MAX_AGE: Duration = Duration::from_secs(30);
const WAIT: Duration = Duration::from_millis(1500);
const LAST_SECOND: u64 = 253_402_300_799;

#[derive(Default)]
pub(super) struct Inventory {
    // A lifecycle change invalidates the old generation immediately.
    // Ordinary inventory reads must preserve this session's rate limit.
    #[cfg(feature = "insights")]
    pub(super) last_stats: Option<Instant>,
    // Limit cold reads even if a worker returns a malformed list or an error.
    attempted: Option<Instant>,
    sample: Option<Sample>,
}

struct Sample {
    started: Instant,
    time: u64,
    cells: HashMap<String, Power>,
}

struct Power {
    name: String,
    state: &'static str,
    generation: u64,
    expires_at: u64,
}

fn now() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

impl Sample {
    fn parse(started: Instant, time: u64, body: &Value) -> Option<Self> {
        let mut cells = HashMap::new();
        let mut ids = BTreeSet::new();
        let mut names = BTreeSet::new();
        let items = body.as_array()?;
        if items.len() > 1024 {
            return None;
        }
        for cell in items {
            let id = cell["id"].as_str()?;
            let name = cell["name"].as_str()?;
            if !ids.insert(id) || !names.insert(name) {
                return None;
            }
            if !name.starts_with("sandbox-") || name.len() != 20 || id.len() != 34 {
                continue;
            }
            let state = match cell["state"].as_str() {
                Some("running") => "running",
                Some("stopped") => "stopped",
                _ => continue,
            };
            let generation = cell["generation"].as_u64()?;
            let expires_at = cell["expires_at"].as_u64()?;
            if !(1..=9_007_199_254_740_991).contains(&generation) || expires_at > LAST_SECOND {
                continue;
            }
            cells.insert(
                id.to_owned(),
                Power {
                    name: name.to_owned(),
                    state,
                    generation,
                    expires_at,
                },
            );
        }
        Some(Self {
            started,
            time,
            cells,
        })
    }

    fn observation(&self, cell: &Value, at: u64) -> Option<Value> {
        let power = self.cells.get(cell["id"].as_str()?)?;
        if cell["name"] != power.name
            || cell["created_at"].as_u64()? > self.time
            || self.started.elapsed() >= MAX_AGE
            || at < self.time
            || at - self.time >= MAX_AGE.as_secs()
            || at.saturating_add(5) >= power.expires_at
        {
            return None;
        }
        Some(json!({"state":power.state,"generation":power.generation,
            "expires_at":power.expires_at,"observed_at":self.time}))
    }
}

// Called by the serial link loop before dispatch, even if the reply later
// goes missing. Only that loop can install a sample for its session.
pub(super) fn before(hub: &Hub, alias: &str, args: &[String]) -> Option<(Instant, u64)> {
    let verb = args.first()?.as_str();
    #[cfg(feature = "snapshots")]
    let verb = if verb == "snapshot-v1" && args.get(1).is_some_and(|s| s == "launch") {
        "run"
    } else {
        verb
    };
    match verb {
        "list" if args.len() == 1 => Some((Instant::now(), now()?)),
        "start" | "stop" | "delete" | "create" | "run" | "clone" => {
            let mut sessions = hub.sessions.lock().ok()?;
            let session = sessions.get_mut(alias)?;
            session.inventory = Inventory::default();
            session.stream_epoch = Arc::new(());
            None
        }
        "project-open" | "project-close" | "project-split" => {
            hub.sessions.lock().ok()?.get_mut(alias)?.stream_epoch = Arc::new(());
            None
        }
        _ => None,
    }
}

pub(super) fn record(hub: &Hub, alias: &str, started: (Instant, u64), result: &Reply) {
    let sample = result
        .as_ref()
        .ok()
        .and_then(|data| Sample::parse(started.0, started.1, data));
    if let Ok(mut sessions) = hub.sessions.lock()
        && let Some(session) = sessions.get_mut(alias)
    {
        session.inventory.attempted = Some(started.0);
        session.inventory.sample = sample;
    }
}

fn refresh(hub: &Hub, hosts: &BTreeMap<String, String>) -> bool {
    // Never invoke Router::inventory, which reconciles ownership. Send one
    // fixed advisory list per relevant idle worker, concurrently. Hold no
    // session or database lock while waiting for a reply.
    let mut pending = Vec::new();
    let start = Instant::now();
    if let Ok(mut sessions) = hub.sessions.lock() {
        for host in hosts.values().collect::<BTreeSet<_>>() {
            let Some(session) = sessions.get_mut(host) else {
                continue;
            };
            if !session.waiting
                || session
                    .inventory
                    .attempted
                    .is_some_and(|t| t.elapsed() < REFRESH)
            {
                continue;
            }
            let (tx, rx) = mpsc::sync_channel(1);
            let (mut job, _) = Job::new(&["list"], true, tx, start);
            // The workspace deadline must not tear down an otherwise healthy
            // link while a slow worker finishes its normal inventory.
            job.read_timeout = super::LINK_READ;
            if session.submit(job).is_ok() {
                session.inventory.attempted = Some(start);
                pending.push(rx);
            }
        }
    }
    if pending.is_empty() {
        return false;
    }
    for rx in pending {
        let _ = rx.recv_timeout(WAIT.saturating_sub(start.elapsed()));
    }
    true
}

fn attach(hub: &Hub, snapshot: &mut Value, hosts: &BTreeMap<String, String>) -> Result<(), Error> {
    let Some(at) = now() else { return Ok(()) };
    let Ok(sessions) = hub.sessions.lock() else {
        return Ok(());
    };
    for agent in snapshot["agents"]
        .as_array_mut()
        .ok_or(Error::Unavailable)?
    {
        for cell in agent["cells"].as_array_mut().ok_or(Error::Unavailable)? {
            let host = hosts
                .get(cell["id"].as_str().ok_or(Error::Unavailable)?)
                .ok_or(Error::Unavailable)?;
            if let Some(sample) = sessions.get(host).and_then(|s| s.inventory.sample.as_ref())
                && let Some(observation) = sample.observation(cell, at)
            {
                cell["observation"] = observation;
            }
        }
    }
    Ok(())
}

pub(super) fn read(
    hub: &Hub,
    writer: &Writer,
    actor: &str,
    agents: &[WorkspaceAgent],
) -> Result<Value, Error> {
    let (mut snapshot, mut hosts) = writer.workspace_targets(actor, agents)?;
    if refresh(hub, &hosts) {
        // Releases and assignment changes may have committed during the wait.
        (snapshot, hosts) = writer.workspace_targets(actor, agents)?;
    }
    attach(hub, &mut snapshot, &hosts)?;
    Ok(snapshot)
}

#[cfg(test)]
mod tests;
