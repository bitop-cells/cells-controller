//! Fixed internal worker commands only. Neither the caller nor a guest
//! selects a host, Cell, generation, deadline or worker socket.
use super::*;
use cells_core::project::{
    label,
    network::{Endpoint, Policy, Rule, valid_rules},
};
use pg::projects::Error;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const PATH: &str = "/v1/compute/connections";
// Serialize open/withdraw dispatches. A close may never overtake an open
// between its committed intent and admission to the worker's command queue.
static DISPATCH: Mutex<()> = Mutex::new(());

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    name: String,
    revision: u64,
    seconds: u64,
    rules: Vec<Rule>,
}
impl Change {
    fn valid(&self) -> bool {
        label(&self.name)
            && (1..(1_u64 << 53)).contains(&self.revision)
            && match self.seconds {
                0 => self.rules.is_empty(),
                5..=300 => !self.rules.is_empty() && self.rules.len() <= 32,
                _ => false,
            }
    }
    fn reply(&self, expires_at: u64) -> Value {
        json!({"name":self.name,"revision":self.revision,"rules":self.rules,"expires_at":expires_at})
    }
}
fn now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Error::Unavailable)
}

fn apply(hub: &Hub, actor: &str, owner: &str, key: &str, c: Change) -> Result<Value, Error> {
    let _lock = DISPATCH.try_lock().map_err(|_| Error::Unavailable)?;
    let writer = hub.writer.as_ref().ok_or(Error::Unavailable)?;
    if c.seconds == 0 {
        let (open, host) = writer.reserve_disconnect(key, actor, owner, &c.name, c.revision)?;
        let confirmed = hub
            .send(&host, &["project-close", &open])
            .is_ok_and(|v| v["key"] == open && v["active"] == false && v["host"] == host);
        writer.finish_connection(key, Some(&open), confirmed)?;
        return confirmed.then(|| c.reply(0)).ok_or(Error::Unavailable);
    }
    let project = writer
        .projects(actor, owner)?
        .into_iter()
        .find(|p| p.name == c.name && p.revision == c.revision)
        .ok_or(Error::Conflict)?;
    if !valid_rules(&project, &c.rules) {
        return Err(Error::Invalid);
    }
    let host = writer.connection_host(actor, owner, &project)?;
    let mut endpoints = Vec::new();
    for member in &project.members {
        let v = hub
            .send(&host, &["status", &member.cell_id])
            .map_err(|_| Error::Unavailable)?;
        if v["id"] != member.cell_id
            || v["host"] != host
            || v["state"] != "running"
            || v["network"] != "project"
            || v["image"] != "ubuntu:24.04"
        {
            return Err(Error::Conflict);
        }
        endpoints.push(Endpoint {
            cell_id: member.cell_id.clone(),
            host: host.clone(),
            generation: v["generation"].as_u64().ok_or(Error::Unavailable)?,
            expires_at: v["expires_at"].as_u64().ok_or(Error::Unavailable)?,
        });
    }
    let issued_at = now()?;
    let expires_at = issued_at + c.seconds;
    let p = Policy {
        owner: owner.into(),
        runner: actor.into(),
        project,
        issued_at,
        expires_at,
        endpoints,
        rules: c.rules.clone(),
    };
    if !p.valid() {
        return Err(Error::Conflict);
    }
    let raw = serde_json::to_string(&p).map_err(|_| Error::Unavailable)?;
    writer.reserve_connection(key, &p)?;
    let confirmed = hub
        .send(&host, &["project-open", key, &raw])
        .is_ok_and(|v| v["key"] == key && v["active"] == true && v["host"] == host)
        && writer.project_network_current(actor, owner, &p) == Ok(true)
        && now().is_ok_and(|t| (issued_at..expires_at).contains(&t));
    if !confirmed {
        // Best effort only. Retain the hold until a separately recorded
        // close is confirmed or the worker deadline has passed.
        let _ = hub.send(&host, &["project-close", key]);
    }
    writer.finish_connection(key, None, confirmed)?;
    confirmed
        .then(|| c.reply(expires_at))
        .ok_or(Error::Unavailable)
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
    if method != "POST" || !account.project_runner() {
        return denied();
    }
    let Some(key) = key.filter(|k| valid_hex(k)) else {
        return bad();
    };
    let Ok(c) = serde_json::from_slice::<Change>(body) else {
        return bad();
    };
    if !c.valid() {
        return bad();
    }
    match apply(hub, actor, owner, key, c) {
        Ok(v) => reply(200, v),
        Err(Error::Invalid) => bad(),
        Err(Error::Denied) => denied(),
        Err(Error::Recorded) => error(409, "request already recorded"),
        Err(Error::Conflict | Error::Full) => error(409, "project connection conflict"),
        Err(Error::Unavailable) => failed(),
    }
}
