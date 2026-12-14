//! Fixed internal worker commands only. Neither the caller nor a guest
//! selects a host, Cell, generation, deadline or worker socket.
use super::*;
use cells_core::project::{
    label,
    network::{Endpoint, Policy, Rule, valid_rules},
};
use pg::projects::Error;
use std::collections::BTreeSet;

pub(super) const PATH: &str = "/v1/compute/connections";
// Serialize open/withdraw dispatches. A close may never overtake an open
// between its committed intent and admission to the worker's command queue.
static DISPATCH: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
struct Reservation(String);
impl Reservation {
    fn enter(actor: &str, name: &str) -> Result<Self, Error> {
        let scoped = format!("{actor}/{name}");
        if !DISPATCH
            .lock()
            .map_err(|_| Error::Unavailable)?
            .insert(scoped.clone())
        {
            return Err(Error::Conflict);
        }
        Ok(Self(scoped))
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Ok(mut in_flight) = DISPATCH.lock() {
            in_flight.remove(&self.0);
        }
    }
}
#[test]
fn busy_projects_do_not_block_other_withdrawals() {
    let active = Reservation::enter("runner", "alpha").unwrap();
    assert!(matches!(
        Reservation::enter("runner", "alpha"),
        Err(Error::Conflict)
    ));
    assert!(Reservation::enter("runner", "beta").is_ok());
    assert!(Reservation::enter("other", "alpha").is_ok());
    drop(active);
    assert!(Reservation::enter("runner", "alpha").is_ok());
}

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
fn apply(hub: &Hub, actor: &str, owner: &str, key: &str, c: Change) -> Result<Value, Error> {
    let _lock = Reservation::enter(actor, &c.name)?;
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
    // Anchor to the same primary clock as the durable hold. Reserve a
    // second inside the requested lifetime for worker clock rounding.
    let issued_at = writer
        .connection_time()?
        .checked_sub(1)
        .ok_or(Error::Unavailable)?;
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
        && writer.project_network_current(actor, owner, &p) == Ok(true);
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
    if method != "POST" {
        return denied();
    }
    let Some(key) = key.filter(|k| valid_hex(k)) else {
        return bad();
    };
    let Ok(c) = serde_json::from_slice::<Change>(body) else {
        return bad();
    };
    if c.seconds != 0 && !account.project_runner() {
        return denied();
    }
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
