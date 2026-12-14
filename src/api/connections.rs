//! Fixed internal worker commands only. Neither the caller nor a guest
//! selects a host, Cell, generation, deadline or worker socket.
use super::*;
use cells_core::project::network::{
    ConnectionAction, ConnectionRequest, Endpoint, Policy, valid_rules,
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

fn reply_body(c: &ConnectionRequest, expires_at: u64) -> Value {
    json!({"name":c.name,"revision":c.revision,"rules":c.rules,"expires_at":expires_at})
}
/// `unconfirmed` is an open receipt only; neither state proves a live grant.
fn listing(observed_at: u64, held: Vec<pg::connections::Held>) -> Value {
    let connections: Vec<Value> = held
        .into_iter()
        .map(|h| {
            json!({"name":h.name,"revision":h.revision,"rules":h.rules,
                "expires_at":h.expires_at,
                "state":if h.confirmed {"confirmed"} else {"unconfirmed"}})
        })
        .collect();
    json!({"observed_at":observed_at,"connections":connections})
}
fn apply(
    hub: &Hub,
    actor: &str,
    owner: &str,
    key: &str,
    c: ConnectionRequest,
    action: ConnectionAction,
) -> Result<Value, Error> {
    let _lock = Reservation::enter(actor, &c.name)?;
    let writer = hub.writer.as_ref().ok_or(Error::Unavailable)?;
    if action == ConnectionAction::Withdraw {
        let (open, hosts) = writer.reserve_withdrawal(key, actor, owner, &c.name, c.revision)?;
        gateway::remove(&open)?;
        // Always attempt every worker, including after the first failure.
        let closed: Vec<_> = hosts
            .iter()
            .filter(|host| {
                hub.send(host, &["project-close", &open]).is_ok_and(|v| {
                    v["key"] == open && v["active"] == false && v["host"] == host.as_str()
                })
            })
            .cloned()
            .collect();
        let confirmed = closed == hosts;
        writer.finish_withdrawal(key, &open, &closed)?;
        return confirmed
            .then(|| reply_body(&c, 0))
            .ok_or(Error::Unavailable);
    }
    let project = writer
        .projects(actor, owner)?
        .into_iter()
        .find(|p| p.name == c.name && p.revision == c.revision)
        .ok_or(Error::Conflict)?;
    if !valid_rules(&project, &c.rules) {
        return Err(Error::Invalid);
    }
    let assignments = writer.relay_hosts(actor, owner, &project)?;
    let hosts: BTreeSet<_> = assignments.values().collect();
    let split = hosts.len() > 1;
    if split
        && (gateway::enabled().as_deref() != Some(actor)
            || project.members.len() != 2
            || c.rules.len() != 1)
    {
        return Err(Error::Conflict);
    }
    let mut endpoints = Vec::new();
    for member in &project.members {
        let host = assignments.get(&member.cell_id).ok_or(Error::Denied)?;
        let v = hub
            .send(host, &["status", &member.cell_id])
            .map_err(|_| Error::Unavailable)?;
        if v["id"] != member.cell_id
            || v["host"] != host.as_str()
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
    let verb = if split {
        writer.reserve_relay(key, &p)?;
        "project-split"
    } else {
        writer.reserve_connection(key, &p)?;
        "project-open"
    };
    let confirmed = hosts.iter().all(|host| {
        hub.send(host, &[verb, key, &raw])
            .is_ok_and(|v| v["key"] == key && v["active"] == true && v["host"] == host.as_str())
    }) && if split {
        gateway::install(hub, key, &p).is_ok()
    } else {
        writer.project_network_current(actor, owner, &p) == Ok(true)
    };
    let finish = writer.finish_connection(key, None, confirmed);
    if !confirmed || finish.is_err() {
        gateway::remove(key)?;
        // A lost reply keeps the hold until a recorded close or expiry.
        for host in hosts {
            let _ = hub.send(host, &["project-close", key]);
        }
    }
    finish?;
    confirmed
        .then(|| reply_body(&c, expires_at))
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
    if method == "GET" {
        if key.is_some() || !body.is_empty() {
            return bad();
        }
        let Some(writer) = &hub.writer else {
            return failed();
        };
        return match writer.connections(actor, owner) {
            Ok((observed_at, held)) => reply(200, listing(observed_at, held)),
            Err(Error::Denied) => denied(),
            Err(_) => failed(),
        };
    }
    if method != "POST" {
        return denied();
    }
    let Some(key) = key.filter(|k| valid_hex(k)) else {
        return bad();
    };
    let Ok(c) = serde_json::from_slice::<ConnectionRequest>(body) else {
        return bad();
    };
    let Some(action) = c.action() else {
        return bad();
    };
    if action == ConnectionAction::Open && !account.project_runner() {
        return denied();
    }
    match apply(hub, actor, owner, key, c, action) {
        Ok(v) => reply(200, v),
        Err(Error::Invalid) => bad(),
        Err(Error::Denied) => denied(),
        Err(Error::Recorded) => error(409, "request already recorded"),
        Err(Error::Conflict | Error::Full) => error(409, "project connection conflict"),
        Err(Error::Unavailable) => failed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn listing_is_a_strict_read_for_linked_runners() {
        let account = |role, owner: Option<&str>| Account {
            role,
            kind: "service".into(),
            quota: 1,
            compute_owner: owner.map(String::from),
            compute_network: None,
            grant: None,
        };
        let mut roster = Roster::new();
        roster.insert("worker".into(), account(Role::Runner, Some("alice")));
        roster.insert("unlinked".into(), account(Role::Runner, None));
        roster.insert("alice".into(), account(Role::Member, None));
        let roster = Arc::new(roster);
        let send = |actor: &str, uri: &str, header: Option<(&str, &str)>, body: &str| {
            let mut request = Request::builder().uri(uri).method("GET");
            if let Some((k, v)) = header {
                request = request.header(k, v);
            }
            let request = request
                .header("content-type", "application/json")
                .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
                .unwrap();
            handle(
                Arc::new(super::super::tests::isolated_hub()),
                actor.into(),
                roster.clone(),
                request,
            )
        };
        let key = ("idempotency-key", "0123456789abcdef0123456789abcdef");
        let origin = ("origin", "https://example.invalid");
        for (actor, uri, header, body, expected) in [
            ("unlinked", PATH, None, "", 403),
            ("alice", PATH, None, "", 403),
            ("worker", "/v1/compute/connections?name=a", None, "", 400),
            ("worker", PATH, Some(origin), "", 400),
            ("worker", PATH, Some(key), "", 400),
            ("worker", PATH, None, "{}", 400),
            // No readable ledger fails closed, never an empty listing.
            ("worker", PATH, None, "", 503),
        ] {
            for uri in [uri.to_owned(), uri.replace(PATH, streams::PATH)] {
                let status = send(actor, &uri, header, body).await.unwrap().status();
                assert_eq!(status, expected, "{actor} {uri} {header:?} {body}");
            }
        }
        let held = pg::connections::Held {
            name: "app".into(),
            revision: 2,
            rules: vec![],
            expires_at: 9,
            confirmed: false,
        };
        assert_eq!(
            listing(7, vec![held]),
            json!({"observed_at":7,"connections":[{"name":"app","revision":2,
                "rules":[],"expires_at":9,"state":"unconfirmed"}]})
        );
    }
}
