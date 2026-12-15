//! A separate, opt-in pair of exact leaf certificates. Neither participant
//! can enter the roster API, including its ordinary command and file routes.
use super::scoped::{Peer, digest};
use super::*;
use cells_core::handoff::{Action, Role as Agent, command, key};
use pg::handoff::{Change, Error, Operation, Pair};
use serde::{Serialize, de::DeserializeOwned};

mod dispatch;
pub(crate) use dispatch::Dispatch;

const AGENT: &str = "/v1/handoff";
const OWNER: &str = "/v1/compute/handoff";

pub(super) fn route(path: &str) -> bool {
    [AGENT, OWNER].iter().any(|prefix| {
        path.strip_prefix(prefix)
            .is_some_and(|s| s.is_empty() || s.starts_with('/'))
    })
}

fn object<T: DeserializeOwned + Serialize>(raw: &[u8]) -> Option<T> {
    let v: T = serde_json::from_slice(raw).ok()?;
    let named: Value = serde_json::from_slice(raw).ok()?;
    (named.is_object() && named == serde_json::to_value(&v).ok()?).then_some(v)
}

pub(super) fn load(
    hub: &Hub,
    roster: &Roster,
    initial: &BTreeMap<String, Vec<u8>>,
    calendar: Option<&[u8]>,
) -> io::Result<Option<Pair>> {
    let Some(raw) = identities::policy_file(&hub.state, "handoff.json")? else {
        return Ok(None);
    };
    let p: Pair = object(&raw).ok_or_else(|| fail("invalid handoff enrollment"))?;
    let scheduled: BTreeMap<String, Vec<(u64, Vec<u8>)>> =
        serde_json::from_slice(calendar.unwrap_or(b"{}"))?;
    let reused = initial
        .values()
        .chain(scheduled.values().flatten().map(|(_, der)| der))
        .any(|der| p.agent(&digest(der)).is_some());
    if !p.valid()
        || reused
        || roster.contains_key("handoff-sender")
        || roster.contains_key("handoff-recipient")
        || !reserved::linked(roster, &p.runner, &p.owner)
        || roster[&p.runner].compute_network.is_some()
        || !reserved::private_arm(hub, &p.host)
    {
        return Err(fail(
            "handoff requires independent certificates and a linked offline runner on a private ARM64 host",
        ));
    }
    Ok(Some(p))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Bind {
    cell_id: String,
    generation: u64,
    expires_at: u64,
    sender: String,
    recipient: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    binding_id: String,
    revision: u64,
    offer_until: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Decide {
    binding_id: String,
    revision: u64,
    offer_id: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Exec {
    binding_id: String,
    revision: u64,
    command: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Revoke {
    binding_id: String,
    revision: u64,
}

enum Call {
    Status,
    Result(String),
    Bind(String, Bind),
    Change(Change, Option<String>),
}

fn parse(role: Agent, path: &str, request: &str, data: &[u8]) -> Option<Call> {
    if !key(request) {
        return None;
    }
    let (binding_id, revision, operation, code) = match (role, path) {
        (Agent::Owner, "/bind") => {
            let b: Bind = object(data)?;
            return (b.generation == 1 && valid_id(&b.cell_id))
                .then(|| Call::Bind(request.into(), b));
        }
        (Agent::Owner, "/revoke") => {
            let v: Revoke = object(data)?;
            (v.binding_id, v.revision, Operation::Revoke, None)
        }
        (Agent::Sender, "/offer") => {
            let v: Offer = object(data)?;
            (
                v.binding_id,
                v.revision,
                Operation::Offer {
                    until: v.offer_until,
                },
                None,
            )
        }
        (Agent::Sender, "/cancel") | (Agent::Recipient, "/accept") => {
            let v: Decide = object(data)?;
            if !key(&v.offer_id) || v.offer_id == request {
                return None;
            }
            let op = if role == Agent::Sender {
                Operation::Cancel {
                    offer_id: v.offer_id,
                }
            } else {
                Operation::Accept {
                    offer_id: v.offer_id,
                }
            };
            (v.binding_id, v.revision, op, None)
        }
        (Agent::Sender | Agent::Recipient, "/exec") => {
            let v: Exec = object(data)?;
            if !command(&v.command) {
                return None;
            }
            (
                v.binding_id,
                v.revision,
                Operation::Exec {
                    command_sha256: digest(v.command.as_bytes()),
                },
                Some(v.command),
            )
        }
        _ => return None,
    };
    if !key(&binding_id) || binding_id == request || !(1..=i64::MAX as u64).contains(&revision) {
        return None;
    }
    Some(Call::Change(
        Change {
            role,
            binding_id,
            revision,
            request_id: request.into(),
            operation,
        },
        code,
    ))
}

fn serve_call(hub: &Hub, p: &Pair, role: Agent, call: Call) -> Result<Value, Error> {
    let w = hub.writer.as_ref().ok_or(Error::Unavailable)?;
    let (change, code) = match call {
        Call::Status => return Ok(json!(w.handoff_status(p, role)?)),
        Call::Result(request) => return Ok(json!(w.handoff_result(p, role, &request)?)),
        Call::Bind(request, b) => {
            if b.sender != p.sender || b.recipient != p.recipient {
                return Err(Error::Denied);
            }
            let live = dispatch::Live::check(hub, w, p, &b.cell_id, b.expires_at)?;
            return Ok(json!(w.bind_handoff(
                p,
                &request,
                &live.target,
                b.expires_at
            )?));
        }
        Call::Change(c, code) => (c, code),
    };
    if matches!(change.operation, Operation::Revoke) {
        return Ok(json!(w.handoff_apply(p, &change, None)?));
    }
    let s = w.handoff_status(p, role)?;
    let action = match change.operation {
        Operation::Offer { .. } => Action::Offer,
        Operation::Accept { .. } => Action::Accept,
        Operation::Cancel { .. } => Action::Cancel,
        Operation::Exec { .. } => Action::Exec,
        Operation::Revoke => return Err(Error::Denied),
    };
    if s.binding_id != change.binding_id
        || s.revision != change.revision
        || !s.allows(action, live::clock().ok_or(Error::Unavailable)?)
    {
        return Err(Error::Conflict);
    }
    let live = dispatch::Live::check(hub, w, p, &s.cell_id, s.expires_at)?;
    if let Some(code) = code {
        return live.run(hub, w, p, change, &code);
    }
    Ok(json!(w.handoff_apply(p, &change, Some(&live.target))?))
}

pub(super) async fn serve<B>(
    hub: Arc<Hub>,
    peer: Peer,
    accounts: Arc<Accounts>,
    request: Request<B>,
) -> Result<Answer, Infallible>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let Some(p) = accounts.handoff.clone() else {
        return Ok(denied());
    };
    let (role, prefix) = match peer {
        Peer::Agent(role) => (role, AGENT),
        Peer::Account(actor) if actor == p.owner => (Agent::Owner, OWNER),
        _ => return Ok(denied()),
    };
    let (head, body) = request.into_parts();
    let Some(path) = head.uri.path().strip_prefix(prefix) else {
        return Ok(denied());
    };
    if head.uri.query().is_some()
        || head.uri.authority().is_some()
        || head.headers.contains_key("origin")
        || head.headers.get_all("idempotency-key").iter().count() > 1
    {
        return Ok(bad());
    }
    if !matches!(head.method.as_str(), "GET" | "POST") {
        return Ok(denied());
    }
    let Ok(Ok(data)) = timeout(Duration::from_secs(4), Limited::new(body, 8192).collect()).await
    else {
        return Ok(bad());
    };
    let data = data.to_bytes();
    let id = head
        .headers
        .get("idempotency-key")
        .map(|v| v.to_str().unwrap_or(""));
    let call = match (head.method.as_str(), id) {
        ("GET", None) if data.is_empty() && path.is_empty() => Call::Status,
        ("GET", None) if data.is_empty() => {
            let Some(request) = path.strip_prefix("/results/").filter(|v| key(v)) else {
                return Ok(denied());
            };
            Call::Result(request.into())
        }
        ("POST", Some(k))
            if head.headers.get_all("content-type").iter().count() == 1
                && head
                    .headers
                    .get("content-type")
                    .is_some_and(|v| v == "application/json") =>
        {
            if !matches!(
                (role, path),
                (Agent::Owner, "/bind" | "/revoke")
                    | (Agent::Sender, "/exec" | "/offer" | "/cancel")
                    | (Agent::Recipient, "/exec" | "/accept")
            ) {
                return Ok(denied());
            }
            let Some(call) = parse(role, path, k, &data) else {
                return Ok(bad());
            };
            call
        }
        _ => return Ok(bad()),
    };
    Ok(
        match tokio::task::spawn_blocking(move || serve_call(&hub, &p, role, call)).await {
            Ok(Ok(v)) => reply(200, v),
            Ok(Err(Error::Unknown)) => error(404, "no matching handoff receipt"),
            Ok(Err(Error::Conflict)) => error(
                409,
                "handoff unavailable. Inspect status and the original receipt.",
            ),
            Ok(Err(Error::Denied)) => denied(),
            _ => error(
                503,
                "Handoff outcome unavailable. Keep the original request ID and do not replay.",
            ),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_named_exact_fields_can_spend_a_fresh_key() {
        let bind = "a".repeat(32);
        let offer = "b".repeat(32);
        let fresh = "c".repeat(32);
        let decode = |role, key: &str, body: &str| parse(role, "/accept", key, body.as_bytes());
        let body = json!({"binding_id": bind,"offer_id": offer,"revision":2}).to_string();
        assert!(decode(Agent::Recipient, &fresh, &body).is_some());
        assert!(decode(Agent::Owner, &fresh, &body).is_none());
        assert!(decode(Agent::Sender, &fresh, &body).is_none());
        assert!(decode(Agent::Recipient, &offer, &body).is_none());
        assert!(decode(Agent::Recipient, &bind, &body).is_none());
        for invalid in [
            json!([bind, 2, offer]).to_string(),
            body.replace('{', "{\"revision\":1,"),
            body.replace('{', "{\"role\":\"recipient\","),
            body.replace(":2", ":0"),
            body.replace(":2", ":2.0"),
            format!("{body}{{}}"),
        ] {
            assert!(decode(Agent::Recipient, &fresh, &invalid).is_none());
        }
    }
}
