//! Private runner API for suspending and waking idle Cells.
//!
//! All transitions bind exact Cell ID, generation, runner, owner, host, and
//! a fresh 32-character lowercase hex Idempotency-Key. No database lock crosses
//! a worker exchange. Uncertain or lost replies leave reservations intact for
//! read-only reconciliation rather than replaying commands.

use super::*;
use cells_core::{
    Resources,
    suspend::{Identity, MAX_SAFE_INTEGER, Record, Trigger, cell_id, key},
};
use pg::{
    suspend::{SuspendOutcome, SuspendTicket, WakeOutcome, WakeTicket},
    tasks::Error,
};
use serde::{Serialize, de::DeserializeOwned};

const SUSPEND_PATH: &str = "/v1/compute/suspend";
const WAKE_PATH: &str = "/v1/compute/wake";
const STATUS_PREFIX: &str = "/v1/compute/suspend/";

pub(super) enum Route {
    Status(String),
    Suspend,
    Wake,
}

impl Route {
    pub(super) fn parse(path: &str) -> Option<Self> {
        match path {
            SUSPEND_PATH => Some(Self::Suspend),
            WAKE_PATH => Some(Self::Wake),
            _ => path
                .strip_prefix(STATUS_PREFIX)
                .filter(|cid| cell_id(cid))
                .map(|cid| Self::Status(cid.to_owned())),
        }
    }

    pub(super) fn serve(
        self,
        hub: &Hub,
        actor: &str,
        roster: &Roster,
        head: &hyper::http::request::Parts,
        request: Option<&str>,
        body: &[u8],
    ) -> Answer {
        if head.headers.contains_key("last-event-id")
            || head.headers.get_all("idempotency-key").iter().count() > 1
        {
            return bad();
        }
        let Some(owner) = linked_owner(roster, actor) else {
            return denied();
        };
        let Some(writer) = &hub.writer else {
            return failed();
        };
        match self {
            Self::Status(cid) => {
                if head.method != "GET" || !body.is_empty() || request.is_some() {
                    return bad();
                }
                answer(writer.suspend_status(&cid, actor))
            }
            Self::Suspend => {
                if head.method != "POST" {
                    return denied();
                }
                let Some(req_id) = request.filter(|id| key(id)) else {
                    return bad();
                };
                let Some(input) = exact::<SuspendBody>(body) else {
                    return bad();
                };
                if !cell_id(&input.cell_id) || !(1..=MAX_SAFE_INTEGER).contains(&input.generation) {
                    return bad();
                }
                suspend_cell(hub, writer, actor, owner, req_id, input)
            }
            Self::Wake => {
                if head.method != "POST" {
                    return denied();
                }
                let Some(req_id) = request.filter(|id| key(id)) else {
                    return bad();
                };
                let Some(input) = exact::<WakeBody>(body) else {
                    return bad();
                };
                if !cell_id(&input.cell_id) || !(1..MAX_SAFE_INTEGER).contains(&input.generation) {
                    return bad();
                }
                wake_cell(hub, writer, actor, owner, req_id, input)
            }
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SuspendBody {
    cell_id: String,
    generation: u64,
    trigger: Trigger,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WakeBody {
    cell_id: String,
    generation: u64,
}

fn exact<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Option<T> {
    if bytes.is_empty() || bytes.len() > 1024 {
        return None;
    }
    let decoded: T = serde_json::from_slice(bytes).ok()?;
    let raw: Value = serde_json::from_slice(bytes).ok()?;
    (raw.is_object() && raw == serde_json::to_value(&decoded).ok()?).then_some(decoded)
}

fn linked_owner<'a>(roster: &'a Roster, actor: &str) -> Option<&'a str> {
    let acct = roster.get(actor)?;
    if !acct.dedicated_runner() {
        return None;
    }
    let owner = acct.compute_owner.as_deref()?;
    roster
        .get(owner)
        .is_some_and(Account::member)
        .then_some(owner)
}

fn answer(result: Result<Record, Error>) -> Answer {
    match result {
        Ok(record) => reply(200, json!(record)),
        Err(Error::Invalid) => bad(),
        Err(Error::Denied) => denied(),
        Err(Error::Unknown) => error(404, "cell not found"),
        Err(Error::Full) => error(429, "insufficient host capacity"),
        Err(Error::Conflict) => error(409, "suspend state conflict; reconcile status"),
        Err(_) => failed(),
    }
}

fn verify_stop_reply(
    value: &Value,
    cell_id: &str,
    host: &str,
    generation: u64,
    expires_at: u64,
) -> bool {
    value.get("error").is_none()
        && value["id"] == cell_id
        && value["state"] == "stopped"
        && value["generation"] == generation
        && value["expires_at"] == expires_at
        && value.get("host").is_none_or(|h| h == host)
}

fn verify_wake_reply(
    value: &Value,
    cell_id: &str,
    host: &str,
    prior_generation: u64,
    expires_at: u64,
) -> Option<(u64, u64)> {
    let expected_gen = prior_generation.checked_add(1)?;
    (value.get("error").is_none()
        && value["id"] == cell_id
        && value["state"] == "running"
        && value["generation"] == expected_gen
        && value["expires_at"] == expires_at
        && value.get("host").is_none_or(|h| h == host))
    .then_some((expected_gen, expires_at))
}

fn parse_host_capacity(value: &Value, host: &str) -> Option<Resources> {
    if value.get("error").is_some() || value.get("host").is_some_and(|h| h != host) {
        return None;
    }
    if value.get("accepting").is_some_and(|a| a != true) {
        return None;
    }
    let avail = value.get("available").unwrap_or(value);
    let vcpu = u32::try_from(avail["vcpu"].as_u64()?).ok()?;
    let memory_mib = u32::try_from(avail["memory_mib"].as_u64()?).ok()?;
    let scratch_gib = avail
        .get("scratch_gib")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    Some(Resources {
        vcpu,
        memory_mib,
        scratch_gib,
    })
}

fn classify_stop(reply: &Reply, ticket: &SuspendTicket) -> SuspendOutcome {
    match reply {
        Ok(v)
            if verify_stop_reply(
                v,
                ticket.cell_id(),
                ticket.host(),
                ticket.generation(),
                ticket.expires_at(),
            ) =>
        {
            SuspendOutcome::Confirmed
        }
        Err(e) if e["not_sent"] == true => SuspendOutcome::Unsent,
        _ => SuspendOutcome::Uncertain,
    }
}

fn classify_wake(reply: &Reply, ticket: &WakeTicket) -> WakeOutcome {
    match reply {
        Ok(v) => match verify_wake_reply(
            v,
            ticket.cell_id(),
            ticket.host(),
            ticket.prior_generation(),
            ticket.expires_at(),
        ) {
            Some((observed_generation, observed_expires_at)) => WakeOutcome::Confirmed {
                observed_generation,
                observed_expires_at,
            },
            None => WakeOutcome::Uncertain,
        },
        Err(e) if e["not_sent"] == true || e["admission_refused"] == true => WakeOutcome::Unsent,
        _ => WakeOutcome::Uncertain,
    }
}

fn suspend_cell(
    hub: &Hub,
    writer: &pg::Writer,
    actor: &str,
    owner: &str,
    request_id: &str,
    input: SuspendBody,
) -> Answer {
    let current = match writer.suspend_status(&input.cell_id, actor) {
        Ok(rec) => rec,
        Err(err) => return answer(Err(err)),
    };
    if current.owner != owner || !hub.hosts.iter().any(|h| h == &current.host) {
        return denied();
    }
    let identity = Identity {
        cell_id: &input.cell_id,
        generation: input.generation,
        host: &current.host,
        runner: actor,
        owner,
    };
    let ticket = match writer.begin_suspend(identity, request_id, input.trigger) {
        Ok(ticket) => ticket,
        Err(err) => return answer(Err(err)),
    };
    let reference = format!("{}@{}", ticket.cell_id(), ticket.generation());
    let worker_reply = hub.send(ticket.host(), &["stop", &reference]);
    let outcome = classify_stop(&worker_reply, &ticket);
    match (outcome, writer.finish_suspend(ticket, outcome)) {
        (SuspendOutcome::Confirmed, Ok(record)) => reply(200, json!(record)),
        (SuspendOutcome::Unsent, Ok(_)) => {
            error(503, "suspend not sent; check status before retry")
        }
        _ => failed(),
    }
}

fn wake_cell(
    hub: &Hub,
    writer: &pg::Writer,
    actor: &str,
    owner: &str,
    request_id: &str,
    input: WakeBody,
) -> Answer {
    let current = match writer.suspend_status(&input.cell_id, actor) {
        Ok(rec) => rec,
        Err(err) => return answer(Err(err)),
    };
    if current.owner != owner || !hub.hosts.iter().any(|h| h == &current.host) {
        return denied();
    }
    let inspect = match hub.dispatch(&current.host, &["inspect"], true) {
        Ok(v) => v,
        Err(_) => return failed(),
    };
    let Some(available) = parse_host_capacity(&inspect, &current.host) else {
        return failed();
    };
    let identity = Identity {
        cell_id: &input.cell_id,
        generation: input.generation,
        host: &current.host,
        runner: actor,
        owner,
    };
    let ticket = match writer.begin_wake(identity, request_id, available) {
        Ok(ticket) => ticket,
        Err(err) => return answer(Err(err)),
    };
    let reference = format!("{}@{}", ticket.cell_id(), ticket.prior_generation());
    let worker_reply = hub.send(ticket.host(), &["start", &reference]);
    let outcome = classify_wake(&worker_reply, &ticket);
    match (outcome, writer.finish_wake(ticket, outcome)) {
        (WakeOutcome::Confirmed { .. }, Ok(record)) => reply(200, json!(record)),
        (WakeOutcome::Unsent, Ok(_)) => error(503, "wake not admitted; check status before retry"),
        _ => failed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CELL: &str = "c-0123456789abcdef0123456789abcdef";

    #[test]
    fn route_parsing_binds_exact_paths_and_valid_cell_ids() {
        assert!(matches!(
            Route::parse("/v1/compute/suspend"),
            Some(Route::Suspend)
        ));
        assert!(matches!(
            Route::parse("/v1/compute/wake"),
            Some(Route::Wake)
        ));
        assert!(matches!(
            Route::parse(&format!("/v1/compute/suspend/{CELL}")),
            Some(Route::Status(ref id)) if id == CELL
        ));
        for bad in [
            "/v1/compute/suspend/",
            "/v1/compute/suspend/not-a-cell",
            "/v1/compute/suspend/C-0123456789abcdef0123456789abcdef",
            "/v1/compute/suspend/../cells",
            "/v1/compute/wake/extra",
            "/v1/cells/c-0123456789abcdef0123456789abcdef",
        ] {
            assert!(Route::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn strict_json_bodies_reject_extra_fields_duplicate_keys_and_arrays() {
        let ok_suspend = json!({"cell_id": CELL, "generation": 1, "trigger": "explicit"});
        assert!(exact::<SuspendBody>(ok_suspend.to_string().as_bytes()).is_some());
        let ok_idle = json!({"cell_id": CELL, "generation": 1, "trigger": "idle"});
        assert!(exact::<SuspendBody>(ok_idle.to_string().as_bytes()).is_some());
        let ok_wake = json!({"cell_id": CELL, "generation": 1});
        assert!(exact::<WakeBody>(ok_wake.to_string().as_bytes()).is_some());

        for bad in [
            format!(r#"["{CELL}",1,"explicit"]"#),
            format!(r#"{{"cell_id":"{CELL}","generation":1,"trigger":"explicit","host":"w1"}}"#),
            format!(r#"{{"cell_id":"{CELL}","generation":1,"trigger":"explicit","generation":1}}"#),
            format!(r#"{{"cell_id":"{CELL}","generation":1,"trigger":{{"explicit":null}}}}"#),
            format!(r#"{{"cell_id":"{CELL}","generation":1.0,"trigger":"explicit"}}"#),
        ] {
            assert!(exact::<SuspendBody>(bad.as_bytes()).is_none(), "{bad}");
        }
        for bad in [
            format!(r#"["{CELL}",1]"#),
            format!(r#"{{"cell_id":"{CELL}","generation":1,"expires_at":9999}}"#),
            format!(r#"{{"cell_id":"{CELL}","generation":1,"generation":2}}"#),
        ] {
            assert!(exact::<WakeBody>(bad.as_bytes()).is_none(), "{bad}");
        }
    }

    #[test]
    fn only_member_linked_dedicated_runners_are_authorized() {
        let roster: Roster = serde_json::from_value(json!({
            "alice": {"role": "member", "kind": "user", "quota": 0},
            "builder": {"role": "runner", "kind": "service", "quota": 2, "compute_owner": "alice"},
            "unlinked": {"role": "runner", "kind": "service", "quota": 1},
            "mgr": {"role": "manager", "kind": "user", "quota": 1}
        }))
        .unwrap();
        assert_eq!(linked_owner(&roster, "builder"), Some("alice"));
        assert_eq!(linked_owner(&roster, "unlinked"), None);
        assert_eq!(linked_owner(&roster, "alice"), None);
        assert_eq!(linked_owner(&roster, "mgr"), None);
        assert_eq!(linked_owner(&roster, "operator"), None);
    }

    #[test]
    fn worker_stop_wake_and_capacity_verification_rejects_mismatches() {
        let stop_ok = json!({
            "id": CELL,
            "host": "worker-01",
            "state": "stopped",
            "generation": 1,
            "expires_at": 5000
        });
        assert!(verify_stop_reply(&stop_ok, CELL, "worker-01", 1, 5000));
        assert!(!verify_stop_reply(&stop_ok, CELL, "worker-02", 1, 5000));
        assert!(!verify_stop_reply(&stop_ok, CELL, "worker-01", 2, 5000));
        assert!(!verify_stop_reply(&stop_ok, CELL, "worker-01", 1, 5001));

        let wake_ok = json!({
            "id": CELL,
            "host": "worker-01",
            "state": "running",
            "generation": 2,
            "expires_at": 5000
        });
        assert_eq!(
            verify_wake_reply(&wake_ok, CELL, "worker-01", 1, 5000),
            Some((2, 5000))
        );
        // Same generation (didn't increment) or altered expiry rejected!
        assert!(verify_wake_reply(&wake_ok, CELL, "worker-01", 2, 5000).is_none());
        assert!(verify_wake_reply(&wake_ok, CELL, "worker-01", 1, 5001).is_none());
        assert!(verify_wake_reply(&wake_ok, CELL, "worker-02", 1, 5000).is_none());

        let cap_ok = json!({
            "host": "worker-01",
            "accepting": true,
            "available": {"vcpu": 2, "memory_mib": 2048, "scratch_gib": 10}
        });
        assert_eq!(
            parse_host_capacity(&cap_ok, "worker-01"),
            Some(Resources {
                vcpu: 2,
                memory_mib: 2048,
                scratch_gib: 10,
            })
        );
        let draining = json!({
            "host": "worker-01",
            "accepting": false,
            "available": {"vcpu": 2, "memory_mib": 2048, "scratch_gib": 10}
        });
        assert!(parse_host_capacity(&draining, "worker-01").is_none());
        assert!(parse_host_capacity(&cap_ok, "worker-02").is_none());
    }
}
