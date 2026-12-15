//! One private, operator-approved recurring check on an existing guest.
//! Only the trusted policy file carries the command. The runner must review
//! and return the entire public plan, including its digest, to activate it.
use super::*;
use cells_core::schedule::{Plan, State, Status, command, key};
use pg::{schedules::Binding, tasks::Error};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

mod dispatch;
pub(crate) use dispatch::Dispatch;
#[cfg(test)]
mod tests;

const PATH: &str = "/v1/compute/schedule";
const START: &str = "/v1/compute/schedule/start";
const CANCEL: &str = "/v1/compute/schedule/cancel";

pub(super) fn route(path: &str) -> bool {
    matches!(path, PATH | START | CANCEL)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    ledger_id: String,
    approval: Option<Approval>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    schedule_id: String,
    runner: String,
    owner: String,
    host: String,
    cell_id: String,
    generation: u64,
    expires_at: u64,
    workload: String,
    command: String,
    interval_seconds: u64,
    count: u64,
}

pub(crate) struct Authority {
    binding: Binding,
    ledger_id: String,
    code: String,
    // If PostgreSQL is unavailable after an exchange, only the receipt
    // write can be retried. No command or guest output is queued here.
    unsettled: Mutex<Option<String>>,
}

impl Authority {
    // No runner connection is present between checks. Re-read the protected
    // policy and identities independently of the original HTTPS request.
    fn approved(&self, hub: &Hub) -> bool {
        let current = || -> Option<Self> {
            let bytes = identities::policy_file(&hub.state, "schedule.json").ok()??;
            let policy = exact::<Policy>(&bytes)?;
            if policy.version != 1 || policy.ledger_id != self.ledger_id {
                return None;
            }
            let accounts = super::roster(hub).ok()?;
            policy
                .approval?
                .bind(hub, &accounts, &policy.ledger_id)
                .ok()
        };
        current().is_some_and(|a| a.binding == self.binding && a.code == self.code)
    }

    fn finish(&self, w: &pg::Writer, id: &str, exit: Option<u8>) -> bool {
        if w.finish_schedule(&self.binding, id, exit).is_ok() {
            return true;
        }
        if let Ok(mut slot) = self.unsettled.lock() {
            *slot = Some(id.to_owned());
        }
        false
    }

    fn reconcile(&self, w: &pg::Writer, status: &Status) -> bool {
        let Some(run) = status
            .runs
            .iter()
            .find(|r| r.state == cells_core::schedule::RunState::Running)
        else {
            return false;
        };
        let id = self.unsettled.lock().ok().and_then(|mut slot| slot.take());
        if let Some(id) = id
            && Some(&id) == run.operation_id.as_ref()
        {
            self.finish(w, &id, None);
        }
        true
    }
}

fn exact<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Option<T> {
    let v: T = serde_json::from_slice(bytes).ok()?;
    (serde_json::to_value(&v).ok()? == serde_json::from_slice::<Value>(bytes).ok()?).then_some(v)
}

fn linked(roster: &Roster, runner: &str, owner: &str) -> bool {
    reserved::linked(roster, runner, owner)
        && roster
            .get(runner)
            .is_some_and(|a| a.compute_network.is_none())
}

impl Approval {
    fn bind(self, hub: &Hub, accounts: &Accounts, ledger_id: &str) -> io::Result<Authority> {
        let invalid = || fail("invalid recurring check approval");
        if !linked(&accounts.roster, &self.runner, &self.owner)
            || !reserved::private_arm(hub, &self.host)
            || !command(&self.command)
        {
            return Err(invalid());
        }
        let mut pins = Sha256::new();
        pins.update(b"cells/recurring-check/identity/v1");
        for actor in [&self.runner, &self.owner] {
            let der = accounts
                .initial
                .get(&format!("api-{actor}"))
                .filter(|p| !p.is_empty())
                .ok_or_else(invalid)?;
            pins.update(Sha256::digest(der));
        }
        let index = hub
            .hosts
            .iter()
            .position(|h| *h == self.host)
            .ok_or_else(invalid)?;
        let host_pin = hub
            .pins
            .get(index)
            .filter(|p| !p.is_empty())
            .ok_or_else(invalid)?;
        if &fs::read(hub.credentials.join(format!("{}.der", self.host)))? != host_pin {
            return Err(invalid());
        }
        pins.update(Sha256::digest(host_pin));
        pins.update(Sha256::digest(
            accounts.rotation.as_deref().unwrap_or_default(),
        ));
        let plan = Plan {
            schedule_id: self.schedule_id,
            cell_id: self.cell_id,
            generation: self.generation,
            expires_at: self.expires_at,
            workload: self.workload,
            command_sha256: identities::digest(self.command.as_bytes()),
            interval_seconds: self.interval_seconds,
            count: self.count,
        };
        if !plan.valid() {
            return Err(invalid());
        }
        Ok(Authority {
            binding: Binding {
                plan,
                runner: self.runner,
                owner: self.owner,
                host: self.host,
                pins: pins.finalize().into(),
            },
            code: self.command,
            ledger_id: ledger_id.into(),
            unsettled: Mutex::new(None),
        })
    }
}

pub(super) fn configure(hub: &Hub, accounts: &Accounts) -> io::Result<()> {
    let raw = identities::policy_file(&hub.state, "schedule.json")?;
    let Some(writer) = &hub.writer else {
        return if raw.is_none() {
            Ok(())
        } else {
            Err(fail("recurring checks require PostgreSQL"))
        };
    };
    let Some(bytes) = raw else {
        return writer.require_no_schedule();
    };
    let policy = exact::<Policy>(&bytes)
        .filter(|p| p.version == 1 && key(&p.ledger_id))
        .ok_or_else(|| fail("invalid recurring check policy"))?;
    let auth = policy
        .approval
        .map(|a| a.bind(hub, accounts, &policy.ledger_id))
        .transpose()?;
    writer
        .enroll_schedule(&policy.ledger_id, auth.as_ref().map(|a| &a.binding))
        .map_err(|_| fail("recurring check enrollment rejected"))?;
    if let Some(a) = auth {
        hub.schedule
            .set(a)
            .map_err(|_| fail("duplicate recurring check enrollment"))?;
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Start {
    plan: Plan,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cancel {
    schedule_id: String,
    start_request_id: String,
}

fn answer(result: Result<Status, Error>) -> Answer {
    match result {
        Ok(s) => reply(200, json!(s)),
        Err(Error::Invalid) => bad(),
        Err(Error::Denied) => denied(),
        Err(Error::Conflict) => error(409, "check schedule status"),
        Err(_) => failed(),
    }
}

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    head: &hyper::http::request::Parts,
    body: &[u8],
    request: Option<&str>,
) -> Answer {
    let Some(a) = hub.schedule.get() else {
        return denied();
    };
    let b = &a.binding;
    if actor != b.runner || !linked(roster, actor, &b.owner) {
        return denied();
    }
    let Some(w) = &hub.writer else {
        return failed();
    };
    if head.headers.contains_key("last-event-id")
        || head.headers.get_all("idempotency-key").iter().count() > 1
    {
        return bad();
    }
    if head.method == "GET" && head.uri.path() == PATH && body.is_empty() && request.is_none() {
        return answer(w.schedule_status(b));
    }
    let Some(id) =
        request.filter(|id| key(id) && *id != b.plan.schedule_id && head.method == "POST")
    else {
        return bad();
    };
    match head.uri.path() {
        START => {
            let Some(input) = exact::<Start>(body) else {
                return bad();
            };
            if input.plan != b.plan {
                return error(409, "schedule differs from approval");
            }
            answer(w.schedule_status(b).and_then(|s| {
                if !s.can_start(live::clock().ok_or(Error::Unavailable)?) {
                    return Err(Error::Conflict);
                }
                dispatch::probe(hub, w, b)?;
                w.start_schedule(b, id)
            }))
        }
        CANCEL => {
            let Some(input) = exact::<Cancel>(body) else {
                return bad();
            };
            if input.schedule_id != b.plan.schedule_id
                || !key(&input.start_request_id)
                || id == input.start_request_id
            {
                return bad();
            }
            answer(w.cancel_schedule(b, &input.start_request_id, id))
        }
        _ => bad(),
    }
}

/// This loop belongs to the controller, independent of runner connections.
/// Reads never advance work. The ledger clock decides which slot is open.
pub(super) fn run(hub: &Arc<Hub>) -> io::Result<()> {
    if hub.schedule.get().is_none() {
        return Ok(());
    }
    let weak = Arc::downgrade(hub);
    thread::Builder::new()
        .name("recurring-check".into())
        .spawn(move || {
            while let Some(hub) = weak.upgrade() {
                let (Some(a), Some(w)) = (hub.schedule.get(), hub.writer.as_ref()) else {
                    break;
                };
                if let Ok(s) = w.schedule_status(&a.binding)
                    && !a.reconcile(w, &s)
                {
                    match s.state {
                        State::Completed | State::Cancelled | State::Blocked => break,
                        State::Approved => {}
                        State::Active => dispatch::tick(&hub, w, a),
                    }
                }
                drop(hub);
                thread::sleep(Duration::from_millis(500));
            }
        })?;
    Ok(())
}
