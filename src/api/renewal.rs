//! Bounded lease renewal for one existing Cell under an operator-approved
//! policy. Renewal requires an active grant, available quota, live running
//! Cell on the exact generation, and verified worker acknowledgement before
//! committing an extended expiry. Ambiguous replies leave the policy blocked
//! for reconciliation and never replay. Stop, delete and revocation take
//! strict precedence over renewal, and a lost guest is never recreated.

use super::*;
use cells_core::renewal::{Grant, Policy, ReceiptState, RenewalRequest, State, Status, key};
use pg::{renewal::Binding, tasks::Error};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

const PATH: &str = "/v1/compute/renewal";
const RENEW: &str = "/v1/compute/renewal/renew";
const REVOKE: &str = "/v1/compute/renewal/revoke";

pub(super) fn route(path: &str) -> bool {
    matches!(path, PATH | RENEW | REVOKE)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u8,
    ledger_id: String,
    approval: Option<Approval>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    policy_id: String,
    grant_id: String,
    runner: String,
    owner: String,
    host: String,
    cell_id: String,
    generation: u64,
    initial_expires_at: u64,
    step_seconds: u64,
    max_end_at: u64,
    max_renewals: u64,
    grant_issued_at: u64,
    grant_expires_at: u64,
    revoked: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RenewBody {
    policy_id: String,
    grant_id: String,
    cell_id: String,
    generation: u64,
    current_expires_at: u64,
    step_seconds: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    policy_id: String,
    grant_id: String,
}

pub(crate) struct Authority {
    binding: Binding,
    ledger_id: String,
    // If PostgreSQL is unavailable after a worker exchange, record only the
    // spent request_id so the next call reconciles it as unconfirmed.
    unsettled: Mutex<Option<String>>,
}

impl Authority {
    fn approved(&self, hub: &Hub) -> bool {
        let current = || -> Option<Self> {
            let bytes = identities::policy_file(&hub.state, "renewal.json").ok()??;
            let policy = exact::<PolicyFile>(&bytes)?;
            if policy.version != 1 || policy.ledger_id != self.ledger_id {
                return None;
            }
            let accounts = super::roster(hub).ok()?;
            policy
                .approval?
                .bind(hub, &accounts, &policy.ledger_id)
                .ok()
        };
        current().is_some_and(|a| a.binding == self.binding && !a.binding.grant.revoked)
    }

    fn settle(
        &self,
        w: &pg::Writer,
        request_id: &str,
        confirmed_expires_at: Option<u64>,
    ) -> Option<Status> {
        match w.settle_renewal(&self.binding, request_id, confirmed_expires_at) {
            Ok(status) => Some(status),
            Err(_) => {
                if let Ok(mut slot) = self.unsettled.lock() {
                    *slot = Some(request_id.to_owned());
                }
                None
            }
        }
    }

    fn reconcile(&self, w: &pg::Writer, status: &Status) -> bool {
        let Some(pending) = status
            .receipts
            .last()
            .filter(|r| r.state == ReceiptState::Pending)
        else {
            return false;
        };
        let id = self.unsettled.lock().ok().and_then(|mut slot| slot.take());
        if let Some(id) = id
            && id == pending.request_id
        {
            let _ = self.settle(w, &id, None);
        }
        true
    }
}

fn exact<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Option<T> {
    if bytes.is_empty() || bytes.len() > 8192 {
        return None;
    }
    let decoded: T = serde_json::from_slice(bytes).ok()?;
    let wire: Value = serde_json::from_slice(bytes).ok()?;
    (wire.is_object() && wire == serde_json::to_value(&decoded).ok()?).then_some(decoded)
}

fn linked(roster: &Roster, runner: &str, owner: &str) -> bool {
    reserved::linked(roster, runner, owner)
        && roster
            .get(runner)
            .is_some_and(|a| a.compute_network.is_none())
}

fn reference(policy: &Policy) -> String {
    format!("{}@{}", policy.cell_id, policy.generation)
}

pub(super) fn matches_status(
    status: &Value,
    b: &Binding,
    name: &str,
    expected_expires_at: u64,
    now: u64,
) -> bool {
    status.is_object()
        && status.get("error").is_none()
        && status.get("host").is_none_or(|h| h == &b.policy.host)
        && status["id"] == b.policy.cell_id
        && status["name"] == name
        && status["image"] == "ubuntu:24.04"
        && status["state"] == "running"
        && status["network"] == "none"
        && status["generation"] == b.policy.generation
        && status["expires_at"].as_u64() == Some(expected_expires_at)
        && expected_expires_at > now
        && expected_expires_at <= b.policy.max_end_at
}

pub(super) fn observed_stopped(status: &Value, b: &Binding, name: &str) -> bool {
    status.is_object()
        && status.get("error").is_none()
        && status.get("host").is_none_or(|h| h == &b.policy.host)
        && status["id"] == b.policy.cell_id
        && status["name"] == name
        && status["generation"] == b.policy.generation
        && status["state"] == "stopped"
}

pub(super) fn ack_matches(
    value: &Value,
    b: &Binding,
    name: &str,
    requested_expires_at: u64,
    now: u64,
) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "host" | "id" | "name" | "generation" | "state" | "image" | "network" | "expires_at"
        )
    }) {
        return false;
    }
    value.get("host").is_none_or(|h| h == &b.policy.host)
        && value["id"] == b.policy.cell_id
        && value["name"] == name
        && value["generation"] == b.policy.generation
        && value["state"] == "running"
        && value["image"] == "ubuntu:24.04"
        && value["network"] == "none"
        && value["expires_at"].as_u64() == Some(requested_expires_at)
        && requested_expires_at > now
        && requested_expires_at <= b.policy.max_end_at
}

impl Approval {
    fn bind(self, hub: &Hub, accounts: &Accounts, ledger_id: &str) -> io::Result<Authority> {
        let invalid = || fail("invalid lease renewal approval");
        if hub.writer.is_none() || !linked(&accounts.roster, &self.runner, &self.owner) {
            return Err(invalid());
        }
        let mut pins = Sha256::new();
        pins.update(b"cells/lease-renewal/identity/v1");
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
        let policy = Policy {
            policy_id: self.policy_id.clone(),
            runner: self.runner.clone(),
            owner: self.owner.clone(),
            host: self.host.clone(),
            cell_id: self.cell_id.clone(),
            generation: self.generation,
            initial_expires_at: self.initial_expires_at,
            step_seconds: self.step_seconds,
            max_end_at: self.max_end_at,
            max_renewals: self.max_renewals,
        };
        let grant = Grant {
            grant_id: self.grant_id,
            policy_id: self.policy_id,
            runner: self.runner,
            owner: self.owner,
            host: self.host,
            cell_id: self.cell_id,
            generation: self.generation,
            issued_at: self.grant_issued_at,
            expires_at: self.grant_expires_at,
            revoked: self.revoked,
        };
        let binding = Binding {
            policy,
            grant,
            pins: pins.finalize().into(),
        };
        if !binding.valid() {
            return Err(invalid());
        }
        Ok(Authority {
            binding,
            ledger_id: ledger_id.into(),
            unsettled: Mutex::new(None),
        })
    }
}

pub(super) fn configure(hub: &Hub, accounts: &Accounts) -> io::Result<()> {
    let raw = identities::policy_file(&hub.state, "renewal.json")?;
    let Some(writer) = &hub.writer else {
        return if raw.is_none() {
            Ok(())
        } else {
            Err(fail("lease renewal requires PostgreSQL"))
        };
    };
    let Some(bytes) = raw else {
        return writer.require_no_renewal();
    };
    let policy = exact::<PolicyFile>(&bytes)
        .filter(|p| p.version == 1 && key(&p.ledger_id))
        .ok_or_else(|| fail("invalid lease renewal policy"))?;
    let auth = policy
        .approval
        .map(|a| a.bind(hub, accounts, &policy.ledger_id))
        .transpose()?;
    writer
        .enroll_renewal(&policy.ledger_id, auth.as_ref().map(|a| &a.binding))
        .map_err(|_| fail("lease renewal enrollment rejected"))?;
    if let Some(a) = auth {
        hub.renewal
            .set(a)
            .map_err(|_| fail("duplicate lease renewal enrollment"))?;
    }
    Ok(())
}

fn probe(
    hub: &Hub,
    w: &pg::Writer,
    b: &Binding,
    expected_expires_at: u64,
) -> Result<Arc<()>, Error> {
    if !hub
        .renewal
        .get()
        .is_some_and(|a| a.binding == *b && a.approved(hub))
    {
        return Err(Error::Denied);
    }
    let name = w.renewal_target(b)?;
    let epoch = hub
        .sessions
        .lock()
        .map_err(|_| Error::Unavailable)?
        .get(&b.policy.host)
        .ok_or(Error::Unavailable)?
        .stream_epoch
        .clone();
    let target = reference(&b.policy);
    let until = Instant::now() + Duration::from_secs(6);
    let v = live::send_before(
        hub,
        &b.policy.host,
        &epoch,
        &["status", &target],
        until,
        |j| {
            j.advisory = true;
            j.read_timeout = Duration::from_secs(5);
        },
    )
    .ok_or(Error::Unavailable)?;
    let now = live::clock().ok_or(Error::Unavailable)?;
    if Instant::now() >= until {
        return Err(Error::Unavailable);
    }
    if observed_stopped(&v, b, &name) {
        let _ = w.mark_renewal_terminal(b, State::Stopped);
        return Err(Error::Conflict);
    }
    if !matches_status(&v, b, &name, expected_expires_at, now) {
        return Err(Error::Denied);
    }
    Ok(epoch)
}

pub(crate) struct Dispatch {
    epoch: Arc<()>,
    request: RenewalRequest,
    quota: u16,
}

impl Dispatch {
    fn current(&self, hub: &Hub, alias: &str) -> bool {
        hub.sessions.lock().ok().is_some_and(|sessions| {
            sessions
                .get(alias)
                .is_some_and(|s| Arc::ptr_eq(&self.epoch, &s.stream_epoch))
        })
    }

    pub(crate) fn execute(
        &self,
        hub: &Hub,
        alias: &str,
        job: &Job,
        exchange: &mut impl FnMut(&[String], Duration) -> io::Result<Reply>,
    ) -> io::Result<Reply> {
        let denied = || Err(json!({"error": "lease renewal unavailable"}));
        let unconfirmed = || Err(json!({"error": "lease renewal unconfirmed; reconcile status"}));
        let (Some(w), Some(a)) = (&hub.writer, hub.renewal.get()) else {
            return Ok(denied());
        };
        let b = &a.binding;
        let Some(expected_new_expiry) = self.request.new_expires_at() else {
            return Ok(denied());
        };
        let [verb, target, until_arg] = job.args.as_slice() else {
            return Ok(denied());
        };
        let fresh = || {
            !job.expired(Instant::now())
                && self.current(hub, alias)
                && live::clock().is_some_and(|now| now < self.request.current_expires_at)
        };
        if alias != b.policy.host
            || verb != "renew"
            || *target != reference(&b.policy)
            || *until_arg != expected_new_expiry.to_string()
            || !a.approved(hub)
            || !fresh()
        {
            return Ok(denied());
        }
        let Ok(claimed) = w.claim_renewal(b, &self.request, self.quota, fresh) else {
            return Ok(denied());
        };
        if !fresh() {
            // The request_id and sequence are spent; settle unconfirmed and never replay.
            let _ = a.settle(w, &claimed.request_id, None);
            return Ok(unconfirmed());
        }
        let until = Instant::now() + job.read_timeout;
        let response = exchange(&job.args, job.read_timeout);
        let confirmed = response
            .as_ref()
            .ok()
            .and_then(|reply| reply.as_ref().ok())
            .filter(|_| {
                Instant::now() < until
                    && self.current(hub, alias)
                    && live::clock().is_some_and(|now| now < claimed.requested_expires_at)
            })
            .and_then(|value| {
                let now = live::clock()?;
                ack_matches(value, b, &claimed.name, claimed.requested_expires_at, now)
                    .then_some(claimed.requested_expires_at)
            });
        let settled = a.settle(w, &claimed.request_id, confirmed);
        // Propagate transport failure so the link owner drops the broken session.
        let _ = response?;
        match (settled, confirmed) {
            (Some(status), Some(exp)) if status.current_expires_at == exp => Ok(Ok(json!(status))),
            _ => Ok(unconfirmed()),
        }
    }
}

fn answer(result: Result<Status, Error>) -> Answer {
    match result {
        Ok(s) => reply(200, json!(s)),
        Err(Error::Invalid) => bad(),
        Err(Error::Denied) => denied(),
        Err(Error::Conflict) => error(409, "check renewal status"),
        Err(_) => failed(),
    }
}

fn authorized_actor(actor: &str, roster: &Roster, b: &Binding, allow_owner: bool) -> bool {
    linked(roster, &b.policy.runner, &b.policy.owner)
        && (actor == b.policy.runner || (allow_owner && actor == b.policy.owner))
}

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    head: &hyper::http::request::Parts,
    body: &[u8],
    request: Option<&str>,
) -> Answer {
    let Some(a) = hub.renewal.get() else {
        return denied();
    };
    let b = &a.binding;
    let allow_owner = head.uri.path() != RENEW;
    if !authorized_actor(actor, roster, b, allow_owner) {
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
        let status = w.renewal_status(b);
        if let Ok(ref s) = status {
            a.reconcile(w, s);
        }
        return answer(w.renewal_status(b));
    }
    let Some(id) = request.filter(|id| {
        key(id) && *id != b.policy.policy_id && *id != b.grant.grant_id && head.method == "POST"
    }) else {
        return bad();
    };
    match head.uri.path() {
        REVOKE => {
            let Some(input) = exact::<RevokeBody>(body) else {
                return bad();
            };
            if input.policy_id != b.policy.policy_id || input.grant_id != b.grant.grant_id {
                return bad();
            }
            answer(w.revoke_renewal(b, id))
        }
        RENEW => {
            let Some(input) = exact::<RenewBody>(body) else {
                return bad();
            };
            let req = RenewalRequest {
                request_id: id.into(),
                policy_id: input.policy_id,
                grant_id: input.grant_id,
                cell_id: input.cell_id,
                generation: input.generation,
                current_expires_at: input.current_expires_at,
                step_seconds: input.step_seconds,
            };
            if !req.valid() {
                return bad();
            }
            let status = match w.renewal_status(b) {
                Ok(s) => s,
                Err(e) => return answer(Err(e)),
            };
            if a.reconcile(w, &status) {
                return error(409, "renewal pending reconciliation");
            }
            let Some(now) = live::clock() else {
                return failed();
            };
            let requested_expires_at = match status.can_renew(&req, now) {
                Ok(exp) => exp,
                Err(_) => return error(409, "check renewal status"),
            };
            let epoch = match probe(hub, w, b, status.current_expires_at) {
                Ok(epoch) => epoch,
                Err(e) => return answer(Err(e)),
            };
            let Some(quota) = roster.get(actor).map(|acct| acct.quota) else {
                return denied();
            };
            let job = Dispatch {
                epoch: epoch.clone(),
                request: req,
                quota,
            };
            let target = reference(&b.policy);
            let until_arg = requested_expires_at.to_string();
            let now_tick = Instant::now();
            let result = live::send_before(
                hub,
                &b.policy.host,
                &epoch,
                &["renew", &target, &until_arg],
                now_tick + Duration::from_secs(18),
                |j| {
                    j.advisory = false;
                    j.renewal = Some(Box::new(job));
                    j.until = now_tick + Duration::from_secs(2);
                    j.read_timeout = Duration::from_secs(15);
                },
            );
            match result {
                Some(v) if Status::parse(v.to_string().as_bytes()).is_some() => reply(200, v),
                _ => error(409, "lease renewal unconfirmed; reconcile status"),
            }
        }
        _ => bad(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY_ID: &str = "0123456789abcdef0123456789abcdef";
    const GRANT_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CELL: &str = "c-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn sample_binding() -> Binding {
        Binding {
            policy: Policy {
                policy_id: POLICY_ID.into(),
                runner: "runner".into(),
                owner: "member".into(),
                host: "worker-01".into(),
                cell_id: CELL.into(),
                generation: 2,
                initial_expires_at: 400,
                step_seconds: 300,
                max_end_at: 1_000,
                max_renewals: 3,
            },
            grant: Grant {
                grant_id: GRANT_ID.into(),
                policy_id: POLICY_ID.into(),
                runner: "runner".into(),
                owner: "member".into(),
                host: "worker-01".into(),
                cell_id: CELL.into(),
                generation: 2,
                issued_at: 100,
                expires_at: 1_000,
                revoked: false,
            },
            pins: [0x56; 32],
        }
    }

    #[test]
    fn policy_and_request_bodies_are_closed_named_objects() {
        let null_policy = br#"{"version":1,"ledger_id":"aaa","approval":null}"#;
        assert!(exact::<PolicyFile>(null_policy).is_some());
        for bad in [
            r#"{"version":1,"ledger_id":"aaa"}"#,
            r#"{"version":1,"ledger_id":"aaa","approval":null,"approval":null}"#,
            r#"[1,"aaa",null]"#,
            r#"{"version":1,"ledger_id":"aaa","approval":null,"extra":true}"#,
        ] {
            assert!(exact::<PolicyFile>(bad.as_bytes()).is_none(), "{bad}");
        }

        let renew = json!({
            "policy_id": POLICY_ID,
            "grant_id": GRANT_ID,
            "cell_id": CELL,
            "generation": 2,
            "current_expires_at": 400,
            "step_seconds": 300
        });
        assert!(exact::<RenewBody>(&serde_json::to_vec(&renew).unwrap()).is_some());
        for field in ["runner", "host", "max_end_at", "request_id", "owner"] {
            let mut extra = renew.clone();
            extra[field] = json!("override");
            assert!(exact::<RenewBody>(&serde_json::to_vec(&extra).unwrap()).is_none());
        }
        assert!(exact::<RenewBody>(br#"["a","b","c",2,400,300]"#).is_none());

        let revoke = json!({"policy_id": POLICY_ID, "grant_id": GRANT_ID});
        assert!(exact::<RevokeBody>(&serde_json::to_vec(&revoke).unwrap()).is_some());
        assert!(exact::<RevokeBody>(br#"{"policy_id":"a","grant_id":"b","force":true}"#).is_none());
    }

    #[test]
    fn route_authorization_isolates_cross_runner_and_owner_capabilities() {
        let b = sample_binding();
        let roster: Roster = serde_json::from_value(json!({
            "member": {"role": "member", "kind": "user", "quota": 0},
            "other-member": {"role": "member", "kind": "user", "quota": 0},
            "runner": {"role": "runner", "kind": "service", "quota": 1, "compute_owner": "member"},
            "other-runner": {"role": "runner", "kind": "service", "quota": 1, "compute_owner": "member"}
        }))
        .unwrap();

        // Bound runner can both read/revoke and renew.
        assert!(authorized_actor("runner", &roster, &b, false));
        assert!(authorized_actor("runner", &roster, &b, true));

        // Linked owner can read and revoke, but cannot call /renew.
        assert!(!authorized_actor("member", &roster, &b, false));
        assert!(authorized_actor("member", &roster, &b, true));

        // Cross-runner and other members are always refused.
        assert!(!authorized_actor("other-runner", &roster, &b, false));
        assert!(!authorized_actor("other-runner", &roster, &b, true));
        assert!(!authorized_actor("other-member", &roster, &b, true));
        assert!(!authorized_actor("operator", &roster, &b, true));

        // Unlinked or internet-enabled runner is refused.
        let mut unlinked = roster.clone();
        unlinked.get_mut("runner").unwrap().compute_owner = None;
        assert!(!authorized_actor("runner", &unlinked, &b, true));

        let mut internet = roster;
        internet.get_mut("runner").unwrap().compute_network = Some("internet".into());
        assert!(!authorized_actor("runner", &internet, &b, true));
    }

    #[test]
    fn worker_status_and_acknowledgement_require_exact_target_generation_and_expiry() {
        let b = sample_binding();
        let status = json!({
            "host": "worker-01",
            "id": CELL,
            "name": "sandbox-0123456789ab",
            "generation": 2,
            "state": "running",
            "image": "ubuntu:24.04",
            "network": "none",
            "expires_at": 400
        });
        assert!(matches_status(
            &status,
            &b,
            "sandbox-0123456789ab",
            400,
            100
        ));
        assert!(!matches_status(
            &status,
            &b,
            "sandbox-0123456789ab",
            400,
            400
        ));

        let mut stopped = status.clone();
        stopped["state"] = json!("stopped");
        assert!(observed_stopped(&stopped, &b, "sandbox-0123456789ab"));
        assert!(!matches_status(
            &stopped,
            &b,
            "sandbox-0123456789ab",
            400,
            100
        ));

        let ack = json!({
            "host": "worker-01",
            "id": CELL,
            "name": "sandbox-0123456789ab",
            "generation": 2,
            "state": "running",
            "image": "ubuntu:24.04",
            "network": "none",
            "expires_at": 700
        });
        assert!(ack_matches(&ack, &b, "sandbox-0123456789ab", 700, 100));
        // Refuses past hard ceiling.
        assert!(!ack_matches(&ack, &b, "sandbox-0123456789ab", 1_001, 100));

        for (field, bad) in [
            ("host", json!("worker-02")),
            ("id", json!("c-00000000000000000000000000000000")),
            ("name", json!("sandbox-other")),
            ("generation", json!(3)),
            ("state", json!("stopped")),
            ("image", json!("busybox")),
            ("network", json!("internet")),
            ("expires_at", json!(699)),
            ("expires_at", json!(701)),
            ("error", json!("failed")),
            ("extra", json!(true)),
        ] {
            let mut tampered = ack.clone();
            tampered[field] = bad;
            assert!(
                !ack_matches(&tampered, &b, "sandbox-0123456789ab", 700, 100),
                "{field}"
            );
        }
    }

    #[test]
    fn route_matching_only_matches_exact_renewal_paths() {
        assert!(route("/v1/compute/renewal"));
        assert!(route("/v1/compute/renewal/renew"));
        assert!(route("/v1/compute/renewal/revoke"));
        for other in [
            "/v1/compute/renewal/",
            "/v1/compute/renewal/create",
            "/v1/compute/renewal/start",
            "/v1/cells",
        ] {
            assert!(!route(other), "{other}");
        }
    }

    #[test]
    fn dispatch_never_issues_launch_or_start_verbs_to_recreate_a_lost_guest() {
        let hub = super::super::tests::isolated_hub();
        let req = RenewalRequest {
            request_id: "11111111111111111111111111111111".into(),
            policy_id: POLICY_ID.into(),
            grant_id: GRANT_ID.into(),
            cell_id: CELL.into(),
            generation: 2,
            current_expires_at: 400,
            step_seconds: 300,
        };
        let dispatch = Dispatch {
            epoch: Arc::new(()),
            request: req,
            quota: 1,
        };
        for verb in ["create", "run", "start", "clone", "renew"] {
            let (tx, _rx) = mpsc::sync_channel(1);
            let (job, _) = Job::new(&[verb, "c-test@2", "700"], false, tx, Instant::now());
            let mut called = false;
            let result = dispatch
                .execute(&hub, "worker-01", &job, &mut |_, _| {
                    called = true;
                    Ok(Ok(json!({})))
                })
                .unwrap();
            assert!(
                !called,
                "verb {verb} must not reach worker without enrolled authority"
            );
            assert!(result.is_err());
        }
    }
}
