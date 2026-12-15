//! Enrolled containerd Cell endpoints on the same `/v1/cells` and
//! `/v1/placements/preview` APIs as microVMs. No silent fallback in either direction.
use super::*;
use cells_core::container::{Binding, Provider, Removal};
use pg::containers::{Enrollment, Record};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

const WIRE: &str = "containerd-v1";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: u8,
    ledger_id: String,
    enrollment: Option<PolicyEnrollment>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyEnrollment {
    host: String,
    owner: String,
    runner: String,
    provider: Provider,
}

fn exact<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Option<T> {
    let v: T = serde_json::from_slice(bytes).ok()?;
    (serde_json::to_value(&v).ok()? == serde_json::from_slice::<Value>(bytes).ok()?).then_some(v)
}

fn identity_hash(
    hub: &Hub,
    accounts: &Accounts,
    host: &str,
    owner: &str,
    runner: &str,
) -> io::Result<String> {
    let invalid = || fail("invalid container enrollment identity");
    let mut h = Sha256::new();
    h.update(b"cells/containerd-v1/identity");
    for actor in [runner, owner] {
        let der = accounts
            .initial
            .get(&format!("api-{actor}"))
            .filter(|p| !p.is_empty())
            .ok_or_else(invalid)?;
        h.update(Sha256::digest(der));
    }
    let idx = hub
        .hosts
        .iter()
        .position(|h| h == host)
        .ok_or_else(invalid)?;
    let host_pin = hub
        .pins
        .get(idx)
        .filter(|p| !p.is_empty())
        .ok_or_else(invalid)?;
    if &fs::read(hub.credentials.join(format!("{host}.der")))? != host_pin {
        return Err(invalid());
    }
    h.update(Sha256::digest(host_pin));
    h.update(Sha256::digest(
        accounts.rotation.as_deref().unwrap_or_default(),
    ));
    let digest = h.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub(super) fn configure(hub: &Hub, accounts: &Accounts) -> io::Result<()> {
    let raw = identities::policy_file(&hub.state, "containers.json")?;
    let Some(writer) = &hub.writer else {
        return if raw.is_none() {
            Ok(())
        } else {
            Err(fail("container Cells require PostgreSQL"))
        };
    };
    let Some(bytes) = raw else {
        return writer.require_no_containers();
    };
    let policy = exact::<PolicyFile>(&bytes)
        .filter(|p| p.version == 1 && valid_hex(&p.ledger_id))
        .ok_or_else(|| fail("invalid container enrollment policy"))?;
    let Some(enr) = policy.enrollment else {
        return writer.require_no_containers();
    };
    let Some(runner_acct) = accounts.roster.get(&enr.runner) else {
        return Err(fail("unknown container runner"));
    };
    if !runner_acct.dedicated_runner()
        || runner_acct.compute_owner.as_deref() != Some(enr.owner.as_str())
        || !accounts.roster.get(&enr.owner).is_some_and(Account::member)
    {
        return Err(fail(
            "container runner must be a member-linked dedicated runner",
        ));
    }
    let hash = identity_hash(hub, accounts, &enr.host, &enr.owner, &enr.runner)?;
    let bound = Enrollment {
        ledger_id: policy.ledger_id,
        host: enr.host,
        owner: enr.owner,
        runner: enr.runner,
        provider: enr.provider,
        identity_hash: hash,
    };
    writer.enroll_container(&bound)?;
    hub.container
        .set(bound)
        .map_err(|_| fail("duplicate container enrollment"))?;
    Ok(())
}

fn authorized<'a>(hub: &'a Hub, actor: &str, account: &Account) -> Option<&'a Enrollment> {
    let e = hub.container.get()?;
    if actor != e.runner
        || !account.dedicated_runner()
        || account.compute_owner.as_deref() != Some(e.owner.as_str())
    {
        return None;
    }
    Some(e)
}

fn cell_json(rec: &Record) -> Value {
    let b = &rec.binding;
    json!({
        "id": b.cell_id,
        "name": b.name,
        "host": rec.host,
        "state": rec.phase,
        "generation": b.generation,
        "image": "ubuntu:24.04",
        "network": "none",
        "isolation": "container",
        "vcpu": 1,
        "memory_mib": b.provider.limits.memory_mib,
        "disk_mib": b.provider.limits.scratch_mib,
        "expires_at": b.expires_at,
        "max_run_seconds": b.max_run_seconds,
        "allocation": b.allocation,
        "provider": b.provider,
    })
}

fn parse_worker_receipt(reply: &Value, expected_host: &str) -> Option<(Binding, String, Value)> {
    let obj = reply.as_object()?;
    if obj.get("host").and_then(Value::as_str) != Some(expected_host) {
        return None;
    }
    let binding_raw = serde_json::to_vec(obj.get("binding")?).ok()?;
    let binding = Binding::parse(&binding_raw)?;
    let state = obj.get("state")?.as_str()?.to_owned();
    let result = obj.get("result").cloned().unwrap_or(Value::Null);
    Some((binding, state, result))
}

fn parse_removal(value: &Value) -> Option<Removal> {
    let raw = serde_json::to_vec(value).ok()?;
    Removal::parse(&raw)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewReq<'a> {
    isolation: &'a str,
    class: &'a str,
    image: &'a str,
    ttl: u32,
    #[serde(default)]
    arch: Option<&'a str>,
}

/// Handle `POST /v1/placements/preview` when `isolation` is specified.
/// Returns `None` when `isolation` is absent or `"microvm"`.
pub(super) fn preview(
    hub: &Hub,
    actor: &str,
    account: &Account,
    key: Option<&str>,
    bytes: &[u8],
    obj: &Value,
) -> Option<Answer> {
    let isolation = obj.get("isolation")?;
    let Some(iso) = isolation.as_str() else {
        return Some(bad());
    };
    if iso == "microvm" {
        return None;
    }
    if iso != "container" {
        return Some(bad());
    }
    if account.role != Role::Runner {
        return Some(denied());
    }
    if key.is_some() || bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Some(bad());
    }
    let Ok(req) = serde_json::from_slice::<PreviewReq<'_>>(bytes) else {
        return Some(bad());
    };
    if req.isolation != "container" || !(15..=86400).contains(&req.ttl) {
        return Some(bad());
    }
    if !matches!(req.class, "nano" | "micro" | "small" | "medium" | "large")
        || !matches!(req.image, "ubuntu" | "ubuntu:24.04" | "busybox")
        || req.arch.is_some_and(|a| !matches!(a, "amd64" | "arm64"))
    {
        return Some(bad());
    }
    let Some(e) = authorized(hub, actor, account) else {
        return Some(reply(
            200,
            json!(Assessment::blocked_policy(
                Constraint::RunnerPolicy,
                PolicyReason::IsolationNotAllowed,
                "Container isolation is not approved for this runner.",
            )),
        ));
    };
    if req.ttl > RUNNER_MAX_TTL_SECONDS {
        return Some(reply(
            200,
            json!(Assessment::blocked_policy(
                Constraint::RunnerPolicy,
                PolicyReason::TtlExceedsLimit,
                format!(
                    "Requested TTL {}s exceeds runner max TTL of {}s. Reduce ttl to {} seconds or less.",
                    req.ttl, RUNNER_MAX_TTL_SECONDS, RUNNER_MAX_TTL_SECONDS
                ),
            )),
        ));
    }
    if req.class != "nano" {
        return Some(reply(
            200,
            json!(Assessment::blocked_policy(
                Constraint::UnsupportedIsolation,
                PolicyReason::ClassNotAllowed,
                format!(
                    "Class '{}' is not allowed for container isolation (only 'nano' is supported).",
                    req.class
                ),
            )),
        ));
    }
    if !matches!(req.image, "ubuntu" | "ubuntu:24.04")
        || req.arch.is_some_and(|a| a != e.provider.arch)
    {
        return Some(reply(
            200,
            json!(Assessment::blocked_policy(
                Constraint::UnsupportedIsolation,
                PolicyReason::IsolationNotAllowed,
                "Requested image or architecture is not supported by container isolation for this runner.",
            )),
        ));
    }
    let Ok(_slot) = hub.preview_gate.try_lock() else {
        return Some(error(503, "preview busy"));
    };
    let Some(writer) = &hub.writer else {
        return Some(failed());
    };
    match writer.runner_admission(actor, account.quota) {
        Err(_) => return Some(error(503, "quota unavailable")),
        Ok(cap) if cap.paused => {
            return Some(reply(
                200,
                json!(Assessment::blocked_policy(
                    Constraint::RunnerPolicy,
                    PolicyReason::RunnerPaused,
                    "Runner launches are currently paused by policy. Wait for an operator to resume this runner.",
                )),
            ));
        }
        Ok(cap) if cap.used >= i64::from(cap.quota) => {
            return Some(reply(
                200,
                json!(Assessment::blocked_policy(
                    Constraint::QuotaExceeded,
                    PolicyReason::QuotaExhausted,
                    format!(
                        "Runner active Cell quota is exhausted ({}/{} active Cells). Delete an existing Cell before launching another.",
                        cap.used, cap.quota
                    ),
                )),
            ));
        }
        Ok(_) => {}
    }
    if writer.container_slot_available().ok() != Some(true) {
        return Some(reply(
            200,
            json!(Assessment::blocked(Constraint::InsufficientScratch)),
        ));
    }
    let described = hub.dispatch(&e.host, &[WIRE, "describe"], true);
    let Ok(val) = described else {
        return Some(reply(
            200,
            json!(Assessment::blocked(Constraint::InventoryUnavailable)),
        ));
    };
    let ok_provider = val
        .get("provider")
        .and_then(|p| serde_json::to_vec(p).ok())
        .and_then(|b| Provider::parse(&b))
        .is_some_and(|p| p == e.provider);
    if val.get("host").and_then(Value::as_str) != Some(e.host.as_str()) || !ok_provider {
        return Some(reply(
            200,
            json!(Assessment::blocked(Constraint::UnsupportedIsolation)),
        ));
    }
    if val.get("available").and_then(Value::as_bool) != Some(true) {
        return Some(reply(
            200,
            json!(Assessment::blocked(Constraint::InsufficientScratch)),
        ));
    }
    Some(reply(
        200,
        json!({
            "decision": "fits",
            "constraints": [],
            "isolation": "container",
            "provider": e.provider,
            "limits": e.provider.limits,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchReq<'a> {
    name: &'a str,
    isolation: &'a str,
    class: &'a str,
    image: &'a str,
    ttl: u32,
    network: &'a str,
    start: bool,
    #[serde(default)]
    trust: Option<&'a str>,
    #[serde(default)]
    arch: Option<&'a str>,
    #[serde(default)]
    memory: Option<&'a str>,
    #[serde(default)]
    disk: Option<&'a str>,
}

/// Handle `POST /v1/cells` when `isolation` is specified.
/// Returns `None` when `isolation` is absent or `"microvm"`.
pub(super) fn launch(
    hub: &Hub,
    actor: &str,
    account: &Account,
    key: Option<&str>,
    bytes: &[u8],
    obj: &Value,
) -> Option<Answer> {
    let isolation = obj.get("isolation")?;
    let Some(iso) = isolation.as_str() else {
        return Some(bad());
    };
    if iso == "microvm" {
        return None;
    }
    if iso != "container" {
        return Some(bad());
    }
    let Some(key) = key.filter(|k| valid_hex(k)) else {
        return Some(error(
            400,
            "Idempotency-Key must be 32 lowercase hex digits",
        ));
    };
    let Some(e) = authorized(hub, actor, account) else {
        return Some(denied());
    };
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Some(bad());
    }
    let Ok(req) = serde_json::from_slice::<LaunchReq<'_>>(bytes) else {
        return Some(bad());
    };
    if req.isolation != "container"
        || !req.start
        || req.class != "nano"
        || !matches!(req.image, "ubuntu" | "ubuntu:24.04")
        || !(15..=3600).contains(&req.ttl)
        || req.network != "none"
        || req.trust.is_some_and(|t| t != "private")
        || req.arch.is_some_and(|a| a != e.provider.arch)
        || req.memory.is_some_and(|m| m != "512Mi")
        || req.disk.is_some_and(|d| d != "1Gi")
    {
        return Some(bad());
    }
    let Some(writer) = &hub.writer else {
        return Some(failed());
    };
    let Ok((now, allocation, cid)) = writer.container_clock_and_ids() else {
        return Some(failed());
    };
    let binding = Binding {
        provider: e.provider.clone(),
        allocation,
        cell_id: cid,
        name: req.name.to_owned(),
        generation: 1,
        expires_at: now + u64::from(req.ttl),
        max_run_seconds: req.ttl,
    };
    if !binding.at(&e.provider, req.name, now) {
        return Some(bad());
    }
    let Ok(canonical) = serde_json::to_string(&binding) else {
        return Some(failed());
    };
    if let Err(err) = writer.reserve_container(e, key, account.quota, &binding) {
        return Some(response_for(&account.role, Err(err)));
    }
    let worker_reply = hub.send(&e.host, &[WIRE, "run", &canonical]);
    let Ok(val) = worker_reply else {
        let _ = writer.mark_container_uncertain(key);
        return Some(response_for(
            &account.role,
            Err(json!({"error":"outcome unconfirmed","request_id":key})),
        ));
    };
    let Some((got_binding, state, _)) = parse_worker_receipt(&val, &e.host) else {
        let _ = writer.mark_container_uncertain(key);
        return Some(response_for(
            &account.role,
            Err(json!({"error":"outcome unconfirmed","request_id":key})),
        ));
    };
    if got_binding != binding || state != "running" {
        let _ = writer.mark_container_uncertain(key);
        return Some(response_for(
            &account.role,
            Err(json!({"error":"outcome unconfirmed","request_id":key})),
        ));
    }
    match writer.confirm_container_launch(e, key, &got_binding) {
        Ok(rec) => {
            let mut out = cell_json(&rec);
            out["request_id"] = json!(key);
            Some(reply(200, out))
        }
        Err(err) => Some(response_for(&account.role, Err(err))),
    }
}

/// Intercept `/v1/cells/{id}...` when `{id}` is a recorded container Cell.
/// Returns `None` if `{id}` is not a container Cell so the microVM path runs.
#[allow(clippy::too_many_arguments)]
pub(super) fn cell_route(
    hub: &Hub,
    actor: &str,
    account: &Account,
    method: &str,
    path: &str,
    key: Option<&str>,
    bytes: &[u8],
    obj: &Value,
) -> Option<Answer> {
    let parts = path.split('/').collect::<Vec<_>>();
    let ["", "v1", "cells", id, rest @ ..] = parts.as_slice() else {
        return None;
    };
    if !valid_id(id) {
        return None;
    }
    let writer = hub.writer.as_ref()?;
    match writer.container_exists(id) {
        Ok(false) => return None,
        Err(_) => return Some(failed()),
        Ok(true) => {}
    }
    let Some(e) = authorized(hub, actor, account) else {
        return Some(denied());
    };
    if method == "GET" && rest.is_empty() {
        if key.is_some() || !bytes.is_empty() {
            return Some(bad());
        }
        let rec = match writer.container_record(actor, id) {
            Ok(Some(r)) => r,
            Ok(None) => return Some(denied()),
            Err(err) => return Some(response_for(&account.role, Err(err))),
        };
        if rec.phase == "released" {
            return Some(reply(
                200,
                json!({
                    "id": rec.binding.cell_id,
                    "name": rec.binding.name,
                    "host": rec.host,
                    "state": "deleted",
                    "isolation": "container",
                    "generation": rec.binding.generation,
                    "removal": rec.removal,
                }),
            ));
        }
        let Ok(canonical) = serde_json::to_string(&rec.binding) else {
            return Some(failed());
        };
        let Ok(val) = hub.send(&e.host, &[WIRE, "status", &canonical]) else {
            return Some(error(503, "container worker unavailable"));
        };
        let Some((got_binding, state, result)) = parse_worker_receipt(&val, &e.host) else {
            return Some(error(503, "container status unconfirmed"));
        };
        let removal = if state == "released" {
            let Some(r) = parse_removal(&result) else {
                return Some(error(503, "container removal unconfirmed"));
            };
            Some(r)
        } else {
            None
        };
        return match writer.reconcile_container(e, id, &got_binding, &state, removal.as_ref()) {
            Ok(updated) => {
                if updated.phase == "released" {
                    Some(reply(
                        200,
                        json!({
                            "id": updated.binding.cell_id,
                            "name": updated.binding.name,
                            "host": updated.host,
                            "state": "deleted",
                            "isolation": "container",
                            "generation": updated.binding.generation,
                            "removal": updated.removal,
                        }),
                    ))
                } else {
                    Some(reply(200, cell_json(&updated)))
                }
            }
            Err(err) => Some(response_for(&account.role, Err(err))),
        };
    }

    let Some(key) = key.filter(|k| valid_hex(k)) else {
        return Some(error(
            400,
            "Idempotency-Key must be 32 lowercase hex digits",
        ));
    };

    // Lifecycle: stop, start, delete
    let op = match (method, rest) {
        ("POST", ["stop"]) => Some("stop"),
        ("POST", ["start"]) => Some("start"),
        ("DELETE", []) => Some("delete"),
        _ => None,
    };
    if let Some(verb) = op {
        if obj.as_object().is_none_or(|o| o.len() != 1) {
            return Some(bad());
        }
        let Some(generation) = obj["generation"].as_u64() else {
            return Some(error(400, "generation required"));
        };
        let rec = match writer.begin_container_op(e, key, verb, id, generation) {
            Ok(r) => r,
            Err(err) => return Some(response_for(&account.role, Err(err))),
        };
        let Ok(canonical) = serde_json::to_string(&rec.binding) else {
            return Some(failed());
        };
        let Ok(val) = hub.send(&e.host, &[WIRE, verb, &canonical]) else {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        };
        let Some((got_binding, state, result)) = parse_worker_receipt(&val, &e.host) else {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        };
        let removal = if verb == "delete" {
            let Some(r) = parse_removal(&result).filter(|r| r.proves(&got_binding)) else {
                let _ = writer.mark_container_uncertain(key);
                return Some(response_for(
                    &account.role,
                    Err(json!({"error":"outcome unconfirmed","request_id":key})),
                ));
            };
            Some(r)
        } else {
            None
        };
        return match writer.finish_container_op(
            e,
            key,
            verb,
            id,
            &got_binding,
            &state,
            removal.as_ref(),
        ) {
            Ok(updated) => {
                if verb == "delete" {
                    Some(reply(
                        200,
                        json!({
                            "id": updated.binding.cell_id,
                            "request_id": key,
                            "state": "deleted",
                            "disk_removed": true,
                            "unit_removed": true,
                            "processes_removed": true,
                            "mounts_removed": true,
                            "network_removed": true,
                            "isolation": "container",
                        }),
                    ))
                } else {
                    let mut out = cell_json(&updated);
                    out["request_id"] = json!(key);
                    Some(reply(200, out))
                }
            }
            Err(err) => Some(response_for(&account.role, Err(err))),
        };
    }

    // Exec
    if method == "POST" && rest == ["exec"] {
        if obj.as_object().is_none_or(|o| o.len() != 2) {
            return Some(bad());
        }
        let Some(generation) = obj["generation"].as_u64() else {
            return Some(error(400, "generation required"));
        };
        let Some(code) = obj["command"]
            .as_str()
            .filter(|c| !c.is_empty() && c.len() <= 1024 && !c.contains('\0'))
        else {
            return Some(bad());
        };
        let rec = match writer.begin_container_op(e, key, "exec", id, generation) {
            Ok(r) => r,
            Err(err) => return Some(response_for(&account.role, Err(err))),
        };
        let Ok(canonical) = serde_json::to_string(&rec.binding) else {
            return Some(failed());
        };
        let Ok(val) = hub.send(&e.host, &[WIRE, "exec", &canonical, code]) else {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        };
        let Some((got_binding, state, result)) = parse_worker_receipt(&val, &e.host) else {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        };
        if result.get("id").and_then(Value::as_str) != Some(*id)
            || result.get("exit_code").and_then(Value::as_i64).is_none()
            || result.get("output").and_then(Value::as_str).is_none()
        {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        }
        return match writer.finish_container_op(e, key, "exec", id, &got_binding, &state, None) {
            Ok(_) => Some(reply(
                200,
                json!({
                    "id": id,
                    "request_id": key,
                    "exit_code": result["exit_code"],
                    "output": result["output"],
                    "truncated": false,
                }),
            )),
            Err(err) => Some(response_for(&account.role, Err(err))),
        };
    }

    // File transfer: put / get
    if let ("POST", [op @ ("put" | "get")]) = (method, rest) {
        let Some(cmd) = transfer::command(op, id, obj.clone()) else {
            return Some(bad());
        };
        let Some((_, gen_str)) = cmd[1].split_once('@') else {
            return Some(bad());
        };
        let Ok(generation) = gen_str.parse::<u64>() else {
            return Some(bad());
        };
        let rec = match writer.begin_container_op(e, key, op, id, generation) {
            Ok(r) => r,
            Err(err) => return Some(response_for(&account.role, Err(err))),
        };
        let Ok(canonical) = serde_json::to_string(&rec.binding) else {
            return Some(failed());
        };
        let mut args = vec![WIRE, *op, &canonical];
        args.extend(cmd[2..].iter().map(String::as_str));
        let Ok(val) = hub.send(&e.host, &args) else {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        };
        let Some((got_binding, state, result)) = parse_worker_receipt(&val, &e.host) else {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        };
        return match writer.finish_container_op(e, key, op, id, &got_binding, &state, None) {
            Ok(_) => {
                let mut out = result;
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("request_id".into(), json!(key));
                }
                Some(reply(200, out))
            }
            Err(err) => Some(response_for(&account.role, Err(err))),
        };
    }

    // Agent terminal: /v1/cells/{id}/terminal
    if method == "POST" && rest == ["terminal"] {
        let Some(req) = terminal::Request::parse(bytes, key) else {
            return Some(bad());
        };
        let rec = match writer.begin_container_op(e, key, "tty", id, req.generation()) {
            Ok(r) => r,
            Err(err) => return Some(response_for(&account.role, Err(err))),
        };
        let Ok(canonical) = serde_json::to_string(&rec.binding) else {
            return Some(failed());
        };
        let cmd = req.command(actor, &e.owner, id);
        let mut args = vec![WIRE, "tty", &canonical];
        args.extend(cmd[2..].iter().map(String::as_str));
        let Ok(val) = hub.send(&e.host, &args) else {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        };
        let Some((got_binding, state, result)) = parse_worker_receipt(&val, &e.host) else {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        };
        let Some(checked) = req.validated(id, result) else {
            let _ = writer.mark_container_uncertain(key);
            return Some(response_for(
                &account.role,
                Err(json!({"error":"outcome unconfirmed","request_id":key})),
            ));
        };
        return match writer.finish_container_op(e, key, "tty", id, &got_binding, &state, None) {
            Ok(_) => {
                let mut out = checked;
                out["request_id"] = json!(key);
                Some(reply(200, out))
            }
            Err(err) => Some(response_for(&account.role, Err(err))),
        };
    }

    Some(error(404, "unknown route"))
}
