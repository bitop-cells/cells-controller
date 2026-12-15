//! Live GPU / iGPU inventory, scheduling preview, and claim reclamation endpoints (RC90).
//!
//! - Admin routes (`/v1/admin/compute/gpus[...]`) require Operator or human
//!   Manager identity.
//! - Member route (`/v1/workspace/compute/gpus`) is strictly read-only (`GET`)
//!   for human Member identities and aggregates counts per `(pool, arch, class)`
//!   without exposing host names, device IDs, device paths, or tenant Cell IDs.

use super::*;
use cells_controller::pg::gpu::{
    DiscoveredHostGpu, GpuKind, GpuVendor, HostGpuRecord, canonical_profile, valid_cell_id,
    valid_host_label, validate_discovered_device,
};
use cells_core::gpu::{GpuCellSpec, PoolPolicy, evaluate_placement};
use serde::Serialize;
use std::collections::BTreeMap;

const ADMIN_GPUS: &str = "/v1/admin/compute/gpus";
const ADMIN_GPUS_SYNC: &str = "/v1/admin/compute/gpus/sync";
const ADMIN_GPUS_PLAN: &str = "/v1/admin/compute/gpus/plan";
const ADMIN_GPUS_RELEASE: &str = "/v1/admin/compute/gpus/release";
const WORKSPACE_GPUS: &str = "/v1/workspace/compute/gpus";

pub(super) fn route(path: &str) -> bool {
    path == ADMIN_GPUS
        || path.starts_with("/v1/admin/compute/gpus/")
        || path == WORKSPACE_GPUS
        || path.starts_with("/v1/workspace/compute/gpus/")
}

fn is_workspace_route(path: &str) -> bool {
    path == WORKSPACE_GPUS || path.starts_with("/v1/workspace/compute/gpus/")
}

fn admin_authorized(roster: &Roster, actor: &str) -> bool {
    let Some(account) = roster.get(actor) else {
        return false;
    };
    if actor == "operator" {
        return account.role == Role::Operator && account.kind == "user" && account.grant.is_none();
    }
    account.role == Role::Manager
        && account.kind == "user"
        && account.grant.is_none()
        && account.valid_for_roster()
}

fn member_authorized(roster: &Roster, actor: &str) -> bool {
    roster.get(actor).is_some_and(Account::member)
}

fn check_optional_key(key: Option<&str>) -> bool {
    key.is_none_or(valid_hex)
}

fn map_pg_err(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Denied => denied(),
        pg::tasks::Error::Unknown => error(404, "not found"),
        pg::tasks::Error::Conflict => error(409, "gpu claim conflict"),
        pg::tasks::Error::Full | pg::tasks::Error::ServiceBusy | pg::tasks::Error::Unavailable => {
            error(503, "gpu store unavailable")
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncRequest {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    devices: Option<Vec<DiscoveredHostGpu>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanRequest {
    spec: GpuCellSpec,
    #[serde(default)]
    pool_policy: Option<PoolPolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseRequest {
    cell_id: String,
    #[serde(default)]
    request_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(super) struct WorkspaceGpuClass {
    pub pool: String,
    pub arch: String,
    pub vendor: GpuVendor,
    pub kind: GpuKind,
    pub profile: String,
    pub model: String,
    pub vram_mib: Option<u32>,
    pub total: u32,
    pub available: u32,
}

/// Pure member-safe aggregation: summarizes available GPU classes/counts per
/// `(pool, arch)` without exposing host names, device IDs, host device paths,
/// or any tenant's Cell IDs.
pub(super) fn summarize_workspace_gpus(
    records: &[HostGpuRecord],
    sites: Option<&cells_controller::sites::Sites>,
) -> Vec<WorkspaceGpuClass> {
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    struct Key {
        pool: String,
        arch: String,
        vendor: GpuVendor,
        kind: GpuKind,
        profile: String,
        model: String,
        vram_mib: Option<u32>,
    }

    let mut groups: BTreeMap<Key, (u32, u32)> = BTreeMap::new();
    for rec in records {
        let site = sites.and_then(|s| s.get(&rec.host));
        let pool = site
            .and_then(|s| s["pool"].as_str())
            .unwrap_or("default")
            .to_owned();
        let arch = site
            .and_then(|s| s["arch"].as_str())
            .unwrap_or("unknown")
            .to_owned();
        let key = Key {
            pool,
            arch,
            vendor: rec.vendor,
            kind: rec.kind,
            profile: canonical_profile(rec.vendor, &rec.model),
            model: rec.model.clone(),
            vram_mib: rec.vram_mib,
        };
        let entry = groups.entry(key).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        if rec.claimed_by_cell.is_none() {
            entry.1 = entry.1.saturating_add(1);
        }
    }

    groups
        .into_iter()
        .map(|(k, (total, available))| WorkspaceGpuClass {
            pool: k.pool,
            arch: k.arch,
            vendor: k.vendor,
            kind: k.kind,
            profile: k.profile,
            model: k.model,
            vram_mib: k.vram_mib,
            total,
            available,
        })
        .collect()
}

fn parse_sync_request(bytes: &[u8]) -> Option<SyncRequest> {
    if bytes.is_empty() {
        return Some(SyncRequest {
            host: None,
            devices: None,
        });
    }
    if bytes.len() > 65_536 || *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
        return None;
    }
    let parsed: SyncRequest = serde_json::from_slice(bytes).ok()?;
    if let Some(host) = &parsed.host
        && !valid_host_label(host)
    {
        return None;
    }
    if let Some(devices) = &parsed.devices {
        parsed.host.as_ref()?;
        if devices.iter().any(|d| !validate_discovered_device(d)) {
            return None;
        }
    }
    Some(parsed)
}

fn parse_plan_request(bytes: &[u8]) -> Option<(GpuCellSpec, PoolPolicy)> {
    if bytes.is_empty()
        || bytes.len() > 65_536
        || *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{'
    {
        return None;
    }
    let parsed: PlanRequest = serde_json::from_slice(bytes).ok()?;
    let policy = parsed
        .pool_policy
        .unwrap_or_else(|| parsed.spec.policy.clone());
    // Pre-validate spec via cells-core before touching the ledger.
    let mut check = parsed.spec.clone();
    check.policy = policy.clone();
    evaluate_placement(&check, &[]).ok()?;
    Some((parsed.spec, policy))
}

fn parse_release_request(bytes: &[u8], key: Option<&str>) -> Option<(String, String)> {
    if bytes.is_empty()
        || bytes.len() > 4096
        || *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{'
    {
        return None;
    }
    let parsed: ReleaseRequest = serde_json::from_slice(bytes).ok()?;
    if !valid_cell_id(&parsed.cell_id) {
        return None;
    }
    let request_id = match (key, parsed.request_id.as_deref()) {
        (Some(hdr), Some(body_id)) if valid_hex(hdr) && hdr == body_id => hdr.to_owned(),
        (Some(hdr), None) if valid_hex(hdr) => hdr.to_owned(),
        (None, Some(body_id)) if valid_hex(body_id) => body_id.to_owned(),
        _ => return None,
    };
    Some((parsed.cell_id, request_id))
}

fn handle_admin_sync(hub: &Hub, bytes: &[u8]) -> Answer {
    let Some(req) = parse_sync_request(bytes) else {
        return bad();
    };
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };

    // Direct reported inventory path (used by tests and offline host pushes).
    if let (Some(host), Some(devices)) = (req.host.as_deref(), req.devices.as_deref()) {
        return match writer.sync_host_gpus(host, devices) {
            Ok(res) => reply(
                200,
                json!({
                    "results": [{
                        "host": res.host,
                        "ok": true,
                        "synced": res.synced,
                        "pruned": res.pruned,
                    }],
                    "devices": res.devices,
                }),
            ),
            Err(err) => map_pg_err(err),
        };
    }

    // Live worker probe path over Hub: dispatches ["gpu-inventory"].
    let targets: Vec<String> = match req.host {
        Some(host) => {
            if !hub.hosts.iter().any(|h| h == &host) {
                return error(404, "host not enrolled on controller");
            }
            vec![host]
        }
        None => {
            let mut list = hub.hosts.clone();
            list.sort();
            list
        }
    };

    let mut results = Vec::with_capacity(targets.len());
    for host in &targets {
        match hub.send(host, &["gpu-inventory"]) {
            Ok(worker_reply) => {
                let parsed: Result<Vec<DiscoveredHostGpu>, _> =
                    serde_json::from_value(worker_reply["devices"].clone());
                match parsed {
                    Ok(devices) => match writer.sync_host_gpus(host, &devices) {
                        Ok(res) => results.push(json!({
                            "host": host,
                            "ok": true,
                            "synced": res.synced,
                            "pruned": res.pruned,
                        })),
                        Err(_) => results.push(json!({
                            "host": host,
                            "ok": false,
                            "synced": 0,
                            "error": "failed to persist gpu inventory",
                        })),
                    },
                    Err(_) => results.push(json!({
                        "host": host,
                        "ok": false,
                        "synced": 0,
                        "error": "malformed worker gpu-inventory payload",
                    })),
                }
            }
            Err(err_val) => results.push(json!({
                "host": host,
                "ok": false,
                "synced": 0,
                "error": err_val["error"].as_str().unwrap_or("worker gpu-inventory failed"),
            })),
        }
    }

    reply(200, json!({ "results": results }))
}

fn serve_workspace(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    method: &str,
    path: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if !member_authorized(roster, actor) {
        return denied();
    }
    match (method, path) {
        ("GET", WORKSPACE_GPUS) => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.list_host_gpus(None) {
                Ok(records) => {
                    let classes = summarize_workspace_gpus(&records, hub.sites.as_ref());
                    reply(200, json!({ "classes": classes }))
                }
                Err(err) => map_pg_err(err),
            }
        }
        (_, WORKSPACE_GPUS) => denied(),
        _ => error(404, "unknown route"),
    }
}

fn serve_admin(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    method: &str,
    path: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if !admin_authorized(roster, actor) {
        return denied();
    }
    match (method, path) {
        ("GET", ADMIN_GPUS) => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.list_host_gpus(None) {
                Ok(devices) => {
                    let total = devices.len();
                    let claimed = devices
                        .iter()
                        .filter(|d| d.claimed_by_cell.is_some())
                        .count();
                    reply(
                        200,
                        json!({
                            "devices": devices,
                            "summary": {
                                "total": total,
                                "claimed": claimed,
                                "available": total.saturating_sub(claimed),
                            }
                        }),
                    )
                }
                Err(err) => map_pg_err(err),
            }
        }
        ("POST", ADMIN_GPUS_SYNC) => {
            if !check_optional_key(key) {
                return bad();
            }
            handle_admin_sync(hub, bytes)
        }
        ("POST", ADMIN_GPUS_PLAN) => {
            if !check_optional_key(key) {
                return bad();
            }
            let Some((spec, policy)) = parse_plan_request(bytes) else {
                return bad();
            };
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.plan_gpu_placement(&spec, &policy) {
                Ok(plan) => reply(
                    200,
                    json!({
                        "admitted": plan.selected.is_some(),
                        "plan": plan,
                    }),
                ),
                Err(err) => map_pg_err(err),
            }
        }
        ("POST", ADMIN_GPUS_RELEASE) => {
            let Some((cell_id, request_id)) = parse_release_request(bytes, key) else {
                return bad();
            };
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.release_host_gpus(&cell_id, &request_id) {
                Ok(released) => reply(
                    200,
                    json!({
                        "cell_id": cell_id,
                        "released": released.len(),
                        "devices": released,
                    }),
                ),
                Err(err) => map_pg_err(err),
            }
        }
        (_, ADMIN_GPUS | ADMIN_GPUS_SYNC | ADMIN_GPUS_PLAN | ADMIN_GPUS_RELEASE) => denied(),
        _ => error(404, "unknown route"),
    }
}

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    method: &str,
    path: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if is_workspace_route(path) {
        serve_workspace(hub, actor, roster, method, path, key, bytes)
    } else {
        serve_admin(hub, actor, roster, method, path, key, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::isolated_hub;
    use cells_controller::pg::gpu::evaluate_gpu_fleet;
    use cells_controller::sites::Sites;
    use cells_core::{
        Isolation, Resources,
        gpu::{AcceleratorVendor, DeviceRequirement, ProviderClass, RejectionReason},
    };

    fn sample_roster() -> Roster {
        let mut map = Roster::new();
        let acct = |role, kind: &str, quota| Account {
            role,
            kind: kind.into(),
            quota,
            compute_owner: None,
            compute_network: None,
            grant: None,
        };
        map.insert("operator".into(), acct(Role::Operator, "user", 0));
        map.insert("admin-one".into(), acct(Role::Manager, "user", 2));
        map.insert("bad-mgr".into(), acct(Role::Manager, "service", 2));
        map.insert("alice".into(), acct(Role::Member, "user", 0));
        map.insert("bob".into(), acct(Role::Member, "user", 0));
        map.insert("runner-one".into(), acct(Role::Runner, "service", 1));
        map.insert("sub-one".into(), acct(Role::Submitter, "service", 0));
        map.insert("viewer-one".into(), acct(Role::Viewer, "service", 0));
        map
    }

    fn valid_plan_json() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "spec": {
                "name": "spark-train",
                "isolation": "container",
                "resources": { "vcpu": 4, "memory_mib": 16384, "scratch_gib": 40 },
                "lease_seconds": 3600,
                "device": {
                    "vendor": "nvidia",
                    "profile": "nvidia-gb10",
                    "count": 1,
                    "min_vram_mib": 65536,
                    "min_driver_version": null,
                    "exclusive": true
                },
                "required_provider_class": "oci_container",
                "min_provider_version": null,
                "policy": {
                    "allow_cpu_on_gpu_pool": false,
                    "allow_remote_provider": false,
                    "allowed_classes": ["oci_container"]
                }
            }
        }))
        .unwrap()
    }

    fn valid_sync_reported_json() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "host": "bitop-spark",
            "devices": [{
                "device_id": "GPU-gb10-spark-0001",
                "vendor": "nvidia",
                "kind": "discrete_gpu",
                "model": "NVIDIA GB10",
                "vram_mib": 124607,
                "device_paths": ["/dev/nvidia0", "/dev/nvidiactl", "/dev/nvidia-uvm"],
                "exclusive": true,
                "claimed_by_cell": null
            }]
        }))
        .unwrap()
    }

    fn valid_release_json() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "cell_id": format!("c-{}", "a".repeat(32)),
            "request_id": "1".repeat(32)
        }))
        .unwrap()
    }

    #[test]
    fn admin_gpu_routes_reject_non_admin_identities() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let sync_body = valid_sync_reported_json();
        let plan_body = valid_plan_json();
        let release_body = valid_release_json();

        for actor in [
            "alice",
            "bob",
            "runner-one",
            "sub-one",
            "viewer-one",
            "bad-mgr",
            "ghost",
        ] {
            for (method, path, body) in [
                ("GET", ADMIN_GPUS, &b""[..]),
                ("POST", ADMIN_GPUS_SYNC, &sync_body[..]),
                ("POST", ADMIN_GPUS_PLAN, &plan_body[..]),
                ("POST", ADMIN_GPUS_RELEASE, &release_body[..]),
            ] {
                assert_eq!(
                    serve(&hub, actor, &roster, method, path, None, body)
                        .status()
                        .as_u16(),
                    403,
                    "actor={actor} {method} {path}"
                );
            }
        }
    }

    #[test]
    fn operator_and_human_manager_pass_auth_and_validate_payloads() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let sync_body = valid_sync_reported_json();
        let plan_body = valid_plan_json();
        let release_body = valid_release_json();
        let key = "a".repeat(32);

        for actor in ["operator", "admin-one"] {
            // Valid payloads pass auth & validation and fail closed at missing ledger (503).
            for (method, path, body) in [
                ("GET", ADMIN_GPUS, &b""[..]),
                ("POST", ADMIN_GPUS_SYNC, &b""[..]),
                ("POST", ADMIN_GPUS_SYNC, &sync_body[..]),
                ("POST", ADMIN_GPUS_PLAN, &plan_body[..]),
                ("POST", ADMIN_GPUS_RELEASE, &release_body[..]),
            ] {
                assert_eq!(
                    serve(&hub, actor, &roster, method, path, None, body)
                        .status()
                        .as_u16(),
                    503,
                    "actor={actor} {method} {path}"
                );
            }

            // Release with Idempotency-Key header and cell_id-only body also passes validation.
            let cell_only = serde_json::to_vec(&json!({
                "cell_id": format!("c-{}", "c".repeat(32))
            }))
            .unwrap();
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_GPUS_RELEASE,
                    Some(&key),
                    &cell_only
                )
                .status()
                .as_u16(),
                503
            );

            // Release missing both Idempotency-Key and request_id fails with 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_GPUS_RELEASE,
                    None,
                    &cell_only
                )
                .status()
                .as_u16(),
                400
            );

            // Sync with unconfined host device path fails with 400.
            let bad_sync = serde_json::to_vec(&json!({
                "host": "bitop-spark",
                "devices": [{
                    "device_id": "GPU-evil",
                    "vendor": "nvidia",
                    "kind": "discrete_gpu",
                    "model": "Evil",
                    "vram_mib": 1024,
                    "device_paths": ["/dev/sda"],
                    "exclusive": true
                }]
            }))
            .unwrap();
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_GPUS_SYNC,
                    None,
                    &bad_sync
                )
                .status()
                .as_u16(),
                400
            );

            // Sync with devices but no host fails with 400.
            let missing_host = serde_json::to_vec(&json!({
                "devices": []
            }))
            .unwrap();
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_GPUS_SYNC,
                    None,
                    &missing_host
                )
                .status()
                .as_u16(),
                400
            );

            // Wrong HTTP method denied with 403; unknown nested path returns 404.
            assert_eq!(
                serve(&hub, actor, &roster, "DELETE", ADMIN_GPUS, None, b"")
                    .status()
                    .as_u16(),
                403
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/compute/gpus/unknown",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                404
            );
        }
    }

    #[tokio::test]
    async fn workspace_gpu_route_is_strictly_member_read_only_over_http_pipeline() {
        let hub = Arc::new(isolated_hub());
        let roster = Arc::new(sample_roster());
        let send = |actor: &str, req: Request<Full<Bytes>>| {
            let hub = hub.clone();
            let roster = roster.clone();
            let actor = actor.to_owned();
            async move {
                handle(hub, actor, roster, req)
                    .await
                    .unwrap()
                    .status()
                    .as_u16()
            }
        };

        // Non-members are strictly denied with 403.
        for actor in [
            "operator",
            "admin-one",
            "bad-mgr",
            "runner-one",
            "sub-one",
            "viewer-one",
            "ghost",
        ] {
            let req = Request::builder()
                .method("GET")
                .uri(WORKSPACE_GPUS)
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send(actor, req).await, 403, "actor={actor}");
        }

        // Members cannot mutate workspace GPU route.
        for method in ["POST", "PUT", "DELETE", "PATCH", "HEAD"] {
            let req = Request::builder()
                .method(method)
                .uri(WORKSPACE_GPUS)
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send("alice", req).await, 403, "method={method}");
        }

        // Query strings and Idempotency-Key on GET rejected with 400.
        let with_query = Request::builder()
            .method("GET")
            .uri(format!("{WORKSPACE_GPUS}?host=bitop-spark"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", with_query).await, 400);

        let with_key = Request::builder()
            .method("GET")
            .uri(WORKSPACE_GPUS)
            .header("idempotency-key", "a".repeat(32))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", with_key).await, 400);

        // Authorized member reaches ledger check -> 503 fail closed.
        let ok_req = Request::builder()
            .method("GET")
            .uri(WORKSPACE_GPUS)
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", ok_req).await, 503);

        // Member cannot access admin GPU routes via HTTP pipeline.
        let member_admin = Request::builder()
            .method("GET")
            .uri(ADMIN_GPUS)
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", member_admin).await, 403);
    }

    #[test]
    fn workspace_summary_aggregates_by_pool_and_arch_without_leaking_host_or_cell_ids() {
        let hosts = vec!["bitop-spark".into(), "coder-gpu-01".into()];
        let sites_json = json!({
            "bitop-spark": {
                "region": "us-east",
                "zone": "us-east-1a",
                "pool": "spark-gpu",
                "arch": "arm64",
                "trust": "private"
            },
            "coder-gpu-01": {
                "region": "us-east",
                "zone": "us-east-1a",
                "pool": "x86-igpu",
                "arch": "amd64",
                "trust": "private"
            }
        })
        .to_string();
        let sites = Sites::parse(&sites_json, &hosts).unwrap();
        let bob_cell = format!("c-{}", "b".repeat(32));
        let records = vec![
            HostGpuRecord {
                host: "bitop-spark".into(),
                device_id: "GPU-gb10-secret-uuid".into(),
                vendor: GpuVendor::Nvidia,
                kind: GpuKind::DiscreteGpu,
                model: "NVIDIA GB10".into(),
                vram_mib: Some(124_607),
                device_paths: vec![
                    "/dev/nvidia0".into(),
                    "/dev/nvidiactl".into(),
                    "/dev/nvidia-uvm".into(),
                ],
                exclusive: true,
                claimed_by_cell: Some(bob_cell.clone()),
                updated_at: 1_700_000_000,
            },
            HostGpuRecord {
                host: "coder-gpu-01".into(),
                device_id: "renderD128".into(),
                vendor: GpuVendor::Intel,
                kind: GpuKind::IgpuRender,
                model: "Intel iGPU (0x46a6)".into(),
                vram_mib: None,
                device_paths: vec!["/dev/dri/renderD128".into()],
                exclusive: false,
                claimed_by_cell: None,
                updated_at: 1_700_000_000,
            },
        ];

        let classes = summarize_workspace_gpus(&records, Some(&sites));
        assert_eq!(classes.len(), 2);

        let spark = classes.iter().find(|c| c.pool == "spark-gpu").unwrap();
        assert_eq!(spark.arch, "arm64");
        assert_eq!(spark.vendor, GpuVendor::Nvidia);
        assert_eq!(spark.profile, "nvidia-gb10");
        assert_eq!(spark.total, 1);
        assert_eq!(spark.available, 0);

        let igpu = classes.iter().find(|c| c.pool == "x86-igpu").unwrap();
        assert_eq!(igpu.arch, "amd64");
        assert_eq!(igpu.vendor, GpuVendor::Intel);
        assert_eq!(igpu.total, 1);
        assert_eq!(igpu.available, 1);

        // Verify zero leakage of host names, device IDs, device paths, or other tenants' cell IDs.
        let serialized = serde_json::to_string(&classes).unwrap();
        for forbidden in [
            "bitop-spark",
            "coder-gpu-01",
            "GPU-gb10-secret-uuid",
            "renderD128",
            "/dev/nvidia0",
            "/dev/dri/renderD128",
            bob_cell.as_str(),
        ] {
            assert!(
                !serialized.contains(forbidden),
                "workspace GPU summary must not leak {forbidden}"
            );
        }
    }

    #[test]
    fn dgx_spark_arm64_placement_conflict_and_release_reclaim_cycle() {
        let mut records = vec![HostGpuRecord {
            host: "bitop-spark".into(),
            device_id: "GPU-gb10-spark-0001".into(),
            vendor: GpuVendor::Nvidia,
            kind: GpuKind::DiscreteGpu,
            model: "NVIDIA GB10".into(),
            vram_mib: Some(124_607),
            device_paths: vec![
                "/dev/nvidia0".into(),
                "/dev/nvidiactl".into(),
                "/dev/nvidia-uvm".into(),
            ],
            exclusive: true,
            claimed_by_cell: None,
            updated_at: 1_700_000_000,
        }];
        let spec = GpuCellSpec {
            name: "dgx-infer".into(),
            isolation: Isolation::Container,
            resources: Resources {
                vcpu: 4,
                memory_mib: 16_384,
                scratch_gib: 32,
            },
            lease_seconds: 3600,
            device: Some(DeviceRequirement {
                vendor: AcceleratorVendor::Nvidia,
                profile: Some("nvidia-gb10".into()),
                count: 1,
                min_vram_mib: 65_536,
                min_driver_version: None,
                exclusive: true,
            }),
            required_provider_class: Some(ProviderClass::OciContainer),
            min_provider_version: None,
            policy: PoolPolicy::default(),
        };
        let policy = PoolPolicy {
            allow_cpu_on_gpu_pool: false,
            allow_remote_provider: false,
            allowed_classes: vec![ProviderClass::OciContainer],
        };

        // 1. Free GB10 admits placement on bitop-spark.
        let free_plan = evaluate_gpu_fleet(&records, &spec, &policy).unwrap();
        assert_eq!(free_plan.selected.unwrap().host, "bitop-spark");

        // 2. Claimed 1:1 -> second workload is rejected with InsufficientDeviceUnits.
        records[0].claimed_by_cell = Some(format!("c-{}", "1".repeat(32)));
        let conflict_plan = evaluate_gpu_fleet(&records, &spec, &policy).unwrap();
        assert!(conflict_plan.selected.is_none());
        assert!(
            conflict_plan.evaluations[0]
                .reasons
                .contains(&RejectionReason::InsufficientDeviceUnits)
        );

        // 3. Released -> placement admits bitop-spark again.
        records[0].claimed_by_cell = None;
        let reclaimed_plan = evaluate_gpu_fleet(&records, &spec, &policy).unwrap();
        assert_eq!(reclaimed_plan.selected.unwrap().host, "bitop-spark");
    }
}
