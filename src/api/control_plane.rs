//! Authenticated dynamic control-plane HTTP routes (RC62).
//!
//! Admin routes (`/v1/admin/*`) are strictly limited to Operators and human
//! Managers. Member self-service routes (`/v1/workspace/agents`,
//! `/v1/workspace/policy`) are strictly scoped to the authenticated human user
//! and bounded by their effective policy ceiling.

use super::*;
use cells_core::control_plane::{
    AgentRecord, LaunchPolicyRequest, MAX_LEASE_SECONDS, MIN_LEASE_SECONDS, PlatformPolicy,
    PolicyViolation, PoolSpec, TeamRecord, UserRecord, check_launch_policy,
};

pub(super) fn route(path: &str) -> bool {
    matches!(
        path,
        "/v1/admin/policies"
            | "/v1/admin/teams"
            | "/v1/admin/users"
            | "/v1/admin/agents"
            | "/v1/admin/pools"
            | "/v1/admin/audit"
            | "/v1/workspace/agents"
            | "/v1/workspace/cells"
            | "/v1/workspace/policy"
    ) || path.starts_with("/v1/admin/policies/")
        || path.starts_with("/v1/admin/teams/")
        || path.starts_with("/v1/admin/users/")
        || path.starts_with("/v1/admin/agents/")
        || path.starts_with("/v1/admin/pools/")
        || path.starts_with("/v1/workspace/agents/")
}

fn is_admin(roster: &Roster, actor: &str) -> bool {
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

fn is_human(roster: &Roster, actor: &str) -> bool {
    let Some(account) = roster.get(actor) else {
        return false;
    };
    account.kind == "user"
        && account.grant.is_none()
        && matches!(account.role, Role::Member | Role::Manager | Role::Operator)
}

fn is_strict_member(roster: &Roster, actor: &str) -> bool {
    cells_core::compute::label(actor)
        && actor != "operator"
        && roster.get(actor).is_some_and(Account::member)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberLaunchRequest {
    #[serde(default)]
    name: Option<String>,
    image: String,
    #[serde(default)]
    arch: Option<String>,
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    isolation: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    lease_seconds: Option<u64>,
    #[serde(default)]
    template_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedMemberLaunch {
    name: String,
    isolation: String,
    command: Vec<String>,
}

fn valid_image_input(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.' | b':')
        })
}

fn class_profile(class: &str) -> Option<(u32, u32, u32, &'static str, Option<&'static str>)> {
    match class {
        "nano" => Some((1, 512, 1, "nano", None)),
        "micro" => Some((1, 1024, 4, "micro", None)),
        "small" => Some((1, 2048, 8, "small", None)),
        "standard" => Some((2, 2048, 8, "small", Some("2"))),
        "medium" => Some((2, 4096, 20, "medium", None)),
        "large" => Some((2, 5120, 32, "large", None)),
        _ => None,
    }
}

impl MemberLaunchRequest {
    fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.is_empty() || bytes.len() > 8 * 1024 {
            return Err("invalid launch payload size");
        }
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err("launch payload must be a JSON object");
        }
        let req: Self =
            serde_json::from_slice(bytes).map_err(|_| "invalid member launch request payload")?;
        if let Some(ref name) = req.name
            && !name.is_empty()
            && !cells_core::compute::label(name)
        {
            return Err("Cell name must be a lowercase label up to 32 characters");
        }
        if !valid_image_input(&req.image) {
            return Err("invalid image identifier");
        }
        if let Some(ref arch) = req.arch
            && !matches!(arch.as_str(), "amd64" | "arm64")
        {
            return Err("arch must be amd64 or arm64");
        }
        if let Some(ref class) = req.class
            && class_profile(class).is_none()
        {
            return Err("class must be nano, micro, small, standard, medium, or large");
        }
        if let Some(ref iso) = req.isolation
            && !matches!(iso.as_str(), "microvm" | "container")
        {
            return Err("isolation must be microvm or container");
        }
        if let Some(ref net) = req.network
            && !matches!(net.as_str(), "none" | "project" | "internet")
        {
            return Err("network must be none, project, or internet");
        }
        if let Some(lease) = req.lease_seconds
            && !(MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&lease)
        {
            return Err("lease_seconds must be between 60 and 604800 seconds");
        }
        if let Some(ref tpl) = req.template_id
            && !tpl.is_empty()
            && !valid_id_segment(tpl)
        {
            return Err("invalid template_id");
        }
        Ok(req)
    }
}

fn describe_violation(v: PolicyViolation, policy: &PlatformPolicy) -> String {
    match v {
        PolicyViolation::HumanDirectLaunchDisabled => {
            format!(
                "Direct human Cell launch is disabled by policy '{}'",
                policy.name
            )
        }
        PolicyViolation::IsolationNotAllowed => format!(
            "Requested isolation is not permitted by policy '{}' (allowed: {})",
            policy.name,
            policy.allowed_isolations.join(", ")
        ),
        PolicyViolation::NetworkNotAllowed => format!(
            "Requested network is not permitted by policy '{}' (allowed: {})",
            policy.name,
            policy.allowed_networks.join(", ")
        ),
        PolicyViolation::ImageNotAllowed => format!(
            "Requested image is not in policy '{}' allowed images",
            policy.name
        ),
        PolicyViolation::OwnerCellQuotaExceeded => format!(
            "Active Cell quota reached ({} max Cells per owner under policy '{}')",
            policy.max_cells_per_owner, policy.name
        ),
        PolicyViolation::CpuExceedsPolicy => format!(
            "Requested vCPU exceeds policy '{}' maximum of {}",
            policy.name, policy.max_vcpu_per_cell
        ),
        PolicyViolation::MemoryExceedsPolicy => format!(
            "Requested memory exceeds policy '{}' maximum of {} MiB",
            policy.name, policy.max_memory_mib_per_cell
        ),
        PolicyViolation::DiskExceedsPolicy => format!(
            "Requested disk exceeds policy '{}' maximum of {} GiB",
            policy.name, policy.max_disk_gib_per_cell
        ),
        PolicyViolation::LeaseExceedsPolicy => format!(
            "Requested lease exceeds policy '{}' maximum of {}s",
            policy.name, policy.max_lease_seconds
        ),
        PolicyViolation::RenewalsExceedPolicy => {
            format!("Requested renewals exceed policy '{}' maximum", policy.name)
        }
        PolicyViolation::IdleSuspendExceedsPolicy => format!(
            "Idle suspend configuration violates policy '{}'",
            policy.name
        ),
        PolicyViolation::SelfServiceAgentsDisabled
        | PolicyViolation::AgentQuotaExceedsOwnerPolicy => {
            format!("Request violates policy '{}'", policy.name)
        }
    }
}

fn evaluate_member_launch(
    policy: Option<&PlatformPolicy>,
    req: &MemberLaunchRequest,
    active_cells: u16,
    key: &str,
) -> Result<ResolvedMemberLaunch, (u16, String)> {
    let Some(policy) = policy else {
        return Err((
            403,
            "No platform policy is assigned to your account. Ask an administrator to assign a policy before launching Cells directly.".into(),
        ));
    };

    let class = req.class.as_deref().unwrap_or("micro");
    let Some((vcpu, memory_mib, disk_gib, launch_class, cpu_override)) = class_profile(class)
    else {
        return Err((400, "unknown Cell size class".into()));
    };
    let isolation = req.isolation.as_deref().unwrap_or("microvm");
    let network = req.network.as_deref().unwrap_or("none");
    let arch = req.arch.as_deref().unwrap_or("amd64");
    let lease_seconds = req
        .lease_seconds
        .unwrap_or_else(|| 1800.min(policy.max_lease_seconds));

    let policy_image_id = if policy.allowed_image_ids.iter().any(|a| a == &req.image) {
        req.image.clone()
    } else if matches!(req.image.as_str(), "ubuntu" | "ubuntu:24.04")
        && policy.allowed_image_ids.iter().any(|a| a == "ubuntu-24-04")
    {
        "ubuntu-24-04".into()
    } else {
        req.image.clone()
    };

    let policy_req = LaunchPolicyRequest {
        isolation: isolation.into(),
        network: network.into(),
        image_id: Some(policy_image_id),
        vcpu,
        memory_mib,
        disk_gib,
        lease_seconds,
        requested_renewals: 0,
        idle_suspend_seconds: policy.idle_suspend_seconds,
        current_owner_cells: active_cells,
        is_human_direct: true,
    };

    if let Err(violations) = check_launch_policy(policy, &policy_req) {
        let reasons = violations
            .into_iter()
            .map(|v| describe_violation(v, policy))
            .collect::<Vec<_>>()
            .join("; ");
        return Err((403, reasons));
    }

    let launch_image = match req.image.as_str() {
        "busybox" => "busybox",
        "ubuntu" | "ubuntu:24.04" => "ubuntu:24.04",
        other if other.starts_with("ubuntu-") => "ubuntu:24.04",
        _ => {
            return Err((
                400,
                format!(
                    "Unsupported runtime image '{}'. Use ubuntu:24.04, ubuntu-24-04, or busybox.",
                    req.image
                ),
            ));
        }
    };

    let name = match req.name.as_deref() {
        Some(n) if !n.is_empty() => n.to_owned(),
        _ => format!("cell-{}", &key[..12]),
    };

    let lease_u32 = u32::try_from(lease_seconds)
        .map_err(|_| (400, "lease_seconds exceeds worker maximum (86400s)".into()))?;
    let ttl_str = lease_u32.to_string();

    let mut flags: Vec<&str> = vec![
        "--class",
        launch_class,
        "--image",
        launch_image,
        "--network",
        network,
        "--ttl",
        &ttl_str,
    ];
    if let Some(cpu) = cpu_override {
        flags.extend(["--cpu", cpu]);
    }
    if let Err(reason) = cells_core::compute::Launch::parse(&name, &flags) {
        return Err((400, reason.into()));
    }

    let mut command = vec![
        "request".to_string(),
        key.to_string(),
        "run".to_string(),
        name.clone(),
        "--class".to_string(),
        launch_class.to_string(),
        "--image".to_string(),
        launch_image.to_string(),
        "--network".to_string(),
        network.to_string(),
        "--ttl".to_string(),
        ttl_str,
        "--arch".to_string(),
        arch.to_string(),
        "--trust".to_string(),
        "private".to_string(),
    ];
    if let Some(cpu) = cpu_override {
        command.extend(["--cpu".to_string(), cpu.to_string()]);
    }

    Ok(ResolvedMemberLaunch {
        name,
        isolation: isolation.into(),
        command,
    })
}

fn serve_member_launch(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    method: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if !is_strict_member(roster, actor) {
        return denied();
    }
    if method != "POST" {
        return denied();
    }
    let Some(key) = key.filter(|k| valid_hex(k)) else {
        return error(400, "Idempotency-Key must be 32 lowercase hex digits");
    };
    let req = match MemberLaunchRequest::parse(bytes) {
        Ok(r) => r,
        Err(msg) => return error(400, msg),
    };
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };
    let policy = match writer.effective_policy_for_user(actor) {
        Ok(p) => p,
        Err(e) => return map_pg_err(e),
    };
    let mut actors: Vec<String> = vec![actor.to_string()];
    if let Ok(agents) = workspace_agents(actor, roster) {
        actors.extend(agents.into_iter().map(|a| a.name));
    }
    let actor_refs: Vec<&str> = actors.iter().map(String::as_str).collect();
    let active_cells = match writer.active_cells_for_actors(&actor_refs) {
        Ok(count) => count,
        Err(e) => return map_pg_err(e),
    };
    let resolved = match evaluate_member_launch(policy.as_ref(), &req, active_cells, key) {
        Ok(r) => r,
        Err((code, msg)) => return error(code, &msg),
    };
    if resolved.isolation == "container" {
        return error(
            409,
            "Container isolation requires an enrolled container runtime host; select microvm or contact an operator.",
        );
    }
    let max_cells = policy.as_ref().map_or(0, |p| p.max_cells_per_owner);
    let args: Vec<&str> = resolved.command.iter().map(String::as_str).collect();
    let result = hub.execute(&args, None, (actor, max_cells));
    response_for(&Role::Member, result)
}

fn valid_id_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 48
        && seg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn map_pg_err(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Denied => denied(),
        pg::tasks::Error::Unknown => error(404, "not found"),
        pg::tasks::Error::Conflict | pg::tasks::Error::Full => {
            error(409, "control-plane conflict or policy violation")
        }
        pg::tasks::Error::ServiceBusy | pg::tasks::Error::Unavailable => {
            error(503, "control plane unavailable")
        }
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
    if path.starts_with("/v1/admin/") {
        if !is_admin(roster, actor) {
            return denied();
        }
        let Some(writer) = hub.writer.as_ref() else {
            return failed();
        };
        return serve_admin(hub, writer, actor, method, path, bytes);
    }

    if path == "/v1/workspace/cells" {
        return serve_member_launch(hub, actor, roster, method, key, bytes);
    }

    if path.starts_with("/v1/workspace/") {
        if !is_human(roster, actor) {
            return denied();
        }
        let Some(writer) = hub.writer.as_ref() else {
            return failed();
        };
        return serve_workspace(hub, writer, actor, method, path, bytes);
    }

    error(404, "unknown route")
}

fn serve_admin(
    hub: &Hub,
    writer: &pg::Writer,
    actor: &str,
    method: &str,
    path: &str,
    bytes: &[u8],
) -> Answer {
    match (method, path) {
        ("GET", "/v1/admin/policies") => match writer.list_policies() {
            Ok(policies) => reply(200, json!({ "policies": policies })),
            Err(e) => map_pg_err(e),
        },
        ("POST", "/v1/admin/policies") => {
            let Some(policy) = PlatformPolicy::parse(bytes) else {
                return bad();
            };
            match writer.upsert_policy(actor, &policy) {
                Ok(saved) => reply(200, json!({ "policy": saved })),
                Err(e) => map_pg_err(e),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/policies/") => {
            let id = &p["/v1/admin/policies/".len()..];
            if !valid_id_segment(id) {
                return bad();
            }
            match writer.delete_policy(actor, id) {
                Ok(true) => reply(200, json!({ "deleted": id })),
                Ok(false) => error(404, "policy not found"),
                Err(e) => map_pg_err(e),
            }
        }
        ("GET", "/v1/admin/teams") => match writer.list_teams() {
            Ok(teams) => reply(200, json!({ "teams": teams })),
            Err(e) => map_pg_err(e),
        },
        ("POST", "/v1/admin/teams") => {
            let Some(team) = TeamRecord::parse(bytes) else {
                return bad();
            };
            match writer.upsert_team(actor, &team) {
                Ok(saved) => reply(200, json!({ "team": saved })),
                Err(e) => map_pg_err(e),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/teams/") => {
            let id = &p["/v1/admin/teams/".len()..];
            if !valid_id_segment(id) {
                return bad();
            }
            match writer.delete_team(actor, id) {
                Ok(true) => reply(200, json!({ "deleted": id })),
                Ok(false) => error(404, "team not found"),
                Err(e) => map_pg_err(e),
            }
        }
        ("GET", "/v1/admin/users") => match writer.list_users() {
            Ok(users) => reply(200, json!({ "users": users })),
            Err(e) => map_pg_err(e),
        },
        ("POST", "/v1/admin/users") => {
            let Some(user) = UserRecord::parse(bytes) else {
                return bad();
            };
            match writer.upsert_user(actor, &user) {
                Ok(saved) => reply(200, json!({ "user": saved })),
                Err(e) => map_pg_err(e),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/users/") => {
            let id = &p["/v1/admin/users/".len()..];
            if !valid_id_segment(id) {
                return bad();
            }
            match writer.delete_user(actor, id) {
                Ok(true) => reply(200, json!({ "deleted": id })),
                Ok(false) => error(404, "user not found"),
                Err(e) => map_pg_err(e),
            }
        }
        ("GET", "/v1/admin/agents") => match writer.list_agents(None) {
            Ok(agents) => reply(200, json!({ "agents": agents })),
            Err(e) => map_pg_err(e),
        },
        ("POST", "/v1/admin/agents") => {
            let Some(agent) = AgentRecord::parse(bytes) else {
                return bad();
            };
            match writer.upsert_agent_admin(actor, &agent) {
                Ok(saved) => reply(200, json!({ "agent": saved })),
                Err(e) => map_pg_err(e),
            }
        }
        ("POST", p) if p.starts_with("/v1/admin/agents/") && p.ends_with("/bundle") => {
            let id = &p["/v1/admin/agents/".len()..p.len() - "/bundle".len()];
            if !valid_id_segment(id) {
                return bad();
            }
            agent_certs::handle_bundle(hub, writer, actor, id, None, bytes)
        }
        ("DELETE", p) if p.starts_with("/v1/admin/agents/") => {
            let id = &p["/v1/admin/agents/".len()..];
            if !valid_id_segment(id) {
                return bad();
            }
            match writer.delete_agent(actor, id, None) {
                Ok(true) => reply(200, json!({ "deleted": id })),
                Ok(false) => error(404, "agent not found"),
                Err(e) => map_pg_err(e),
            }
        }
        ("GET", "/v1/admin/pools") => match writer.list_pools() {
            Ok(pools) => reply(200, json!({ "pools": pools })),
            Err(e) => map_pg_err(e),
        },
        ("POST", "/v1/admin/pools") => {
            let Some(pool) = PoolSpec::parse(bytes) else {
                return bad();
            };
            match writer.upsert_pool(actor, &pool) {
                Ok(saved) => reply(200, json!({ "pool": saved })),
                Err(e) => map_pg_err(e),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/pools/") => {
            let id = &p["/v1/admin/pools/".len()..];
            if !valid_id_segment(id) {
                return bad();
            }
            match writer.delete_pool(actor, id) {
                Ok(true) => reply(200, json!({ "deleted": id })),
                Ok(false) => error(404, "pool not found"),
                Err(e) => map_pg_err(e),
            }
        }
        ("GET", "/v1/admin/audit") => match writer.list_cp_audit(200, None) {
            Ok(events) => reply(200, json!({ "events": events })),
            Err(e) => map_pg_err(e),
        },
        _ => denied(),
    }
}

fn serve_workspace(
    hub: &Hub,
    writer: &pg::Writer,
    actor: &str,
    method: &str,
    path: &str,
    bytes: &[u8],
) -> Answer {
    match (method, path) {
        ("GET", "/v1/workspace/policy") => match writer.effective_policy_for_user(actor) {
            Ok(policy) => reply(200, json!({ "policy": policy })),
            Err(e) => map_pg_err(e),
        },
        ("GET", "/v1/workspace/agents") => match writer.list_agents(Some(actor)) {
            Ok(agents) => reply(200, json!({ "agents": agents })),
            Err(e) => map_pg_err(e),
        },
        ("POST", "/v1/workspace/agents") => {
            let Some(agent) = AgentRecord::parse(bytes) else {
                return error(
                    400,
                    "Invalid agent payload. Check agent ID, name, quota (1-32), and allowed network.",
                );
            };
            if agent.owner_user_id != actor {
                return denied();
            }
            match writer.upsert_agent_member(actor, &agent) {
                Ok(saved) => reply(200, json!({ "agent": saved })),
                Err(pg::tasks::Error::Invalid) => {
                    let has_user = writer
                        .list_users()
                        .ok()
                        .is_some_and(|users| users.iter().any(|u| u.id == actor));
                    if !has_user {
                        error(
                            400,
                            "Your account is not provisioned in the Cloud control plane yet. Ask an administrator to create your user record and assign a policy.",
                        )
                    } else {
                        error(400, "Invalid agent configuration.")
                    }
                }
                Err(pg::tasks::Error::Conflict | pg::tasks::Error::Full) => {
                    match writer.effective_policy_for_user(actor) {
                        Ok(None) => error(
                            409,
                            "Your account has no assigned platform policy. Ask an administrator to assign one.",
                        ),
                        Ok(Some(p)) if !p.allow_self_service_agents => error(
                            409,
                            "Self-service AI agent creation is disabled by your platform policy.",
                        ),
                        _ => error(
                            409,
                            "Agent quota or policy ceiling exceeded, or agent ID belongs to another user.",
                        ),
                    }
                }
                Err(e) => map_pg_err(e),
            }
        }
        ("POST", p) if p.starts_with("/v1/workspace/agents/") && p.ends_with("/bundle") => {
            let id = &p["/v1/workspace/agents/".len()..p.len() - "/bundle".len()];
            if !valid_id_segment(id) {
                return bad();
            }
            agent_certs::handle_bundle(hub, writer, actor, id, Some(actor), bytes)
        }
        ("DELETE", p) if p.starts_with("/v1/workspace/agents/") => {
            let id = &p["/v1/workspace/agents/".len()..];
            if !valid_id_segment(id) {
                return bad();
            }
            match writer.delete_agent(actor, id, Some(actor)) {
                Ok(true) => reply(200, json!({ "deleted": id })),
                Ok(false) => error(404, "agent not found"),
                Err(e) => map_pg_err(e),
            }
        }
        _ => denied(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_roster() -> Roster {
        let mut r = BTreeMap::new();
        r.insert(
            "operator".into(),
            Account {
                role: Role::Operator,
                kind: "user".into(),
                quota: 0,
                compute_owner: None,
                compute_network: None,
                grant: None,
            },
        );
        r.insert(
            "admin-mgr".into(),
            Account {
                role: Role::Manager,
                kind: "user".into(),
                quota: 4,
                compute_owner: None,
                compute_network: None,
                grant: None,
            },
        );
        r.insert(
            "alice".into(),
            Account {
                role: Role::Member,
                kind: "user".into(),
                quota: 0,
                compute_owner: None,
                compute_network: None,
                grant: None,
            },
        );
        r.insert(
            "ci-runner".into(),
            Account {
                role: Role::Runner,
                kind: "service".into(),
                quota: 2,
                compute_owner: Some("alice".into()),
                compute_network: None,
                grant: None,
            },
        );
        r
    }

    #[test]
    fn route_matching_and_authorization_boundaries() {
        assert!(route("/v1/admin/policies"));
        assert!(route("/v1/admin/teams/eng"));
        assert!(route("/v1/workspace/agents"));
        assert!(route("/v1/workspace/cells"));
        assert!(route("/v1/workspace/policy"));
        assert!(!route("/v1/cells"));

        let roster = test_roster();
        assert!(is_admin(&roster, "operator"));
        assert!(is_admin(&roster, "admin-mgr"));
        assert!(!is_admin(&roster, "alice"));
        assert!(!is_admin(&roster, "ci-runner"));

        assert!(is_human(&roster, "alice"));
        assert!(is_human(&roster, "admin-mgr"));
        assert!(!is_human(&roster, "ci-runner"));

        assert!(is_strict_member(&roster, "alice"));
        assert!(!is_strict_member(&roster, "operator"));
        assert!(!is_strict_member(&roster, "admin-mgr"));
        assert!(!is_strict_member(&roster, "ci-runner"));
    }

    fn sample_policy() -> PlatformPolicy {
        PlatformPolicy {
            id: "dev-standard".into(),
            name: "Developer Standard".into(),
            description: "Default dev policy".into(),
            allowed_isolations: vec!["microvm".into()],
            allowed_networks: vec!["none".into(), "project".into()],
            egress_policy_id: None,
            allowed_image_ids: vec!["ubuntu-24-04".into()],
            max_cells_per_owner: 3,
            max_vcpu_per_cell: 2,
            max_memory_mib_per_cell: 2048,
            max_disk_gib_per_cell: 16,
            max_lease_seconds: 3600,
            max_renewals: 4,
            idle_suspend_seconds: Some(900),
            allow_human_direct_launch: true,
            allow_self_service_agents: true,
            updated_at: 1_765_000_000,
        }
    }

    #[test]
    fn member_launch_policy_evaluation_enforces_all_bounds() {
        let key = "a".repeat(32);
        let policy = sample_policy();

        // Allowed member launch passes policy and builds exact controller command.
        let req = MemberLaunchRequest::parse(
            br#"{"name":"dev-box","image":"ubuntu-24-04","arch":"amd64","class":"standard","isolation":"microvm","network":"project","lease_seconds":1800}"#,
        )
        .unwrap();
        let resolved = evaluate_member_launch(Some(&policy), &req, 1, &key).unwrap();
        assert_eq!(resolved.name, "dev-box");
        assert_eq!(resolved.isolation, "microvm");
        assert_eq!(resolved.command[0], "request");
        assert_eq!(resolved.command[1], key);
        assert_eq!(resolved.command[2], "run");
        assert_eq!(resolved.command[3], "dev-box");
        assert!(
            resolved
                .command
                .windows(2)
                .any(|w| w == ["--image", "ubuntu:24.04"])
        );
        assert!(
            resolved
                .command
                .windows(2)
                .any(|w| w == ["--network", "project"])
        );
        assert!(resolved.command.windows(2).any(|w| w == ["--cpu", "2"]));
        assert!(
            resolved
                .command
                .windows(2)
                .any(|w| w == ["--trust", "private"])
        );

        // Omitted name defaults safely to cell-<12hex>.
        let minimal = MemberLaunchRequest::parse(br#"{"image":"ubuntu:24.04"}"#).unwrap();
        let resolved_min = evaluate_member_launch(Some(&policy), &minimal, 0, &key).unwrap();
        assert_eq!(resolved_min.name, format!("cell-{}", &key[..12]));

        // Denied when no policy exists.
        let (code, msg) = evaluate_member_launch(None, &minimal, 0, &key).unwrap_err();
        assert_eq!(code, 403);
        assert!(msg.contains("No platform policy"));

        // Denied when direct human launch is disabled.
        let mut no_direct = policy.clone();
        no_direct.allow_human_direct_launch = false;
        let (code, msg) = evaluate_member_launch(Some(&no_direct), &minimal, 0, &key).unwrap_err();
        assert_eq!(code, 403);
        assert!(msg.contains("disabled"));

        // Denied when active Cells >= max_cells_per_owner (over-quota).
        let (code, msg) = evaluate_member_launch(Some(&policy), &minimal, 3, &key).unwrap_err();
        assert_eq!(code, 403);
        assert!(msg.contains("quota"));

        // Denied when network is disallowed.
        let net_req =
            MemberLaunchRequest::parse(br#"{"image":"ubuntu-24-04","network":"internet"}"#)
                .unwrap();
        let (code, msg) = evaluate_member_launch(Some(&policy), &net_req, 0, &key).unwrap_err();
        assert_eq!(code, 403);
        assert!(msg.contains("network"));

        // Denied when isolation is disallowed.
        let iso_req =
            MemberLaunchRequest::parse(br#"{"image":"ubuntu-24-04","isolation":"container"}"#)
                .unwrap();
        let (code, msg) = evaluate_member_launch(Some(&policy), &iso_req, 0, &key).unwrap_err();
        assert_eq!(code, 403);
        assert!(msg.contains("isolation"));

        // Denied when class exceeds policy memory/disk bounds.
        let big_req =
            MemberLaunchRequest::parse(br#"{"image":"ubuntu-24-04","class":"large"}"#).unwrap();
        let (code, msg) = evaluate_member_launch(Some(&policy), &big_req, 0, &key).unwrap_err();
        assert_eq!(code, 403);
        assert!(msg.contains("memory"));

        // Denied when lease exceeds policy max_lease_seconds.
        let lease_req =
            MemberLaunchRequest::parse(br#"{"image":"ubuntu-24-04","lease_seconds":7200}"#)
                .unwrap();
        let (code, msg) = evaluate_member_launch(Some(&policy), &lease_req, 0, &key).unwrap_err();
        assert_eq!(code, 403);
        assert!(msg.contains("lease"));

        // Denied when image is not in allowed_image_ids.
        let img_req = MemberLaunchRequest::parse(br#"{"image":"busybox"}"#).unwrap();
        let (code, msg) = evaluate_member_launch(Some(&policy), &img_req, 0, &key).unwrap_err();
        assert_eq!(code, 403);
        assert!(msg.contains("image"));

        // Spoofed owner or unknown fields are strictly rejected at parse time.
        assert!(MemberLaunchRequest::parse(br#"{"image":"ubuntu:24.04","owner":"bob"}"#).is_err());
    }

    #[tokio::test]
    async fn member_launch_http_pipeline_enforces_strict_member_auth_and_key() {
        let hub = Arc::new(crate::api::tests::isolated_hub());
        let roster = Arc::new(test_roster());
        let key = "b".repeat(32);
        let valid_body = br#"{"image":"ubuntu:24.04","class":"micro","network":"none"}"#;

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

        // Non-member callers (operator, manager, runner, unknown) are strictly denied (403).
        for actor in ["operator", "admin-mgr", "ci-runner", "ghost"] {
            let req = Request::builder()
                .method("POST")
                .uri("/v1/workspace/cells")
                .header("content-type", "application/json")
                .header("idempotency-key", &key)
                .body(Full::new(Bytes::from_static(valid_body)))
                .unwrap();
            assert_eq!(send(actor, req).await, 403, "actor={actor}");
        }

        // Non-POST methods are denied even for a valid member.
        let get_req = Request::builder()
            .method("GET")
            .uri("/v1/workspace/cells")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", get_req).await, 403);

        // Missing or malformed Idempotency-Key rejected (400).
        let no_key = Request::builder()
            .method("POST")
            .uri("/v1/workspace/cells")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(valid_body)))
            .unwrap();
        assert_eq!(send("alice", no_key).await, 400);

        let bad_key = Request::builder()
            .method("POST")
            .uri("/v1/workspace/cells")
            .header("content-type", "application/json")
            .header("idempotency-key", "not-hex")
            .body(Full::new(Bytes::from_static(valid_body)))
            .unwrap();
        assert_eq!(send("alice", bad_key).await, 400);

        // Owner spoofing attempt or query string rejected (400).
        let spoof = Request::builder()
            .method("POST")
            .uri("/v1/workspace/cells")
            .header("content-type", "application/json")
            .header("idempotency-key", &key)
            .body(Full::new(Bytes::from_static(
                br#"{"image":"ubuntu:24.04","owner":"bob"}"#,
            )))
            .unwrap();
        assert_eq!(send("alice", spoof).await, 400);

        let with_query = Request::builder()
            .method("POST")
            .uri("/v1/workspace/cells?owner=bob")
            .header("content-type", "application/json")
            .header("idempotency-key", &key)
            .body(Full::new(Bytes::from_static(valid_body)))
            .unwrap();
        assert_eq!(send("alice", with_query).await, 400);

        // Valid member request passes auth, key, and payload checks, failing closed (503) without PG writer.
        let ok_req = Request::builder()
            .method("POST")
            .uri("/v1/workspace/cells")
            .header("content-type", "application/json")
            .header("idempotency-key", &key)
            .body(Full::new(Bytes::from_static(valid_body)))
            .unwrap();
        assert_eq!(send("alice", ok_req).await, 503);
    }
}
