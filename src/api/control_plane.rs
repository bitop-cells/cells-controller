//! Authenticated dynamic control-plane HTTP routes (RC62).
//!
//! Admin routes (`/v1/admin/*`) are strictly limited to Operators and human
//! Managers. Member self-service routes (`/v1/workspace/agents`,
//! `/v1/workspace/policy`) are strictly scoped to the authenticated human user
//! and bounded by their effective policy ceiling.

use super::*;
use cells_core::control_plane::{AgentRecord, PlatformPolicy, PoolSpec, TeamRecord, UserRecord};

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
    _key: Option<&str>,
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
    }
}
