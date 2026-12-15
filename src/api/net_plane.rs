//! Unified networking policies, WireGuard topologies, project meshes,
//! alert rule configurations, and backup status endpoints (RC65).
//!
//! Admin routes (`/v1/admin/...`) require Operator or human Manager identities.
//! Member routes (`/v1/workspace/network/...`) are strictly read-only and scoped
//! to the authenticated member `actor`.
use super::*;
use cells_core::net_plane::{
    AlertRuleConfig, BackupStatusRecord, EgressPolicy, ProjectMeshSummary, WgPeer, valid_net_id,
};
use std::time::{SystemTime, UNIX_EPOCH};

const ADMIN_EGRESS: &str = "/v1/admin/network/egress";
const ADMIN_WG: &str = "/v1/admin/network/wireguard";
const ADMIN_MESHES: &str = "/v1/admin/network/meshes";
const ADMIN_ALERT_RULES: &str = "/v1/admin/alerts/rules";
const ADMIN_BACKUPS: &str = "/v1/admin/backups";
const WORKSPACE_NET_PREFIX: &str = "/v1/workspace/network/";
const WORKSPACE_MESHES: &str = "/v1/workspace/network/meshes";
const WORKSPACE_EGRESS: &str = "/v1/workspace/network/egress";

pub(super) fn route(path: &str) -> bool {
    is_admin_route(path) || is_workspace_route(path)
}

fn is_admin_route(path: &str) -> bool {
    path == ADMIN_EGRESS
        || path.starts_with("/v1/admin/network/egress/")
        || path == ADMIN_WG
        || path.starts_with("/v1/admin/network/wireguard/")
        || path == ADMIN_MESHES
        || path.starts_with("/v1/admin/network/meshes/")
        || path == ADMIN_ALERT_RULES
        || path.starts_with("/v1/admin/alerts/rules/")
        || path == ADMIN_BACKUPS
        || path.starts_with("/v1/admin/backups/")
}

fn is_workspace_route(path: &str) -> bool {
    path == "/v1/workspace/network" || path.starts_with(WORKSPACE_NET_PREFIX)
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

fn now_secs() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn map_pg_err(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Conflict => error(409, "conflict"),
        pg::tasks::Error::Unknown => error(404, "not found"),
        _ => error(503, "net-plane unavailable"),
    }
}

fn check_optional_key(key: Option<&str>) -> bool {
    key.is_none_or(valid_hex)
}

fn single_segment<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(prefix)?;
    (!rest.is_empty() && !rest.contains('/')).then_some(rest)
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
        ("GET", WORKSPACE_MESHES) => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.list_project_meshes(Some(actor)) {
                Ok(meshes) => reply(200, json!({"meshes": meshes})),
                Err(err) => map_pg_err(err),
            }
        }
        ("GET", WORKSPACE_EGRESS) => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.list_member_egress_policies(actor) {
                Ok(policies) => reply(200, json!({"policies": policies})),
                Err(err) => map_pg_err(err),
            }
        }
        (_, WORKSPACE_MESHES | WORKSPACE_EGRESS) => denied(),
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

    if let Some(id) = single_segment(path, "/v1/admin/network/egress/") {
        if !valid_net_id(id) {
            return bad();
        }
        return match method {
            "PUT" => {
                if !check_optional_key(key) {
                    return bad();
                }
                let Some(mut policy) = EgressPolicy::parse(bytes) else {
                    return bad();
                };
                if policy.id != id {
                    return bad();
                }
                if policy.updated_at == 0 {
                    let Some(ts) = now_secs() else {
                        return failed();
                    };
                    policy.updated_at = ts;
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.upsert_egress_policy(actor, &policy) {
                    Ok(saved) => reply(200, json!({"policy": saved})),
                    Err(err) => map_pg_err(err),
                }
            }
            "DELETE" => {
                if !check_optional_key(key) || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.delete_egress_policy(actor, id) {
                    Ok(true) => reply(200, json!({"deleted": id})),
                    Ok(false) => error(404, "not found"),
                    Err(err) => map_pg_err(err),
                }
            }
            _ => denied(),
        };
    }

    if let Some(host) = single_segment(path, "/v1/admin/network/wireguard/") {
        if !valid_net_id(host) {
            return bad();
        }
        return match method {
            "PUT" => {
                if !check_optional_key(key) {
                    return bad();
                }
                let Some(mut peer) = WgPeer::parse(bytes) else {
                    return bad();
                };
                if peer.host != host {
                    return bad();
                }
                if peer.updated_at == 0 {
                    let Some(ts) = now_secs() else {
                        return failed();
                    };
                    peer.updated_at = ts;
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.upsert_wg_peer(actor, &peer) {
                    Ok(saved) => reply(200, json!({"peer": saved})),
                    Err(err) => map_pg_err(err),
                }
            }
            "DELETE" => {
                if !check_optional_key(key) || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.delete_wg_peer(actor, host) {
                    Ok(true) => reply(200, json!({"deleted": host})),
                    Ok(false) => error(404, "not found"),
                    Err(err) => map_pg_err(err),
                }
            }
            _ => denied(),
        };
    }

    if let Some(project_id) = single_segment(path, "/v1/admin/network/meshes/") {
        if !valid_net_id(project_id) {
            return bad();
        }
        return match method {
            "PUT" => {
                if !check_optional_key(key) {
                    return bad();
                }
                let Some(mut mesh) = ProjectMeshSummary::parse(bytes) else {
                    return bad();
                };
                if mesh.project_id != project_id {
                    return bad();
                }
                if mesh.updated_at == 0 {
                    let Some(ts) = now_secs() else {
                        return failed();
                    };
                    mesh.updated_at = ts;
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.upsert_project_mesh(actor, &mesh) {
                    Ok(saved) => reply(200, json!({"mesh": saved})),
                    Err(err) => map_pg_err(err),
                }
            }
            "DELETE" => {
                if !check_optional_key(key) || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.delete_project_mesh(actor, project_id) {
                    Ok(true) => reply(200, json!({"deleted": project_id})),
                    Ok(false) => error(404, "not found"),
                    Err(err) => map_pg_err(err),
                }
            }
            _ => denied(),
        };
    }

    match (method, path) {
        ("GET", ADMIN_EGRESS) => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.list_egress_policies() {
                Ok(policies) => reply(200, json!({"policies": policies})),
                Err(err) => map_pg_err(err),
            }
        }
        ("POST" | "PUT", ADMIN_EGRESS) => {
            if !check_optional_key(key) {
                return bad();
            }
            let Some(mut policy) = EgressPolicy::parse(bytes) else {
                return bad();
            };
            if policy.updated_at == 0 {
                let Some(ts) = now_secs() else {
                    return failed();
                };
                policy.updated_at = ts;
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.upsert_egress_policy(actor, &policy) {
                Ok(saved) => reply(200, json!({"policy": saved})),
                Err(err) => map_pg_err(err),
            }
        }
        ("GET", ADMIN_WG) => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.list_wg_peers() {
                Ok(peers) => reply(200, json!({"peers": peers})),
                Err(err) => map_pg_err(err),
            }
        }
        ("POST" | "PUT", ADMIN_WG) => {
            if !check_optional_key(key) {
                return bad();
            }
            let Some(mut peer) = WgPeer::parse(bytes) else {
                return bad();
            };
            if peer.updated_at == 0 {
                let Some(ts) = now_secs() else {
                    return failed();
                };
                peer.updated_at = ts;
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.upsert_wg_peer(actor, &peer) {
                Ok(saved) => reply(200, json!({"peer": saved})),
                Err(err) => map_pg_err(err),
            }
        }
        ("GET", ADMIN_MESHES) => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.list_project_meshes(None) {
                Ok(meshes) => reply(200, json!({"meshes": meshes})),
                Err(err) => map_pg_err(err),
            }
        }
        ("POST" | "PUT", ADMIN_MESHES) => {
            if !check_optional_key(key) {
                return bad();
            }
            let Some(mut mesh) = ProjectMeshSummary::parse(bytes) else {
                return bad();
            };
            if mesh.updated_at == 0 {
                let Some(ts) = now_secs() else {
                    return failed();
                };
                mesh.updated_at = ts;
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.upsert_project_mesh(actor, &mesh) {
                Ok(saved) => reply(200, json!({"mesh": saved})),
                Err(err) => map_pg_err(err),
            }
        }
        ("GET", ADMIN_ALERT_RULES) => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.list_alert_rules() {
                Ok(rules) => reply(200, json!({"rules": rules})),
                Err(err) => map_pg_err(err),
            }
        }
        ("POST" | "PUT", ADMIN_ALERT_RULES) => {
            if !check_optional_key(key) {
                return bad();
            }
            let Some(mut rule) = AlertRuleConfig::parse(bytes) else {
                return bad();
            };
            if rule.updated_at == 0 {
                let Some(ts) = now_secs() else {
                    return failed();
                };
                rule.updated_at = ts;
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.upsert_alert_rule(actor, &rule) {
                Ok(saved) => reply(200, json!({"rule": saved})),
                Err(err) => map_pg_err(err),
            }
        }
        ("GET", ADMIN_BACKUPS) => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.list_backup_records() {
                Ok(backups) => reply(200, json!({"backups": backups})),
                Err(err) => map_pg_err(err),
            }
        }
        ("POST" | "PUT", ADMIN_BACKUPS) => {
            if !check_optional_key(key) {
                return bad();
            }
            let Some(record) = BackupStatusRecord::parse(bytes) else {
                return bad();
            };
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.record_backup_status(actor, &record) {
                Ok(saved) => reply(200, json!({"backup": saved})),
                Err(err) => map_pg_err(err),
            }
        }
        (_, ADMIN_EGRESS | ADMIN_WG | ADMIN_MESHES | ADMIN_ALERT_RULES | ADMIN_BACKUPS) => denied(),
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

    fn valid_policy_json() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "id": "egress-default",
            "name": "Default",
            "description": "Allow GitHub",
            "mode": "allowlist",
            "allowed_domains": ["github.com"],
            "allowed_cidrs": ["198.51.100.0/24"],
            "allowed_ports": [443],
            "block_private_cidrs": true,
            "updated_at": 1700000000u64
        }))
        .unwrap()
    }

    fn valid_peer_json() -> Vec<u8> {
        let pubkey = format!("{}=", "A".repeat(43));
        serde_json::to_vec(&json!({
            "host": "coder-01",
            "region": "us-east",
            "zone": "us-east-1a",
            "pool": "general",
            "public_key": pubkey,
            "endpoint": "203.0.113.10:51820",
            "mesh_ip": "10.100.0.1",
            "allowed_ips": ["10.100.0.1/32"],
            "direct_routing_enabled": true,
            "status": "healthy",
            "updated_at": 1700000000u64
        }))
        .unwrap()
    }

    fn valid_mesh_json() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "project_id": "proj-alpha",
            "name": "Alpha",
            "owner": "alice",
            "team_id": "team-alpha",
            "member_cells": ["cell-a", "cell-b"],
            "rules": [{
                "from_cell": "cell-a",
                "to_cell": "cell-b",
                "port": 8080,
                "protocol": "tcp",
                "active_streams": 1,
                "transport": "wireguard"
            }],
            "total_streams": 1,
            "updated_at": 1700000000u64
        }))
        .unwrap()
    }

    fn valid_rule_json() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "id": "rule-cpu",
            "category": "capacity_pressure",
            "warn_percent": 80,
            "critical_percent": 95,
            "enabled": true,
            "updated_at": 1700000000u64
        }))
        .unwrap()
    }

    fn valid_backup_json() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "backup_id": "bkp-1",
            "target": "offsite-s3",
            "state": "verified",
            "size_bytes": 1024,
            "operations_count": 5,
            "completed_at": 1700000000u64,
            "verified_at": 1700000005u64,
            "manifest_sha256": "a".repeat(64)
        }))
        .unwrap()
    }

    #[test]
    fn non_admin_identities_are_strictly_denied_on_all_admin_routes() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let policy = valid_policy_json();
        let peer = valid_peer_json();
        let mesh = valid_mesh_json();
        let rule = valid_rule_json();
        let backup = valid_backup_json();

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
                ("GET", ADMIN_EGRESS, &b""[..]),
                ("POST", ADMIN_EGRESS, &policy[..]),
                (
                    "PUT",
                    "/v1/admin/network/egress/egress-default",
                    &policy[..],
                ),
                (
                    "DELETE",
                    "/v1/admin/network/egress/egress-default",
                    &b""[..],
                ),
                ("GET", ADMIN_WG, &b""[..]),
                ("POST", ADMIN_WG, &peer[..]),
                ("PUT", "/v1/admin/network/wireguard/coder-01", &peer[..]),
                ("DELETE", "/v1/admin/network/wireguard/coder-01", &b""[..]),
                ("GET", ADMIN_MESHES, &b""[..]),
                ("POST", ADMIN_MESHES, &mesh[..]),
                ("DELETE", "/v1/admin/network/meshes/proj-alpha", &b""[..]),
                ("GET", ADMIN_ALERT_RULES, &b""[..]),
                ("POST", ADMIN_ALERT_RULES, &rule[..]),
                ("GET", ADMIN_BACKUPS, &b""[..]),
                ("POST", ADMIN_BACKUPS, &backup[..]),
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
    fn operator_and_human_manager_pass_auth_and_enforce_strict_validation() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let policy = valid_policy_json();
        let peer = valid_peer_json();
        let mesh = valid_mesh_json();
        let rule = valid_rule_json();
        let backup = valid_backup_json();

        for actor in ["operator", "admin-one"] {
            // Valid GET/POST/PUT/DELETE reach ledger check -> 503 (fail closed).
            for (method, path, body) in [
                ("GET", ADMIN_EGRESS, &b""[..]),
                ("POST", ADMIN_EGRESS, &policy[..]),
                (
                    "PUT",
                    "/v1/admin/network/egress/egress-default",
                    &policy[..],
                ),
                (
                    "DELETE",
                    "/v1/admin/network/egress/egress-default",
                    &b""[..],
                ),
                ("GET", ADMIN_WG, &b""[..]),
                ("POST", ADMIN_WG, &peer[..]),
                ("PUT", "/v1/admin/network/wireguard/coder-01", &peer[..]),
                ("DELETE", "/v1/admin/network/wireguard/coder-01", &b""[..]),
                ("GET", ADMIN_MESHES, &b""[..]),
                ("POST", ADMIN_MESHES, &mesh[..]),
                ("PUT", "/v1/admin/network/meshes/proj-alpha", &mesh[..]),
                ("DELETE", "/v1/admin/network/meshes/proj-alpha", &b""[..]),
                ("GET", ADMIN_ALERT_RULES, &b""[..]),
                ("POST", ADMIN_ALERT_RULES, &rule[..]),
                ("GET", ADMIN_BACKUPS, &b""[..]),
                ("POST", ADMIN_BACKUPS, &backup[..]),
            ] {
                assert_eq!(
                    serve(&hub, actor, &roster, method, path, None, body)
                        .status()
                        .as_u16(),
                    503,
                    "actor={actor} {method} {path}"
                );
            }

            // Path/body ID mismatch rejected with 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "PUT",
                    "/v1/admin/network/egress/other-id",
                    None,
                    &policy
                )
                .status()
                .as_u16(),
                400
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "PUT",
                    "/v1/admin/network/wireguard/other-host",
                    None,
                    &peer
                )
                .status()
                .as_u16(),
                400
            );

            // Invalid payloads rejected with 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_EGRESS,
                    None,
                    br#"{"id":"p1","name":"Bad","description":"","mode":"allowlist","allowed_domains":["*"],"allowed_cidrs":[],"updated_at":1}"#
                )
                .status()
                .as_u16(),
                400
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_ALERT_RULES,
                    None,
                    br#"{"id":"r1","category":"cpu","warn_percent":90,"critical_percent":80,"enabled":true,"updated_at":1}"#
                )
                .status()
                .as_u16(),
                400
            );

            // Wrong methods denied with 403.
            assert_eq!(
                serve(&hub, actor, &roster, "DELETE", ADMIN_EGRESS, None, b"")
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
                    "/v1/admin/network/egress/egress-default",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                403
            );

            // Nested unknown subpaths return 404.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/network/egress/a/b",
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
    async fn workspace_network_routes_are_strictly_member_read_only() {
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

        for path in [WORKSPACE_MESHES, WORKSPACE_EGRESS] {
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
                    .uri(path)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                assert_eq!(send(actor, req).await, 403, "actor={actor} path={path}");
            }

            // Members cannot mutate workspace network routes.
            for method in ["POST", "PUT", "DELETE", "PATCH", "HEAD"] {
                let req = Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                assert_eq!(send("alice", req).await, 403, "method={method} path={path}");
            }

            // Query strings, Origin, Idempotency-Key, and GET bodies rejected with 400.
            let with_query = Request::builder()
                .method("GET")
                .uri(format!("{path}?owner=bob"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send("alice", with_query).await, 400);

            let with_key = Request::builder()
                .method("GET")
                .uri(path)
                .header("idempotency-key", "a".repeat(32))
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send("alice", with_key).await, 400);

            // Authorized member reaches ledger check -> 503 fail closed.
            let ok_req = Request::builder()
                .method("GET")
                .uri(path)
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send("alice", ok_req).await, 503);
        }

        // Members cannot edit or read admin policies via HTTP pipeline.
        let member_admin = Request::builder()
            .method("GET")
            .uri(ADMIN_EGRESS)
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", member_admin).await, 403);
    }
}
