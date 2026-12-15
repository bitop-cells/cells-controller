//! Long-running service (RC78) and ingress route (RC80) HTTP endpoints.
//!
//! - `/v1/admin/services[/{id}]` and `/v1/admin/ingress[/{id}]` require Operator
//!   or human Manager identity.
//! - `/v1/workspace/services[/{id}]` and `/v1/workspace/ingress[/{id}]` require
//!   a human Member identity and strictly scope every read and mutation to `actor`.

use super::*;
use cells_core::long_services::{IngressRoute, LongRunningService, valid_resource_id};
use serde::Serialize;

pub(super) fn route(path: &str) -> bool {
    path == "/v1/admin/services"
        || path.starts_with("/v1/admin/services/")
        || path == "/v1/admin/ingress"
        || path.starts_with("/v1/admin/ingress/")
        || path == "/v1/workspace/services"
        || path.starts_with("/v1/workspace/services/")
        || path == "/v1/workspace/ingress"
        || path.starts_with("/v1/workspace/ingress/")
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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DesiredBody {
    desired_running: bool,
}

impl DesiredBody {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > 256 {
            return None;
        }
        if *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
            return None;
        }
        let parsed: Self = serde_json::from_slice(bytes).ok()?;
        let wire: Value = serde_json::from_slice(bytes).ok()?;
        (wire.is_object() && wire == json!(parsed)).then_some(parsed)
    }
}

enum Target<'a> {
    Services,
    Service(&'a str),
    Ingress,
    IngressRoute(&'a str),
    InvalidId,
    Unknown,
}

fn parse_target<'a>(path: &'a str, base: &str) -> Target<'a> {
    let services_root = format!("{base}/services");
    let services_prefix = format!("{base}/services/");
    let ingress_root = format!("{base}/ingress");
    let ingress_prefix = format!("{base}/ingress/");

    if path == services_root {
        return Target::Services;
    }
    if let Some(rest) = path.strip_prefix(&services_prefix) {
        if rest.contains('/') {
            return Target::Unknown;
        }
        return if valid_resource_id(rest) {
            Target::Service(rest)
        } else {
            Target::InvalidId
        };
    }
    if path == ingress_root {
        return Target::Ingress;
    }
    if let Some(rest) = path.strip_prefix(&ingress_prefix) {
        if rest.contains('/') {
            return Target::Unknown;
        }
        return if valid_resource_id(rest) {
            Target::IngressRoute(rest)
        } else {
            Target::InvalidId
        };
    }
    Target::Unknown
}

fn require_key(key: Option<&str>) -> Result<&str, Answer> {
    match key {
        Some(k) if valid_hex(k) => Ok(k),
        _ => Err(error(
            400,
            "Idempotency-Key must be 32 lowercase hex digits",
        )),
    }
}

fn map_pg_error(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Denied => denied(),
        pg::tasks::Error::Unknown => error(404, "not found"),
        pg::tasks::Error::Conflict => error(409, "service or ingress conflict"),
        pg::tasks::Error::Full | pg::tasks::Error::ServiceBusy | pg::tasks::Error::Unavailable => {
            error(503, "long services unavailable")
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
    let (owner_scope, base) = if path.starts_with("/v1/admin/") {
        if !admin_authorized(roster, actor) {
            return denied();
        }
        (None, "/v1/admin")
    } else if path.starts_with("/v1/workspace/") {
        if !member_authorized(roster, actor) {
            return denied();
        }
        (Some(actor), "/v1/workspace")
    } else {
        return error(404, "unknown route");
    };

    if owner_scope.is_none() && path == "/v1/admin/services/reconciler-status" {
        if method != "GET" {
            return denied();
        }
        if key.is_some() || !bytes.is_empty() {
            return bad();
        }
        return reply(200, json!(hub.reconciler.status_snapshot()));
    }

    if owner_scope.is_none() && path == "/v1/admin/ingress/gateway-config" {
        if method != "GET" {
            return denied();
        }
        if key.is_some() || !bytes.is_empty() {
            return bad();
        }
        let (table, opts) = match gateway::ingress::refresh_from_hub(hub) {
            Ok(compiled) => compiled,
            Err(e) => return map_pg_error(e),
        };
        let payload = gateway::ingress::build_gateway_config_response(
            &table,
            &opts,
            hub.ingress_gateway.listen_addr(),
        );
        return reply(200, json!(payload));
    }

    let target = parse_target(path, base);
    match target {
        Target::Unknown => error(404, "unknown route"),
        Target::InvalidId => bad(),
        Target::Services => match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.list_services(owner_scope) {
                    Ok(services) => reply(200, json!({"services": services})),
                    Err(e) => map_pg_error(e),
                }
            }
            "POST" => {
                if let Err(ans) = require_key(key) {
                    return ans;
                }
                let Some(service) = LongRunningService::parse(bytes) else {
                    return bad();
                };
                if let Some(scope) = owner_scope
                    && service.owner != scope
                {
                    return denied();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.upsert_service(actor, owner_scope, &service) {
                    Ok(saved) => {
                        let _ = gateway::ingress::refresh_from_hub(hub);
                        reply(200, json!({"service": saved}))
                    }
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        },
        Target::Service(id) => match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.get_service(id, owner_scope) {
                    Ok(service) => reply(200, json!({"service": service})),
                    Err(e) => map_pg_error(e),
                }
            }
            "PUT" => {
                if let Err(ans) = require_key(key) {
                    return ans;
                }
                let Some(service) = LongRunningService::parse(bytes) else {
                    return bad();
                };
                if service.id != id {
                    return bad();
                }
                if let Some(scope) = owner_scope
                    && service.owner != scope
                {
                    return denied();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.upsert_service(actor, owner_scope, &service) {
                    Ok(saved) => {
                        let _ = gateway::ingress::refresh_from_hub(hub);
                        reply(200, json!({"service": saved}))
                    }
                    Err(e) => map_pg_error(e),
                }
            }
            "PATCH" => {
                if let Err(ans) = require_key(key) {
                    return ans;
                }
                let Some(body) = DesiredBody::parse(bytes) else {
                    return bad();
                };
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.set_service_desired(actor, id, owner_scope, body.desired_running) {
                    Ok(saved) => {
                        let _ = gateway::ingress::refresh_from_hub(hub);
                        reply(200, json!({"service": saved}))
                    }
                    Err(e) => map_pg_error(e),
                }
            }
            "DELETE" => {
                if let Err(ans) = require_key(key) {
                    return ans;
                }
                if !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.delete_service(actor, id, owner_scope) {
                    Ok(()) => {
                        let _ = gateway::ingress::refresh_from_hub(hub);
                        reply(200, json!({"deleted": id}))
                    }
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        },
        Target::Ingress => match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.list_ingress_routes(owner_scope) {
                    Ok(routes) => reply(200, json!({"ingress_routes": routes})),
                    Err(e) => map_pg_error(e),
                }
            }
            "POST" => {
                if let Err(ans) = require_key(key) {
                    return ans;
                }
                let Some(ingress) = IngressRoute::parse(bytes) else {
                    return bad();
                };
                if let Some(scope) = owner_scope
                    && ingress.owner != scope
                {
                    return denied();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.upsert_ingress_route(actor, owner_scope, &ingress) {
                    Ok(saved) => {
                        let _ = gateway::ingress::refresh_from_hub(hub);
                        reply(200, json!({"ingress_route": saved}))
                    }
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        },
        Target::IngressRoute(id) => match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.get_ingress_route(id, owner_scope) {
                    Ok(ingress) => reply(200, json!({"ingress_route": ingress})),
                    Err(e) => map_pg_error(e),
                }
            }
            "PUT" => {
                if let Err(ans) = require_key(key) {
                    return ans;
                }
                let Some(ingress) = IngressRoute::parse(bytes) else {
                    return bad();
                };
                if ingress.id != id {
                    return bad();
                }
                if let Some(scope) = owner_scope
                    && ingress.owner != scope
                {
                    return denied();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.upsert_ingress_route(actor, owner_scope, &ingress) {
                    Ok(saved) => {
                        let _ = gateway::ingress::refresh_from_hub(hub);
                        reply(200, json!({"ingress_route": saved}))
                    }
                    Err(e) => map_pg_error(e),
                }
            }
            "DELETE" => {
                if let Err(ans) = require_key(key) {
                    return ans;
                }
                if !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.delete_ingress_route(actor, id, owner_scope) {
                    Ok(()) => {
                        let _ = gateway::ingress::refresh_from_hub(hub);
                        reply(200, json!({"deleted": id}))
                    }
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::isolated_hub;
    use cells_core::long_services::{
        HealthProbe, IngressAuthMode, IngressTlsMode, RestartPolicy, ServiceHealth,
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

    fn service_bytes(id: &str, owner: &str) -> Vec<u8> {
        let svc = LongRunningService {
            id: id.into(),
            name: "api".into(),
            project_id: "proj-01".into(),
            owner: owner.into(),
            team_id: Some("platform".into()),
            runtime: "microvm".into(),
            image_id: "ubuntu:24.04".into(),
            vcpu: 2,
            memory_mib: 1024,
            disk_gib: 8,
            restart_policy: RestartPolicy::Always,
            desired_running: true,
            auto_recover_on_reboot: true,
            health_probe: Some(HealthProbe {
                protocol: "http".into(),
                port: 8080,
                path: Some("/healthz".into()),
                interval_seconds: 15,
                timeout_seconds: 5,
                failure_threshold: 3,
            }),
            shared_mounts: vec![],
            egress_gateway_cell: None,
            current_cell_id: None,
            host: None,
            health: ServiceHealth::Starting,
            restart_count: 0,
            backoff_seconds: 0,
            updated_at: 1_700_000_000,
        };
        serde_json::to_vec(&svc).unwrap()
    }

    fn ingress_bytes(id: &str, owner: &str) -> Vec<u8> {
        let rt = IngressRoute {
            id: id.into(),
            hostname: "app.cells.bitop.dev".into(),
            path_prefix: "/v1".into(),
            project_id: "proj-01".into(),
            owner: owner.into(),
            target_service_id: "svc-01".into(),
            target_port: 8080,
            websocket: true,
            tls_mode: IngressTlsMode::AutoAcme,
            auth_mode: IngressAuthMode::PortalOidc,
            allowed_teams: vec![],
            enabled: true,
            updated_at: 1_700_000_000,
        };
        serde_json::to_vec(&rt).unwrap()
    }

    #[test]
    fn admin_routes_strictly_deny_non_admins() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "a".repeat(32);
        let svc = service_bytes("svc-01", "alice");
        let rt = ingress_bytes("rt-01", "alice");

        for actor in [
            "alice",
            "bob",
            "runner-one",
            "sub-one",
            "viewer-one",
            "bad-mgr",
            "ghost",
        ] {
            for (method, path, k, body) in [
                ("GET", "/v1/admin/services", None, &b""[..]),
                ("POST", "/v1/admin/services", Some(key.as_str()), &svc[..]),
                ("GET", "/v1/admin/services/svc-01", None, &b""[..]),
                (
                    "DELETE",
                    "/v1/admin/services/svc-01",
                    Some(key.as_str()),
                    &b""[..],
                ),
                ("GET", "/v1/admin/ingress", None, &b""[..]),
                ("POST", "/v1/admin/ingress", Some(key.as_str()), &rt[..]),
                (
                    "DELETE",
                    "/v1/admin/ingress/rt-01",
                    Some(key.as_str()),
                    &b""[..],
                ),
            ] {
                assert_eq!(
                    serve(&hub, actor, &roster, method, path, k, body)
                        .status()
                        .as_u16(),
                    403,
                    "actor={actor} {method} {path}"
                );
            }
        }
    }

    #[test]
    fn workspace_routes_enforce_member_identity_and_owner_scoping() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "b".repeat(32);
        let alice_svc = service_bytes("svc-01", "alice");
        let bob_svc = service_bytes("svc-01", "bob");
        let alice_rt = ingress_bytes("rt-01", "alice");
        let bob_rt = ingress_bytes("rt-01", "bob");

        // Non-member roles are strictly denied on /v1/workspace/services & ingress.
        for actor in [
            "operator",
            "admin-one",
            "bad-mgr",
            "runner-one",
            "sub-one",
            "viewer-one",
            "ghost",
        ] {
            for path in [
                "/v1/workspace/services",
                "/v1/workspace/services/svc-01",
                "/v1/workspace/ingress",
                "/v1/workspace/ingress/rt-01",
            ] {
                assert_eq!(
                    serve(&hub, actor, &roster, "GET", path, None, b"")
                        .status()
                        .as_u16(),
                    403,
                    "actor={actor} {path}"
                );
            }
        }

        // Alice attempting to create/modify a service or ingress route owned by Bob is denied (403).
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/services",
                Some(&key),
                &bob_svc
            )
            .status()
            .as_u16(),
            403
        );
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "PUT",
                "/v1/workspace/services/svc-01",
                Some(&key),
                &bob_svc
            )
            .status()
            .as_u16(),
            403
        );
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/ingress",
                Some(&key),
                &bob_rt
            )
            .status()
            .as_u16(),
            403
        );
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "PUT",
                "/v1/workspace/ingress/rt-01",
                Some(&key),
                &bob_rt
            )
            .status()
            .as_u16(),
            403
        );

        // Alice acting on her own resources passes auth and fails closed (503) without ledger.
        for (method, path, k, body) in [
            ("GET", "/v1/workspace/services", None, &b""[..]),
            (
                "POST",
                "/v1/workspace/services",
                Some(key.as_str()),
                &alice_svc[..],
            ),
            ("GET", "/v1/workspace/services/svc-01", None, &b""[..]),
            (
                "PUT",
                "/v1/workspace/services/svc-01",
                Some(key.as_str()),
                &alice_svc[..],
            ),
            (
                "PATCH",
                "/v1/workspace/services/svc-01",
                Some(key.as_str()),
                &br#"{"desired_running":false}"#[..],
            ),
            (
                "DELETE",
                "/v1/workspace/services/svc-01",
                Some(key.as_str()),
                &b""[..],
            ),
            ("GET", "/v1/workspace/ingress", None, &b""[..]),
            (
                "POST",
                "/v1/workspace/ingress",
                Some(key.as_str()),
                &alice_rt[..],
            ),
            ("GET", "/v1/workspace/ingress/rt-01", None, &b""[..]),
            (
                "PUT",
                "/v1/workspace/ingress/rt-01",
                Some(key.as_str()),
                &alice_rt[..],
            ),
            (
                "DELETE",
                "/v1/workspace/ingress/rt-01",
                Some(key.as_str()),
                &b""[..],
            ),
        ] {
            assert_eq!(
                serve(&hub, "alice", &roster, method, path, k, body)
                    .status()
                    .as_u16(),
                503,
                "alice {method} {path}"
            );
        }
    }

    #[test]
    fn admin_routes_enforce_strict_inputs_and_keys() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "c".repeat(32);
        let svc = service_bytes("svc-01", "alice");
        let rt = ingress_bytes("rt-01", "alice");

        for actor in ["operator", "admin-one"] {
            assert_eq!(
                serve(&hub, actor, &roster, "GET", "/v1/admin/services", None, b"")
                    .status()
                    .as_u16(),
                503
            );
            assert_eq!(
                serve(&hub, actor, &roster, "GET", "/v1/admin/ingress", None, b"")
                    .status()
                    .as_u16(),
                503
            );
            // Missing idempotency key rejected with 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/services",
                    None,
                    &svc
                )
                .status()
                .as_u16(),
                400
            );
            // Mismatched PUT path ID rejected with 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "PUT",
                    "/v1/admin/services/svc-other",
                    Some(&key),
                    &svc
                )
                .status()
                .as_u16(),
                400
            );
            // Invalid path ID rejected with 400; nested unknown subpath returns 404.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/services/BAD_ID",
                    None,
                    b""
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
                    "GET",
                    "/v1/admin/services/svc-01/extra",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                404
            );
            // Duplicate JSON field in PATCH rejected with 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "PATCH",
                    "/v1/admin/services/svc-01",
                    Some(&key),
                    br#"{"desired_running":true,"desired_running":false}"#
                )
                .status()
                .as_u16(),
                400
            );
            // Valid admin POST ingress reaches ledger -> 503.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/ingress",
                    Some(&key),
                    &rt
                )
                .status()
                .as_u16(),
                503
            );
        }
    }

    #[tokio::test]
    async fn full_http_pipeline_handles_services_and_blocks_query_strings() {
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

        let admin_req = Request::builder()
            .method("GET")
            .uri("/v1/admin/services")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("operator", admin_req).await, 503);

        let member_on_admin = Request::builder()
            .method("GET")
            .uri("/v1/admin/services")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", member_on_admin).await, 403);

        let member_req = Request::builder()
            .method("GET")
            .uri("/v1/workspace/ingress")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", member_req).await, 503);

        let with_query = Request::builder()
            .method("GET")
            .uri("/v1/workspace/services?owner=bob")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", with_query).await, 400);
    }

    #[tokio::test]
    async fn reconciler_status_and_gateway_config_are_strictly_admin_only_and_readonly() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "d".repeat(32);

        // Non-admin actors strictly denied (403) on both admin endpoints.
        for actor in [
            "alice",
            "bob",
            "runner-one",
            "sub-one",
            "viewer-one",
            "bad-mgr",
            "ghost",
        ] {
            for path in [
                "/v1/admin/services/reconciler-status",
                "/v1/admin/ingress/gateway-config",
            ] {
                assert_eq!(
                    serve(&hub, actor, &roster, "GET", path, None, b"")
                        .status()
                        .as_u16(),
                    403,
                    "actor={actor} {path}"
                );
            }
        }

        // Admin actors:
        // - Non-GET methods denied (403)
        // - Unexpected Idempotency-Key or body rejected (400)
        // - GET /v1/admin/services/reconciler-status returns 200 JSON status snapshot
        // - GET /v1/admin/ingress/gateway-config fails closed (503) without Postgres writer
        for actor in ["operator", "admin-one"] {
            for method in ["POST", "PUT", "PATCH", "DELETE"] {
                assert_eq!(
                    serve(
                        &hub,
                        actor,
                        &roster,
                        method,
                        "/v1/admin/services/reconciler-status",
                        Some(&key),
                        b"{}"
                    )
                    .status()
                    .as_u16(),
                    403
                );
                assert_eq!(
                    serve(
                        &hub,
                        actor,
                        &roster,
                        method,
                        "/v1/admin/ingress/gateway-config",
                        Some(&key),
                        b"{}"
                    )
                    .status()
                    .as_u16(),
                    403
                );
            }

            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/services/reconciler-status",
                    Some(&key),
                    b""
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
                    "GET",
                    "/v1/admin/ingress/gateway-config",
                    None,
                    b"{}"
                )
                .status()
                .as_u16(),
                400
            );

            let status_resp = serve(
                &hub,
                actor,
                &roster,
                "GET",
                "/v1/admin/services/reconciler-status",
                None,
                b"",
            );
            assert_eq!(status_resp.status().as_u16(), 200);
            let body = status_resp.into_body().collect().await.unwrap().to_bytes();
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["services_checked"], 0);
            assert_eq!(parsed["healthy"], 0);
            assert_eq!(parsed["unhealthy"], 0);
            assert_eq!(parsed["crash_loop"], 0);
            assert!(parsed["recent_decisions"].is_array());
            assert!(parsed["last_tick_at"].is_null());

            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/ingress/gateway-config",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                503
            );
        }
    }
}
