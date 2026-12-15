//! Software-Defined Network (SDN) registry, host IPAM, and internal `*.cells.internal`
//! DNS inspection HTTP endpoints (RC95 & RC96).
//!
//! - Admin routes (`/v1/admin/network/sdns[/{id}[/members[/{member}]|/dns]]`,
//!   `/v1/admin/network/host-subnets`) require Operator or human Manager identity.
//! - Member routes (`/v1/workspace/network/sdns[/{id}[/members[/{member}]|/dns]]`)
//!   require a human Member identity (`Account::member()`), strictly scope every read
//!   and mutation to `actor`, and enforce the per-member SDN quota (`MEMBER_SDN_QUOTA`).

use super::*;
use cells_controller::pg::sdn::AttachSdnMember;
use cells_core::sdn::{SdnNetwork, valid_member_name, valid_sdn_id};

const ADMIN_SDNS: &str = "/v1/admin/network/sdns";
const ADMIN_SDNS_PREFIX: &str = "/v1/admin/network/sdns/";
const ADMIN_HOST_SUBNETS: &str = "/v1/admin/network/host-subnets";
const WORKSPACE_SDNS: &str = "/v1/workspace/network/sdns";
const WORKSPACE_SDNS_PREFIX: &str = "/v1/workspace/network/sdns/";

pub(super) fn route(path: &str) -> bool {
    path == ADMIN_SDNS
        || path.starts_with(ADMIN_SDNS_PREFIX)
        || path == ADMIN_HOST_SUBNETS
        || path == WORKSPACE_SDNS
        || path.starts_with(WORKSPACE_SDNS_PREFIX)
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

fn require_key(key: Option<&str>) -> Result<&str, Answer> {
    match key {
        Some(k) if valid_hex(k) => Ok(k),
        _ => Err(error(
            400,
            "Idempotency-Key must be 32 lowercase hex digits",
        )),
    }
}

fn map_pg_err(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Denied => denied(),
        pg::tasks::Error::Unknown => error(404, "not found"),
        pg::tasks::Error::Conflict => error(409, "sdn conflict"),
        pg::tasks::Error::Full => error(429, "quota exceeded"),
        pg::tasks::Error::ServiceBusy | pg::tasks::Error::Unavailable => {
            error(503, "sdn registry unavailable")
        }
    }
}

enum SdnTarget<'a> {
    Collection,
    Item(&'a str),
    Members(&'a str),
    Member(&'a str, &'a str),
    Dns(&'a str),
    HostSubnets,
    InvalidId,
    Unknown,
}

fn parse_target<'a>(path: &'a str, is_admin: bool) -> SdnTarget<'a> {
    if is_admin && path == ADMIN_HOST_SUBNETS {
        return SdnTarget::HostSubnets;
    }
    let (root, prefix) = if is_admin {
        (ADMIN_SDNS, ADMIN_SDNS_PREFIX)
    } else {
        (WORKSPACE_SDNS, WORKSPACE_SDNS_PREFIX)
    };
    if path == root {
        return SdnTarget::Collection;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return SdnTarget::Unknown;
    };
    let segments: Vec<&str> = rest.split('/').collect();
    match segments.as_slice() {
        [id] => {
            if valid_sdn_id(id) {
                SdnTarget::Item(id)
            } else {
                SdnTarget::InvalidId
            }
        }
        [id, "members"] => {
            if valid_sdn_id(id) {
                SdnTarget::Members(id)
            } else {
                SdnTarget::InvalidId
            }
        }
        [id, "members", member] => {
            if valid_sdn_id(id) && valid_member_name(member) {
                SdnTarget::Member(id, member)
            } else {
                SdnTarget::InvalidId
            }
        }
        [id, "dns"] => {
            if valid_sdn_id(id) {
                SdnTarget::Dns(id)
            } else {
                SdnTarget::InvalidId
            }
        }
        _ => SdnTarget::Unknown,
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
    let (is_admin, owner_scope) = if path.starts_with("/v1/admin/network/") {
        if !admin_authorized(roster, actor) {
            return denied();
        }
        (true, None)
    } else if path.starts_with("/v1/workspace/network/") {
        if !member_authorized(roster, actor) {
            return denied();
        }
        (false, Some(actor))
    } else {
        return error(404, "unknown route");
    };

    match parse_target(path, is_admin) {
        SdnTarget::Unknown => error(404, "unknown route"),
        SdnTarget::InvalidId => bad(),
        SdnTarget::HostSubnets => match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.list_host_subnets() {
                    Ok(host_subnets) => reply(200, json!({"host_subnets": host_subnets})),
                    Err(e) => map_pg_err(e),
                }
            }
            _ => denied(),
        },
        SdnTarget::Collection => match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.list_sdns(owner_scope) {
                    Ok(sdns) => reply(200, json!({"sdns": sdns})),
                    Err(e) => map_pg_err(e),
                }
            }
            "POST" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                let Some(sdn) = SdnNetwork::parse(bytes) else {
                    return bad();
                };
                if let Some(scope) = owner_scope
                    && sdn.owner != scope
                {
                    return denied();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.upsert_sdn(actor, owner_scope, request_id, &sdn) {
                    Ok(saved) => reply(200, json!({"sdn": saved})),
                    Err(e) => map_pg_err(e),
                }
            }
            _ => denied(),
        },
        SdnTarget::Item(id) => match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.get_sdn(id, owner_scope) {
                    Ok(sdn) => reply(200, json!({"sdn": sdn})),
                    Err(e) => map_pg_err(e),
                }
            }
            "DELETE" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                if !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.delete_sdn(actor, owner_scope, request_id, id) {
                    Ok(true) => reply(200, json!({"deleted": id})),
                    Ok(false) => error(404, "not found"),
                    Err(e) => map_pg_err(e),
                }
            }
            _ => denied(),
        },
        SdnTarget::Members(id) => match method {
            "POST" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                let Some(req) = AttachSdnMember::parse(bytes) else {
                    return bad();
                };
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.attach_sdn_member(actor, owner_scope, request_id, id, &req) {
                    Ok(member) => reply(200, json!({"member": member})),
                    Err(e) => map_pg_err(e),
                }
            }
            _ => denied(),
        },
        SdnTarget::Member(id, member) => match method {
            "DELETE" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                if !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.detach_sdn_member(actor, owner_scope, request_id, id, member) {
                    Ok(true) => reply(200, json!({"detached": member, "sdn_id": id})),
                    Ok(false) => error(404, "not found"),
                    Err(e) => map_pg_err(e),
                }
            }
            _ => denied(),
        },
        SdnTarget::Dns(id) => match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.inspect_sdn_dns(id, owner_scope) {
                    Ok(dns) => reply(200, json!({"dns": dns})),
                    Err(e) => map_pg_err(e),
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
    use cells_core::{
        Isolation,
        sdn::{SdnIsolationMode, SdnRule},
    };

    fn sample_roster() -> Roster {
        let mut r = Roster::new();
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
            "admin-one".into(),
            Account {
                role: Role::Manager,
                kind: "user".into(),
                quota: 2,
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
            "bob".into(),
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
            "runner-one".into(),
            Account {
                role: Role::Runner,
                kind: "service".into(),
                quota: 2,
                compute_owner: Some("alice".into()),
                compute_network: None,
                grant: None,
            },
        );
        r.insert(
            "viewer-one".into(),
            Account {
                role: Role::Viewer,
                kind: "user".into(),
                quota: 0,
                compute_owner: None,
                compute_network: None,
                grant: None,
            },
        );
        r
    }

    fn sample_sdn_bytes(id: &str, owner: &str, zone: &str) -> Vec<u8> {
        let sdn = SdnNetwork {
            id: id.into(),
            name: "Project SDN".into(),
            owner: owner.into(),
            team: Some("team-alpha".into()),
            mode: SdnIsolationMode::ZeroTrustDirected,
            cidr_base: "10.96.1.0/24".into(),
            dns_zone: zone.into(),
            egress_policy_id: None,
            vpn_gateway_cell: None,
            rules: vec![SdnRule {
                from_member: "web".into(),
                to_member: "api".into(),
                protocol: "tcp".into(),
                port_start: 8080,
                port_end: 8080,
            }],
            enabled: true,
        };
        serde_json::to_vec(&sdn).unwrap()
    }

    fn sample_member_bytes(member: &str) -> Vec<u8> {
        let req = AttachSdnMember {
            cell_id: format!("c-{}", "a".repeat(32)),
            member_name: member.into(),
            host: "coder-01".into(),
            isolation: Isolation::Microvm,
        };
        serde_json::to_vec(&req).unwrap()
    }

    #[test]
    fn route_matching_is_strict_and_disjoint_from_other_network_routes() {
        assert!(route("/v1/admin/network/sdns"));
        assert!(route("/v1/admin/network/sdns/sdn-1"));
        assert!(route("/v1/admin/network/sdns/sdn-1/members"));
        assert!(route("/v1/admin/network/sdns/sdn-1/members/api"));
        assert!(route("/v1/admin/network/sdns/sdn-1/dns"));
        assert!(route("/v1/admin/network/host-subnets"));
        assert!(route("/v1/workspace/network/sdns"));
        assert!(route("/v1/workspace/network/sdns/sdn-1/dns"));

        assert!(!route("/v1/admin/network/egress"));
        assert!(!route("/v1/workspace/network/meshes"));
        assert!(!route("/v1/workspace/network/egress"));
        assert!(!route("/v1/workspace/network/host-subnets"));
    }

    #[test]
    fn admin_and_workspace_rbac_validation_and_idempotency_enforced() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "a".repeat(32);
        let alice_sdn = sample_sdn_bytes("sdn-alice", "alice", "alice.cells.internal");
        let bob_sdn = sample_sdn_bytes("sdn-bob", "bob", "bob.cells.internal");
        let member_body = sample_member_bytes("api");

        // Non-admin roles cannot access admin SDN or host-subnet endpoints.
        for actor in ["alice", "runner-one", "viewer-one", "ghost"] {
            assert_eq!(
                serve(&hub, actor, &roster, "GET", ADMIN_SDNS, None, b"")
                    .status()
                    .as_u16(),
                403
            );
            assert_eq!(
                serve(&hub, actor, &roster, "GET", ADMIN_HOST_SUBNETS, None, b"")
                    .status()
                    .as_u16(),
                403
            );
        }

        // Non-members cannot access workspace SDN endpoints.
        for actor in ["operator", "admin-one", "runner-one", "viewer-one", "ghost"] {
            assert_eq!(
                serve(&hub, actor, &roster, "GET", WORKSPACE_SDNS, None, b"")
                    .status()
                    .as_u16(),
                403
            );
        }

        // Member cannot create an SDN claiming another owner (403).
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                WORKSPACE_SDNS,
                Some(&key),
                &bob_sdn
            )
            .status()
            .as_u16(),
            403
        );

        // Missing or bad Idempotency-Key on mutations returns 400.
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                WORKSPACE_SDNS,
                None,
                &alice_sdn
            )
            .status()
            .as_u16(),
            400
        );
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "DELETE",
                "/v1/workspace/network/sdns/sdn-alice",
                Some("short"),
                b""
            )
            .status()
            .as_u16(),
            400
        );

        // Invalid path IDs return 400; unknown subpaths return 404.
        assert_eq!(
            serve(
                &hub,
                "operator",
                &roster,
                "GET",
                "/v1/admin/network/sdns/BAD_ID",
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
                "operator",
                &roster,
                "GET",
                "/v1/admin/network/sdns/sdn-alice/unknown",
                None,
                b""
            )
            .status()
            .as_u16(),
            404
        );

        // Valid admin and member requests pass validation and fail closed at missing writer (503).
        for (actor, method, path, k, body) in [
            ("operator", "GET", ADMIN_SDNS, None, &b""[..]),
            (
                "operator",
                "POST",
                ADMIN_SDNS,
                Some(key.as_str()),
                &alice_sdn[..],
            ),
            (
                "admin-one",
                "GET",
                "/v1/admin/network/sdns/sdn-alice",
                None,
                &b""[..],
            ),
            (
                "operator",
                "DELETE",
                "/v1/admin/network/sdns/sdn-alice",
                Some(key.as_str()),
                &b""[..],
            ),
            (
                "operator",
                "POST",
                "/v1/admin/network/sdns/sdn-alice/members",
                Some(key.as_str()),
                &member_body[..],
            ),
            (
                "operator",
                "DELETE",
                "/v1/admin/network/sdns/sdn-alice/members/api",
                Some(key.as_str()),
                &b""[..],
            ),
            (
                "operator",
                "GET",
                "/v1/admin/network/sdns/sdn-alice/dns",
                None,
                &b""[..],
            ),
            ("operator", "GET", ADMIN_HOST_SUBNETS, None, &b""[..]),
            ("alice", "GET", WORKSPACE_SDNS, None, &b""[..]),
            (
                "alice",
                "POST",
                WORKSPACE_SDNS,
                Some(key.as_str()),
                &alice_sdn[..],
            ),
            (
                "alice",
                "GET",
                "/v1/workspace/network/sdns/sdn-alice",
                None,
                &b""[..],
            ),
            (
                "alice",
                "DELETE",
                "/v1/workspace/network/sdns/sdn-alice",
                Some(key.as_str()),
                &b""[..],
            ),
            (
                "alice",
                "POST",
                "/v1/workspace/network/sdns/sdn-alice/members",
                Some(key.as_str()),
                &member_body[..],
            ),
            (
                "alice",
                "DELETE",
                "/v1/workspace/network/sdns/sdn-alice/members/api",
                Some(key.as_str()),
                &b""[..],
            ),
            (
                "alice",
                "GET",
                "/v1/workspace/network/sdns/sdn-alice/dns",
                None,
                &b""[..],
            ),
        ] {
            assert_eq!(
                serve(&hub, actor, &roster, method, path, k, body)
                    .status()
                    .as_u16(),
                503,
                "actor={actor} {method} {path}"
            );
        }
    }

    #[test]
    fn map_pg_err_returns_429_on_quota_cap_and_403_404_409_correctly() {
        assert_eq!(map_pg_err(pg::tasks::Error::Full).status().as_u16(), 429);
        assert_eq!(map_pg_err(pg::tasks::Error::Denied).status().as_u16(), 403);
        assert_eq!(map_pg_err(pg::tasks::Error::Unknown).status().as_u16(), 404);
        assert_eq!(
            map_pg_err(pg::tasks::Error::Conflict).status().as_u16(),
            409
        );
        assert_eq!(map_pg_err(pg::tasks::Error::Invalid).status().as_u16(), 400);
    }

    #[tokio::test]
    async fn full_http_pipeline_routes_sdns_and_blocks_query_strings() {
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

        // Workspace SDN route reaches SDN handler (503) rather than being shadowed by net-plane.
        let member_list = Request::builder()
            .method("GET")
            .uri("/v1/workspace/network/sdns")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", member_list).await, 503);

        // Admin host-subnets reachable by operator (503) and forbidden to member (403).
        let admin_subnets = Request::builder()
            .method("GET")
            .uri("/v1/admin/network/host-subnets")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("operator", admin_subnets).await, 503);

        let member_subnets = Request::builder()
            .method("GET")
            .uri("/v1/admin/network/host-subnets")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", member_subnets).await, 403);

        // Query string rejected with 400.
        let with_query = Request::builder()
            .method("GET")
            .uri("/v1/workspace/network/sdns?owner=bob")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", with_query).await, 400);
    }
}
