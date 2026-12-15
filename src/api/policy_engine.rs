//! Authenticated IAM/Cedar Cloud Policy Engine HTTP routes (RC105).
//!
//! - `/v1/admin/iam/policies[/{id}]` and `/v1/admin/iam/simulate` require
//!   Operator or human Manager identity (`403` for everyone else).
//! - `/v1/workspace/iam/effective` is member read-only (`Account::member()`,
//!   `GET` only) and returns only Org SCPs plus the member's own user/team
//!   policies.

use super::*;
use cells_core::policy_engine::{PolicyDocument, SimulateRequest, valid_slug};

pub(super) fn route(path: &str) -> bool {
    path == "/v1/admin/iam/policies"
        || path.starts_with("/v1/admin/iam/policies/")
        || path == "/v1/admin/iam/simulate"
        || path == "/v1/workspace/iam/effective"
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

fn optional_key(key: Option<&str>) -> Result<Option<&str>, Answer> {
    match key {
        None => Ok(None),
        Some(k) if valid_hex(k) => Ok(Some(k)),
        Some(_) => Err(error(
            400,
            "Idempotency-Key must be 32 lowercase hex digits",
        )),
    }
}

fn map_pg_error(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Denied => denied(),
        pg::tasks::Error::Unknown => error(404, "policy not found"),
        pg::tasks::Error::Conflict => error(409, "duplicate idempotency key or policy conflict"),
        pg::tasks::Error::Full | pg::tasks::Error::ServiceBusy | pg::tasks::Error::Unavailable => {
            error(503, "policy engine unavailable")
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
    if path == "/v1/workspace/iam/effective" {
        if !member_authorized(roster, actor) {
            return denied();
        }
        if method != "GET" {
            return denied();
        }
        if key.is_some() || !bytes.is_empty() {
            return bad();
        }
        let Some(writer) = hub.writer.as_ref() else {
            return failed();
        };
        return match writer.list_effective_iam_policies_for_member(actor) {
            Ok(policies) => reply(200, json!({ "policies": policies })),
            Err(e) => map_pg_error(e),
        };
    }

    if path.starts_with("/v1/admin/iam/") {
        if !admin_authorized(roster, actor) {
            return denied();
        }
        return serve_admin(hub, actor, method, path, key, bytes);
    }

    error(404, "unknown route")
}

fn serve_admin(
    hub: &Hub,
    actor: &str,
    method: &str,
    path: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if path == "/v1/admin/iam/policies" {
        return match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.list_iam_policies() {
                    Ok(policies) => reply(200, json!({ "policies": policies })),
                    Err(e) => map_pg_error(e),
                }
            }
            "POST" => {
                let req_key = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                let doc = match PolicyDocument::parse(bytes) {
                    Ok(doc) => doc,
                    Err(err) => return error(400, &err.to_string()),
                };
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.upsert_iam_policy(actor, req_key, &doc) {
                    Ok(saved) => reply(200, json!({ "policy": saved })),
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        };
    }

    if path == "/v1/admin/iam/simulate" {
        if method != "POST" {
            return denied();
        }
        let opt_key = match optional_key(key) {
            Ok(k) => k,
            Err(ans) => return ans,
        };
        let sim = match SimulateRequest::parse(bytes) {
            Ok(sim) => sim,
            Err(err) => return error(400, &err.to_string()),
        };
        let Some(writer) = hub.writer.as_ref() else {
            return failed();
        };
        return match writer.simulate_iam_policy(actor, opt_key, &sim) {
            Ok(result) => reply(200, json!(result)),
            Err(e) => map_pg_error(e),
        };
    }

    if let Some(id) = path.strip_prefix("/v1/admin/iam/policies/") {
        if id.contains('/') {
            return error(404, "unknown route");
        }
        if !valid_slug(id, 63) {
            return bad();
        }
        return match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.get_iam_policy(id) {
                    Ok(policy) => reply(200, json!({ "policy": policy })),
                    Err(e) => map_pg_error(e),
                }
            }
            "DELETE" => {
                let req_key = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                if !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return failed();
                };
                match writer.delete_iam_policy(actor, req_key, id) {
                    Ok(true) => reply(200, json!({ "deleted": id })),
                    Ok(false) => error(404, "policy not found"),
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        };
    }

    error(404, "unknown route")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::isolated_hub;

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
                quota: 4,
                compute_owner: None,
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
            "submitter-one".into(),
            Account {
                role: Role::Submitter,
                kind: "service".into(),
                quota: 0,
                compute_owner: None,
                compute_network: None,
                grant: None,
            },
        );
        r
    }

    fn valid_policy_bytes(id: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "id": id,
            "name": "Dev Compute Allow",
            "scope": "user",
            "target_id": "alice",
            "enabled": true,
            "priority": 10,
            "statements": [{
                "sid": "allow-launch",
                "effect": "permit",
                "actions": ["compute:launch"],
                "resources": ["cell:*"],
                "principals": ["*"],
                "conditions": [
                    { "op": "numeric_lte", "key": "vcpu", "value": 8 }
                ]
            }]
        }))
        .unwrap()
    }

    fn valid_simulate_bytes() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "principal": {
                "kind": "user",
                "id": "alice",
                "teams": ["eng"]
            },
            "action": "compute:launch",
            "resource": {
                "kind": "cell",
                "id": "dev-1",
                "owner": "alice"
            },
            "context": {
                "vcpu": 4,
                "isolation": "microvm"
            },
            "draft_policies": [{
                "id": "draft-1",
                "name": "Draft Allow",
                "scope": "user",
                "target_id": "alice",
                "statements": [{
                    "sid": "s1",
                    "effect": "permit",
                    "actions": ["compute:launch"],
                    "resources": ["*"]
                }]
            }]
        }))
        .unwrap()
    }

    #[test]
    fn route_matching_is_exact() {
        assert!(route("/v1/admin/iam/policies"));
        assert!(route("/v1/admin/iam/policies/org-scp-1"));
        assert!(route("/v1/admin/iam/simulate"));
        assert!(route("/v1/workspace/iam/effective"));
        assert!(!route("/v1/admin/policies"));
        assert!(!route("/v1/workspace/policy"));
        assert!(!route("/v1/admin/iam/other"));
    }

    #[test]
    fn rbac_enforces_admin_and_member_boundaries() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "a".repeat(32);
        let pol = valid_policy_bytes("user-alice-1");
        let sim = valid_simulate_bytes();

        // Non-admins receive 403 on all /v1/admin/iam/* endpoints.
        for actor in [
            "alice",
            "viewer-one",
            "runner-one",
            "submitter-one",
            "ghost",
        ] {
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/iam/policies",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                403,
                "GET policies actor={actor}"
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/iam/policies/p1",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                403,
                "GET policy actor={actor}"
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/iam/policies",
                    Some(&key),
                    &pol
                )
                .status()
                .as_u16(),
                403,
                "POST policies actor={actor}"
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "DELETE",
                    "/v1/admin/iam/policies/p1",
                    Some(&key),
                    b""
                )
                .status()
                .as_u16(),
                403,
                "DELETE policy actor={actor}"
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/iam/simulate",
                    None,
                    &sim
                )
                .status()
                .as_u16(),
                403,
                "POST simulate actor={actor}"
            );
        }

        // Only human Members may call GET /v1/workspace/iam/effective (GET only).
        for actor in [
            "operator",
            "admin-one",
            "viewer-one",
            "runner-one",
            "submitter-one",
            "ghost",
        ] {
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/workspace/iam/effective",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                403,
                "workspace effective actor={actor}"
            );
        }
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/iam/effective",
                Some(&key),
                b"{}"
            )
            .status()
            .as_u16(),
            403
        );
        // Member GET passes auth and fails closed (503) without ledger.
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "GET",
                "/v1/workspace/iam/effective",
                None,
                b""
            )
            .status()
            .as_u16(),
            503
        );
    }

    #[test]
    fn admin_routes_validate_payloads_ids_and_keys() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "b".repeat(32);
        let pol = valid_policy_bytes("user-alice-1");
        let sim = valid_simulate_bytes();

        for actor in ["operator", "admin-one"] {
            // Valid requests pass auth + validation -> 503 without ledger.
            for (method, path, k, body) in [
                ("GET", "/v1/admin/iam/policies", None, &b""[..]),
                ("GET", "/v1/admin/iam/policies/p-1", None, &b""[..]),
                (
                    "POST",
                    "/v1/admin/iam/policies",
                    Some(key.as_str()),
                    &pol[..],
                ),
                (
                    "DELETE",
                    "/v1/admin/iam/policies/p-1",
                    Some(key.as_str()),
                    &b""[..],
                ),
                ("POST", "/v1/admin/iam/simulate", None, &sim[..]),
                (
                    "POST",
                    "/v1/admin/iam/simulate",
                    Some(key.as_str()),
                    &sim[..],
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

            // Missing Idempotency-Key on mutations -> 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/iam/policies",
                    None,
                    &pol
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
                    "DELETE",
                    "/v1/admin/iam/policies/p-1",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                400
            );
            // Invalid Idempotency-Key on simulate -> 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/iam/simulate",
                    Some("NOT-HEX"),
                    &sim
                )
                .status()
                .as_u16(),
                400
            );

            // Malformed JSON / unknown field / invalid policy ID -> 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/iam/policies",
                    Some(&key),
                    br#"{"id":"p1","unknown":1}"#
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
                    "/v1/admin/iam/simulate",
                    None,
                    br#"{"principal":{"kind":"user","id":"alice"},"action":"BAD","resource":{"kind":"cell","id":"c1"}}"#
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
                    "/v1/admin/iam/policies/BAD_ID",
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
                    "/v1/admin/iam/policies/p1/extra",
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
    async fn full_http_pipeline_routes_iam_and_rejects_query_strings_and_bad_json() {
        let hub = Arc::new(isolated_hub());
        let roster = Arc::new(sample_roster());
        let send = |actor: &str, req: Request<Full<Bytes>>| {
            let hub = hub.clone();
            let roster = roster.clone();
            let actor = actor.to_owned();
            async move { handle(hub, actor, roster, req).await.unwrap() }
        };

        // Query string rejected with 400 by top-level pipeline.
        let req = Request::builder()
            .method("GET")
            .uri("/v1/admin/iam/policies?scope=org_scp")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("operator", req).await.status().as_u16(), 400);

        // Non-JSON content-type rejected with 400.
        let req = Request::builder()
            .method("POST")
            .uri("/v1/admin/iam/simulate")
            .header("content-type", "text/plain")
            .body(Full::new(Bytes::from(valid_simulate_bytes())))
            .unwrap();
        assert_eq!(send("operator", req).await.status().as_u16(), 400);

        // Valid admin simulate reaches handler (503 without ledger).
        let req = Request::builder()
            .method("POST")
            .uri("/v1/admin/iam/simulate")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(valid_simulate_bytes())))
            .unwrap();
        assert_eq!(send("operator", req).await.status().as_u16(), 503);

        // Member on admin simulate gets 403 through full HTTP pipeline.
        let req = Request::builder()
            .method("POST")
            .uri("/v1/admin/iam/simulate")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(valid_simulate_bytes())))
            .unwrap();
        assert_eq!(send("alice", req).await.status().as_u16(), 403);

        // Member on workspace effective reaches handler (503 without ledger).
        let req = Request::builder()
            .method("GET")
            .uri("/v1/workspace/iam/effective")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", req).await.status().as_u16(), 503);
    }
}
