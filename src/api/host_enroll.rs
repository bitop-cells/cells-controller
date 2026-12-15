//! Authenticated HTTP routes for dynamic per-host join tokens and CSR/mTLS
//! host enrollment & approval workflow (RC89).
//!
//! All admin routes (`/v1/admin/hosts/tokens*`, `/v1/admin/hosts/pending`,
//! `/v1/admin/hosts/{host}/approve`, `/v1/admin/hosts/{host}/reject`) are
//! strictly limited to Operators and human Managers.
//!
//! `POST /v1/admin/hosts/enroll` runs behind the controller's pinned mTLS
//! listener and validates the high-entropy join token (SHA-256 hash, expiry,
//! revocation, and remaining uses) before queuing the host in `cp_pending_hosts`.

use super::*;
use cells_controller::pg::host_enroll::{
    ApproveHostRequest, EnrollHostRequest, MintTokenRequest, RejectHostRequest, valid_label,
    valid_token_id,
};

pub(super) fn route(path: &str) -> bool {
    if matches!(
        path,
        "/v1/admin/hosts/tokens" | "/v1/admin/hosts/enroll" | "/v1/admin/hosts/pending"
    ) {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/v1/admin/hosts/tokens/") {
        return !rest.is_empty() && !rest.contains('/');
    }
    if let Some(rest) = path.strip_prefix("/v1/admin/hosts/") {
        let mut parts = rest.split('/');
        let (Some(host), Some(action), None) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        return !host.is_empty() && matches!(action, "approve" | "reject");
    }
    false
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

fn is_authenticated_caller(roster: &Roster, actor: &str) -> bool {
    roster.contains_key(actor)
}

fn map_pg_err(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Denied => denied(),
        pg::tasks::Error::Unknown => error(404, "not found"),
        pg::tasks::Error::Conflict | pg::tasks::Error::Full => {
            error(409, "host enrollment conflict or capacity exhausted")
        }
        pg::tasks::Error::ServiceBusy | pg::tasks::Error::Unavailable => {
            error(503, "host enrollment store unavailable")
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
    if path == "/v1/admin/hosts/enroll" {
        if method != "POST" || !is_authenticated_caller(roster, actor) {
            return denied();
        }
        let Ok(req) = serde_json::from_slice::<EnrollHostRequest>(bytes) else {
            return bad();
        };
        let Some(writer) = hub.writer.as_ref() else {
            return failed();
        };
        return match writer.enroll_host(actor, &req) {
            Ok(pending) => reply(
                200,
                json!({
                    "host": pending.host,
                    "state": pending.state,
                    "pending": pending,
                }),
            ),
            Err(e) => map_pg_err(e),
        };
    }

    if !is_admin(roster, actor) {
        return denied();
    }

    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };

    match (method, path) {
        ("POST", "/v1/admin/hosts/tokens") => {
            let Ok(req) = serde_json::from_slice::<MintTokenRequest>(bytes) else {
                return bad();
            };
            match writer.mint_join_token(actor, &req) {
                Ok(minted) => reply(200, json!(minted)),
                Err(e) => map_pg_err(e),
            }
        }
        ("GET", "/v1/admin/hosts/tokens") => match writer.list_join_tokens() {
            Ok(tokens) => reply(200, json!({ "tokens": tokens })),
            Err(e) => map_pg_err(e),
        },
        ("DELETE", p) if p.starts_with("/v1/admin/hosts/tokens/") => {
            let id = &p["/v1/admin/hosts/tokens/".len()..];
            if !valid_token_id(id) {
                return bad();
            }
            match writer.revoke_join_token(actor, id) {
                Ok(true) => reply(200, json!({ "revoked": id })),
                Ok(false) => error(404, "join token not found"),
                Err(e) => map_pg_err(e),
            }
        }
        ("GET", "/v1/admin/hosts/pending") => match writer.list_pending_hosts() {
            Ok(pending) => reply(200, json!({ "pending": pending, "hosts": pending })),
            Err(e) => map_pg_err(e),
        },
        ("POST", p) if p.starts_with("/v1/admin/hosts/") => {
            let rest = &p["/v1/admin/hosts/".len()..];
            let Some((host, action)) = rest.split_once('/') else {
                return bad();
            };
            if !valid_label(host, 64) {
                return bad();
            }
            match action {
                "approve" => {
                    let req = if bytes.is_empty() {
                        ApproveHostRequest::default()
                    } else {
                        match serde_json::from_slice::<ApproveHostRequest>(bytes) {
                            Ok(r) => r,
                            Err(_) => return bad(),
                        }
                    };
                    match writer.approve_host(actor, host, &req) {
                        Ok((pending, approved, wg_registered)) => reply(
                            200,
                            json!({
                                "host": approved,
                                "pending": pending,
                                "wg_registered": wg_registered,
                            }),
                        ),
                        Err(e) => map_pg_err(e),
                    }
                }
                "reject" => {
                    let req = if bytes.is_empty() {
                        RejectHostRequest::default()
                    } else {
                        match serde_json::from_slice::<RejectHostRequest>(bytes) {
                            Ok(r) => r,
                            Err(_) => return bad(),
                        }
                    };
                    match writer.reject_host(actor, host, req.reason.as_deref()) {
                        Ok(pending) => reply(
                            200,
                            json!({
                                "host": pending.host,
                                "state": pending.state,
                                "pending": pending,
                            }),
                        ),
                        Err(e) => map_pg_err(e),
                    }
                }
                _ => denied(),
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
            "enroll-svc".into(),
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

    #[test]
    fn route_matching_is_strict() {
        assert!(route("/v1/admin/hosts/tokens"));
        assert!(route("/v1/admin/hosts/tokens/jt_0123456789abcdef"));
        assert!(route("/v1/admin/hosts/enroll"));
        assert!(route("/v1/admin/hosts/pending"));
        assert!(route("/v1/admin/hosts/worker-01/approve"));
        assert!(route("/v1/admin/hosts/worker-01/reject"));

        assert!(!route("/v1/admin/hosts"));
        assert!(!route("/v1/admin/hosts/tokens/a/b"));
        assert!(!route("/v1/admin/hosts/worker-01/delete"));
        assert!(!route("/v1/hosts/worker-01/drain"));
        assert!(!route("/v1/admin/policies"));
    }

    #[test]
    fn authorization_and_validation_boundaries() {
        let hub = crate::api::tests::isolated_hub();
        let roster = test_roster();

        // Non-admin callers are denied on all admin endpoints.
        for actor in ["alice", "enroll-svc", "unknown"] {
            for (method, path) in [
                ("POST", "/v1/admin/hosts/tokens"),
                ("GET", "/v1/admin/hosts/tokens"),
                ("DELETE", "/v1/admin/hosts/tokens/jt_01"),
                ("GET", "/v1/admin/hosts/pending"),
                ("POST", "/v1/admin/hosts/worker-01/approve"),
                ("POST", "/v1/admin/hosts/worker-01/reject"),
            ] {
                let ans = serve(&hub, actor, &roster, method, path, None, b"{}");
                assert_eq!(ans.status().as_u16(), 403, "{actor} {method} {path}");
            }
        }

        // Admins pass auth gate (503 when PG writer is absent on isolated hub).
        for actor in ["operator", "admin-mgr"] {
            let ans = serve(
                &hub,
                actor,
                &roster,
                "GET",
                "/v1/admin/hosts/tokens",
                None,
                b"",
            );
            assert_eq!(ans.status().as_u16(), 503);
        }

        // Enrollment endpoint accepts any authenticated mTLS caller and validates payload/token.
        let bad_enroll = serve(
            &hub,
            "enroll-svc",
            &roster,
            "POST",
            "/v1/admin/hosts/enroll",
            None,
            b"{}",
        );
        assert_eq!(bad_enroll.status().as_u16(), 400);

        let valid_payload = serde_json::to_vec(&json!({
            "token": format!("cells_jt_v1.{}", "a".repeat(64)),
            "host": "worker-01",
            "arch": "amd64",
            "runtimes": ["microvm"]
        }))
        .unwrap();
        let unauth_enroll = serve(
            &hub,
            "unknown",
            &roster,
            "POST",
            "/v1/admin/hosts/enroll",
            None,
            &valid_payload,
        );
        assert_eq!(unauth_enroll.status().as_u16(), 403);

        let auth_enroll = serve(
            &hub,
            "enroll-svc",
            &roster,
            "POST",
            "/v1/admin/hosts/enroll",
            None,
            &valid_payload,
        );
        // Passes auth + schema parse; reaches PG writer check -> 503 on isolated hub.
        assert_eq!(auth_enroll.status().as_u16(), 503);
    }
}
