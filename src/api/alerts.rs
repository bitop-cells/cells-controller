//! Operator- and administrator-only alerting read and acknowledgement endpoints (RC59).
//! Members, runners, submitters, and viewers are strictly denied.
use super::*;
use cells_core::alerts::{AckRequest, Acknowledgement};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const PREFIX: &str = "/v1/alerts";

pub(super) fn route(path: &str) -> bool {
    path == PREFIX || path.starts_with("/v1/alerts/")
}

fn authorized(roster: &Roster, actor: &str) -> bool {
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

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    method: &str,
    path: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if !authorized(roster, actor) {
        return denied();
    }
    match (method, path) {
        ("GET", "/v1/alerts") | ("GET", "/v1/alerts/history") => {
            if key.is_some() || !bytes.is_empty() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            let include_resolved = path == "/v1/alerts/history";
            match writer.list_alerts(include_resolved) {
                Ok(snapshot) => reply(200, json!(snapshot)),
                Err(_) => error(503, "alerts unavailable"),
            }
        }
        ("POST", "/v1/alerts/ack") => {
            let Some(request_id) = key else {
                return error(400, "Idempotency-Key must be 32 lowercase hex digits");
            };
            if !valid_hex(request_id) {
                return error(400, "Idempotency-Key must be 32 lowercase hex digits");
            }
            let Some(req) = AckRequest::parse(bytes) else {
                return bad();
            };
            let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                return failed();
            };
            let ack = Acknowledgement {
                request_id: request_id.to_owned(),
                actor: actor.to_owned(),
                acknowledged_at: now.as_secs(),
                note: req.note,
            };
            if !ack.valid() {
                return bad();
            }
            let Some(writer) = hub.writer.as_ref() else {
                return failed();
            };
            match writer.acknowledge_alert(&req.fingerprint, &ack) {
                Ok(alert) => reply(200, json!({"alert": alert})),
                Err(pg::tasks::Error::Conflict) => error(409, "alert state changed"),
                Err(pg::tasks::Error::Invalid) => bad(),
                Err(_) => error(503, "alerts unavailable"),
            }
        }
        (_, "/v1/alerts" | "/v1/alerts/history" | "/v1/alerts/ack") => denied(),
        _ => error(404, "unknown route"),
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
        map.insert("runner-one".into(), acct(Role::Runner, "service", 1));
        map.insert("sub-one".into(), acct(Role::Submitter, "service", 0));
        map.insert("viewer-one".into(), acct(Role::Viewer, "service", 0));
        map
    }

    #[test]
    fn non_admin_and_non_operator_identities_are_strictly_denied() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "a".repeat(32);
        let ack_body = br#"{"fingerprint":"host_unavailable:coder-01","note":"checking host"}"#;

        for actor in [
            "alice",
            "runner-one",
            "sub-one",
            "viewer-one",
            "bad-mgr",
            "ghost",
        ] {
            for (method, path, k, body) in [
                ("GET", "/v1/alerts", None, &b""[..]),
                ("GET", "/v1/alerts/history", None, &b""[..]),
                ("POST", "/v1/alerts/ack", Some(key.as_str()), &ack_body[..]),
                ("GET", "/v1/alerts/unknown", None, &b""[..]),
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
    fn operator_and_human_manager_pass_auth_and_enforce_strict_input() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "b".repeat(32);
        let valid_ack =
            br#"{"fingerprint":"capacity_pressure:coder-01:cpu","note":"draining host"}"#;

        for actor in ["operator", "admin-one"] {
            // Valid GET reaches ledger check -> 503 (fail closed when ledger absent).
            assert_eq!(
                serve(&hub, actor, &roster, "GET", "/v1/alerts", None, b"")
                    .status()
                    .as_u16(),
                503
            );
            assert_eq!(
                serve(&hub, actor, &roster, "GET", "/v1/alerts/history", None, b"")
                    .status()
                    .as_u16(),
                503
            );
            // GET with key or body rejected with 400.
            assert_eq!(
                serve(&hub, actor, &roster, "GET", "/v1/alerts", Some(&key), b"")
                    .status()
                    .as_u16(),
                400
            );
            assert_eq!(
                serve(&hub, actor, &roster, "GET", "/v1/alerts", None, b"{}")
                    .status()
                    .as_u16(),
                400
            );
            // Wrong methods denied.
            for method in ["POST", "DELETE", "PUT", "HEAD"] {
                assert_eq!(
                    serve(&hub, actor, &roster, method, "/v1/alerts", None, b"")
                        .status()
                        .as_u16(),
                    403
                );
            }
            assert_eq!(
                serve(&hub, actor, &roster, "GET", "/v1/alerts/ack", None, b"")
                    .status()
                    .as_u16(),
                403
            );
            // Valid POST ack reaches ledger check -> 503.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/alerts/ack",
                    Some(&key),
                    valid_ack
                )
                .status()
                .as_u16(),
                503
            );
            // Missing or bad idempotency key rejected with 400.
            for bad_key in [
                None,
                Some(""),
                Some("NOTHEX"),
                Some("A".repeat(32).as_str()),
            ] {
                assert_eq!(
                    serve(
                        &hub,
                        actor,
                        &roster,
                        "POST",
                        "/v1/alerts/ack",
                        bad_key,
                        valid_ack
                    )
                    .status()
                    .as_u16(),
                    400
                );
            }
            // Malformed, unknown-field, duplicate-field, or control-char ack body rejected with 400.
            for bad_body in [
                &b"{}"[..],
                br#"{"fingerprint":"capacity_pressure:coder-01:cpu","note":"ok","extra":1}"#,
                br#"{"fingerprint":"capacity_pressure:coder-01:cpu","note":"a","note":"b"}"#,
                br#"{"fingerprint":"BAD","note":"ok"}"#,
                br#"{"fingerprint":"capacity_pressure:coder-01:cpu","note":"line1\nline2"}"#,
                br#"["capacity_pressure:coder-01:cpu","ok"]"#,
            ] {
                assert_eq!(
                    serve(
                        &hub,
                        actor,
                        &roster,
                        "POST",
                        "/v1/alerts/ack",
                        Some(&key),
                        bad_body
                    )
                    .status()
                    .as_u16(),
                    400
                );
            }
            // Unknown subpath returns 404.
            assert_eq!(
                serve(&hub, actor, &roster, "GET", "/v1/alerts/unknown", None, b"")
                    .status()
                    .as_u16(),
                404
            );
        }
    }

    #[tokio::test]
    async fn full_http_pipeline_blocks_non_admins_and_query_strings() {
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

        for actor in ["alice", "runner-one", "viewer-one", "sub-one"] {
            let req = Request::builder()
                .method("GET")
                .uri("/v1/alerts")
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(send(actor, req).await, 403, "{actor}");
        }

        let with_query = Request::builder()
            .method("GET")
            .uri("/v1/alerts?state=firing")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("operator", with_query).await, 400);

        let ok_req = Request::builder()
            .method("GET")
            .uri("/v1/alerts")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("operator", ok_req).await, 503);
    }
}
