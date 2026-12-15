//! Admin and workspace endpoints for the images and launch templates catalog (RC64).
//!
//! - Admin routes (`/v1/admin/images*`, `/v1/admin/templates*`): Operator or human Manager only.
//! - Member routes (`/v1/workspace/images*`, `/v1/workspace/templates*`): human Member only.
//!   Members have read-only access to enabled visible images, read access to visible global/team
//!   templates, CRUD over their own `user`-scoped templates only, and template resolution.

use super::*;
use cells_core::catalog::{
    ImageVisibility, PolicyLimits, PoolCapabilities, ResolveTemplateRequest, TemplateScope,
    UpsertImage, UpsertTemplate, valid_catalog_id,
};

pub(super) fn route(path: &str) -> bool {
    path == "/v1/admin/images"
        || path.starts_with("/v1/admin/images/")
        || path == "/v1/admin/templates"
        || path.starts_with("/v1/admin/templates/")
        || path == "/v1/workspace/images"
        || path.starts_with("/v1/workspace/images/")
        || path == "/v1/workspace/templates"
        || path.starts_with("/v1/workspace/templates/")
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

fn is_member(roster: &Roster, actor: &str) -> bool {
    cells_core::compute::label(actor)
        && actor != "operator"
        && roster.get(actor).is_some_and(Account::member)
}

fn require_key(key: Option<&str>) -> Result<&str, Answer> {
    let Some(request_id) = key else {
        return Err(error(
            400,
            "Idempotency-Key must be 32 lowercase hex digits",
        ));
    };
    if !valid_hex(request_id) {
        return Err(error(
            400,
            "Idempotency-Key must be 32 lowercase hex digits",
        ));
    }
    Ok(request_id)
}

fn map_pg_error(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Denied => denied(),
        pg::tasks::Error::Unknown => error(404, "catalog entry not found"),
        pg::tasks::Error::Conflict => error(409, "catalog conflict"),
        pg::tasks::Error::Full | pg::tasks::Error::ServiceBusy | pg::tasks::Error::Unavailable => {
            error(503, "catalog unavailable")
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
        return serve_admin(hub, actor, method, path, key, bytes);
    }
    if path.starts_with("/v1/workspace/") {
        if !is_member(roster, actor) {
            return denied();
        }
        return serve_member(hub, actor, method, path, key, bytes);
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
    if path == "/v1/admin/images" {
        return match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.list_images(None, true) {
                    Ok(images) => reply(200, json!({"images": images})),
                    Err(e) => map_pg_error(e),
                }
            }
            "POST" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                let Some(req) = UpsertImage::parse(bytes) else {
                    return error(
                        400,
                        "Invalid image payload. Digest must be sha256:<64 hex chars> and reference must be pinned (no :latest).",
                    );
                };
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.upsert_image(actor, request_id, &req) {
                    Ok(image) => reply(200, json!({"image": image})),
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        };
    }

    if path == image_sync::ADMIN_SEED_CURATED {
        return image_sync::serve_seed_curated(hub, actor, method, key, bytes);
    }

    if path == image_sync::ADMIN_AVAILABILITY {
        return image_sync::serve_admin_availability(hub, method, key, bytes);
    }

    if let Some(id) = path.strip_prefix("/v1/admin/images/") {
        if let Some(sync_id) = id.strip_suffix("/sync")
            && !sync_id.contains('/')
        {
            return image_sync::serve_sync_image(hub, method, sync_id, key, bytes);
        }
        if id.contains('/') {
            return error(404, "unknown route");
        }
        return match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() || !valid_catalog_id(id) {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.get_image(id) {
                    Ok(Some(image)) => reply(200, json!({"image": image})),
                    Ok(None) => error(404, "catalog image not found"),
                    Err(e) => map_pg_error(e),
                }
            }
            "PUT" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                if !valid_catalog_id(id) {
                    return bad();
                }
                let Some(req) = UpsertImage::parse(bytes) else {
                    return error(
                        400,
                        "Invalid image payload. Digest must be sha256:<64 hex chars> and reference must be pinned (no :latest).",
                    );
                };
                if req.id != id {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.upsert_image(actor, request_id, &req) {
                    Ok(image) => reply(200, json!({"image": image})),
                    Err(e) => map_pg_error(e),
                }
            }
            "DELETE" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                if !bytes.is_empty() || !valid_catalog_id(id) {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.delete_image(actor, request_id, id) {
                    Ok(()) => reply(200, json!({"deleted": id})),
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        };
    }

    if path == "/v1/admin/templates" {
        return match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.list_templates(None, None) {
                    Ok(templates) => reply(200, json!({"templates": templates})),
                    Err(e) => map_pg_error(e),
                }
            }
            "POST" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                let Some(req) = UpsertTemplate::parse(bytes) else {
                    return bad();
                };
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.upsert_template(actor, request_id, &req) {
                    Ok(template) => reply(200, json!({"template": template})),
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        };
    }

    if let Some(id) = path.strip_prefix("/v1/admin/templates/") {
        if id.contains('/') {
            return error(404, "unknown route");
        }
        return match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() || !valid_catalog_id(id) {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.get_template(id) {
                    Ok(Some(template)) => reply(200, json!({"template": template})),
                    Ok(None) => error(404, "launch template not found"),
                    Err(e) => map_pg_error(e),
                }
            }
            "PUT" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                if !valid_catalog_id(id) {
                    return bad();
                }
                let Some(req) = UpsertTemplate::parse(bytes) else {
                    return bad();
                };
                if req.id != id {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.upsert_template(actor, request_id, &req) {
                    Ok(template) => reply(200, json!({"template": template})),
                    Err(e) => map_pg_error(e),
                }
            }
            "DELETE" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                if !bytes.is_empty() || !valid_catalog_id(id) {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.delete_template(actor, request_id, id) {
                    Ok(()) => reply(200, json!({"deleted": id})),
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        };
    }

    error(404, "unknown route")
}

fn serve_member(
    hub: &Hub,
    actor: &str,
    method: &str,
    path: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if path == "/v1/workspace/images" {
        if method != "GET" {
            return denied();
        }
        if key.is_some() || !bytes.is_empty() {
            return bad();
        }
        let Some(writer) = hub.writer.as_ref() else {
            return error(503, "catalog unavailable");
        };
        return match writer.list_images(None, false) {
            Ok(images) => reply(200, json!({"images": images})),
            Err(e) => map_pg_error(e),
        };
    }

    if path == image_sync::WORKSPACE_AVAILABILITY {
        return image_sync::serve_member_availability(hub, method, key, bytes);
    }

    if let Some(id) = path.strip_prefix("/v1/workspace/images/") {
        if id.contains('/') {
            return error(404, "unknown route");
        }
        if method != "GET" {
            return denied();
        }
        if key.is_some() || !bytes.is_empty() || !valid_catalog_id(id) {
            return bad();
        }
        let Some(writer) = hub.writer.as_ref() else {
            return error(503, "catalog unavailable");
        };
        return match writer.get_image(id) {
            Ok(Some(image)) if image.enabled && image.visibility == ImageVisibility::Global => {
                reply(200, json!({"image": image}))
            }
            Ok(_) => error(404, "catalog image not found"),
            Err(e) => map_pg_error(e),
        };
    }

    if path == "/v1/workspace/templates" {
        return match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.list_templates(Some(actor), None) {
                    Ok(templates) => reply(200, json!({"templates": templates})),
                    Err(e) => map_pg_error(e),
                }
            }
            "POST" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                let Some(req) = UpsertTemplate::parse(bytes) else {
                    return error(
                        400,
                        "Invalid template payload. Verify template ID, base image ID, runtime/arch, and resource limits.",
                    );
                };
                // Members can NEVER create/modify global, team, or another user's templates.
                if req.scope != TemplateScope::User || req.owner != actor || req.team_id.is_some() {
                    return denied();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.upsert_user_template(actor, request_id, None, &req) {
                    Ok(template) => reply(200, json!({"template": template})),
                    Err(pg::tasks::Error::Unknown) => error(
                        404,
                        "Base image not found in catalog. Ask an administrator to register an image first.",
                    ),
                    Err(e) => map_pg_error(e),
                }
            }
            _ => denied(),
        };
    }

    if let Some(rest) = path.strip_prefix("/v1/workspace/templates/") {
        if let Some(id) = rest.strip_suffix("/resolve") {
            if id.contains('/') {
                return error(404, "unknown route");
            }
            if method != "POST" {
                return denied();
            }
            if key.is_some() || !valid_catalog_id(id) {
                return bad();
            }
            let overrides = if bytes.is_empty() {
                ResolveTemplateRequest::default()
            } else {
                let Some(parsed) = ResolveTemplateRequest::parse(bytes) else {
                    return bad();
                };
                parsed
            };
            let Some(writer) = hub.writer.as_ref() else {
                return error(503, "catalog unavailable");
            };
            return match writer.resolve_template(
                id,
                Some(actor),
                None,
                &overrides,
                &PoolCapabilities::default(),
                &PolicyLimits::default(),
            ) {
                Ok(Ok(spec)) => reply(200, json!({"launch_spec": spec})),
                Ok(Err(catalog_err)) => reply(
                    422,
                    json!({"error": catalog_err.to_string(), "reason": catalog_err}),
                ),
                Err(e) => map_pg_error(e),
            };
        }

        if rest.contains('/') {
            return error(404, "unknown route");
        }
        let id = rest;
        return match method {
            "GET" => {
                if key.is_some() || !bytes.is_empty() || !valid_catalog_id(id) {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.get_template(id) {
                    Ok(Some(template))
                        if template.scope == TemplateScope::Global
                            || (template.scope == TemplateScope::User
                                && template.owner == actor) =>
                    {
                        reply(200, json!({"template": template}))
                    }
                    Ok(_) => error(404, "launch template not found"),
                    Err(e) => map_pg_error(e),
                }
            }
            "PUT" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                if !valid_catalog_id(id) {
                    return bad();
                }
                let Some(req) = UpsertTemplate::parse(bytes) else {
                    return bad();
                };
                if req.id != id {
                    return bad();
                }
                // Members can NEVER create/modify global, team, or another user's templates.
                if req.scope != TemplateScope::User || req.owner != actor || req.team_id.is_some() {
                    return denied();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.upsert_user_template(actor, request_id, None, &req) {
                    Ok(template) => reply(200, json!({"template": template})),
                    Err(e) => map_pg_error(e),
                }
            }
            "DELETE" => {
                let request_id = match require_key(key) {
                    Ok(k) => k,
                    Err(ans) => return ans,
                };
                if !bytes.is_empty() || !valid_catalog_id(id) {
                    return bad();
                }
                let Some(writer) = hub.writer.as_ref() else {
                    return error(503, "catalog unavailable");
                };
                match writer.delete_user_template(actor, request_id, id) {
                    Ok(()) => reply(200, json!({"deleted": id})),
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

    fn valid_image_body() -> Vec<u8> {
        format!(
            r#"{{
                "id": "ubuntu-24-dev",
                "name": "Ubuntu 24.04 Dev",
                "runtime": "microvm",
                "kind": "dev",
                "arch": "amd64",
                "reference": "ghcr.io/bitop-cells/ubuntu:24.04",
                "digest": "sha256:{}",
                "size_mib": 2048,
                "default_vcpu": 2,
                "default_memory_mib": 2048,
                "default_disk_gib": 20,
                "visibility": "global",
                "enabled": true,
                "description": "Pinned dev image"
            }}"#,
            "a".repeat(64)
        )
        .into_bytes()
    }

    fn template_body(id: &str, scope: &str, owner: &str, team_id: Option<&str>) -> Vec<u8> {
        let team_json = match team_id {
            Some(t) => format!(r#""{t}""#),
            None => "null".into(),
        };
        format!(
            r#"{{
                "id": "{id}",
                "name": "Dev Template",
                "description": "Standard dev template",
                "scope": "{scope}",
                "owner": "{owner}",
                "team_id": {team_json},
                "image_id": "ubuntu-24-dev",
                "runtime": "microvm",
                "arch": "amd64",
                "vcpu": 2,
                "memory_mib": 2048,
                "disk_gib": 20,
                "network_profile": "none",
                "lease_seconds": 3600,
                "max_renewals": 2,
                "env_keys": ["RUST_LOG"]
            }}"#
        )
        .into_bytes()
    }

    #[test]
    fn admin_routes_strictly_deny_non_admins() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "a".repeat(32);
        let img = valid_image_body();
        let tpl = template_body("global-tpl", "global", "operator", None);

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
                ("GET", "/v1/admin/images", None, &b""[..]),
                ("POST", "/v1/admin/images", Some(key.as_str()), &img[..]),
                ("GET", "/v1/admin/images/ubuntu-24-dev", None, &b""[..]),
                (
                    "PUT",
                    "/v1/admin/images/ubuntu-24-dev",
                    Some(key.as_str()),
                    &img[..],
                ),
                (
                    "DELETE",
                    "/v1/admin/images/ubuntu-24-dev",
                    Some(key.as_str()),
                    &b""[..],
                ),
                ("GET", "/v1/admin/templates", None, &b""[..]),
                ("POST", "/v1/admin/templates", Some(key.as_str()), &tpl[..]),
                ("GET", "/v1/admin/templates/global-tpl", None, &b""[..]),
                (
                    "PUT",
                    "/v1/admin/templates/global-tpl",
                    Some(key.as_str()),
                    &tpl[..],
                ),
                (
                    "DELETE",
                    "/v1/admin/templates/global-tpl",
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
    fn admin_routes_enforce_strict_input_and_fail_closed_without_db() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "b".repeat(32);
        let img = valid_image_body();
        let tpl = template_body("global-tpl", "global", "operator", None);

        for actor in ["operator", "admin-one"] {
            // Valid reads and writes reach ledger check -> 503.
            assert_eq!(
                serve(&hub, actor, &roster, "GET", "/v1/admin/images", None, b"")
                    .status()
                    .as_u16(),
                503
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/images",
                    Some(&key),
                    &img
                )
                .status()
                .as_u16(),
                503
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "PUT",
                    "/v1/admin/images/ubuntu-24-dev",
                    Some(&key),
                    &img
                )
                .status()
                .as_u16(),
                503
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "DELETE",
                    "/v1/admin/images/ubuntu-24-dev",
                    Some(&key),
                    b""
                )
                .status()
                .as_u16(),
                503
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/templates",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                503
            );
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/templates",
                    Some(&key),
                    &tpl
                )
                .status()
                .as_u16(),
                503
            );
            // PUT path id mismatch -> 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "PUT",
                    "/v1/admin/images/different-id",
                    Some(&key),
                    &img
                )
                .status()
                .as_u16(),
                400
            );
            // Missing idempotency key on mutation -> 400.
            assert_eq!(
                serve(&hub, actor, &roster, "POST", "/v1/admin/images", None, &img)
                    .status()
                    .as_u16(),
                400
            );
            // Unpinned digest rejected -> 400.
            let unpinned = String::from_utf8(img.clone())
                .unwrap()
                .replace(&format!("sha256:{}", "a".repeat(64)), "latest");
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/images",
                    Some(&key),
                    unpinned.as_bytes()
                )
                .status()
                .as_u16(),
                400
            );
            // Secret value in env_keys rejected -> 400.
            let leaked_env = String::from_utf8(tpl.clone())
                .unwrap()
                .replace("RUST_LOG", "API_KEY=secret");
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/templates",
                    Some(&key),
                    leaked_env.as_bytes()
                )
                .status()
                .as_u16(),
                400
            );
            // Unknown nested subpath -> 404.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/images/ubuntu-24-dev/extra",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                404
            );
        }
    }

    #[test]
    fn member_routes_enforce_read_only_images_and_user_scoped_templates() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "c".repeat(32);
        let img = valid_image_body();

        // Non-members are denied on all workspace catalog routes.
        for actor in [
            "operator",
            "admin-one",
            "bad-mgr",
            "runner-one",
            "sub-one",
            "viewer-one",
            "ghost",
        ] {
            for (method, path) in [
                ("GET", "/v1/workspace/images"),
                ("GET", "/v1/workspace/templates"),
                ("POST", "/v1/workspace/templates/my-tpl/resolve"),
            ] {
                assert_eq!(
                    serve(&hub, actor, &roster, method, path, None, b"")
                        .status()
                        .as_u16(),
                    403,
                    "actor={actor} {method} {path}"
                );
            }
        }

        // Members can read images (503 without db) but can NEVER mutate images (403).
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "GET",
                "/v1/workspace/images",
                None,
                b""
            )
            .status()
            .as_u16(),
            503
        );
        for (method, path, body) in [
            ("POST", "/v1/workspace/images", &img[..]),
            ("PUT", "/v1/workspace/images/ubuntu-24-dev", &img[..]),
            ("DELETE", "/v1/workspace/images/ubuntu-24-dev", &b""[..]),
        ] {
            assert_eq!(
                serve(&hub, "alice", &roster, method, path, Some(&key), body)
                    .status()
                    .as_u16(),
                403,
                "member image mutation {method} {path}"
            );
        }

        // Members can NEVER create/modify global, team, or another user's templates.
        let global_tpl = template_body("my-tpl", "global", "alice", None);
        let team_tpl = template_body("my-tpl", "team", "alice", Some("alpha"));
        let bob_tpl = template_body("my-tpl", "user", "bob", None);
        for bad_scope in [&global_tpl, &team_tpl, &bob_tpl] {
            assert_eq!(
                serve(
                    &hub,
                    "alice",
                    &roster,
                    "POST",
                    "/v1/workspace/templates",
                    Some(&key),
                    bad_scope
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
                    "/v1/workspace/templates/my-tpl",
                    Some(&key),
                    bad_scope
                )
                .status()
                .as_u16(),
                403
            );
        }

        // Member's own user-scoped template passes validation and reaches ledger (503).
        let alice_tpl = template_body("my-tpl", "user", "alice", None);
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/templates",
                Some(&key),
                &alice_tpl
            )
            .status()
            .as_u16(),
            503
        );
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "PUT",
                "/v1/workspace/templates/my-tpl",
                Some(&key),
                &alice_tpl
            )
            .status()
            .as_u16(),
            503
        );
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "DELETE",
                "/v1/workspace/templates/my-tpl",
                Some(&key),
                b""
            )
            .status()
            .as_u16(),
            503
        );

        // Resolve endpoint: accepts empty or valid overrides JSON, rejects Idempotency-Key and bad JSON.
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/templates/my-tpl/resolve",
                None,
                b"{}"
            )
            .status()
            .as_u16(),
            503
        );
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/templates/my-tpl/resolve",
                Some(&key),
                b"{}"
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
                "POST",
                "/v1/workspace/templates/my-tpl/resolve",
                None,
                br#"{"env_keys":["SECRET=val"]}"#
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
                "GET",
                "/v1/workspace/templates/my-tpl/resolve",
                None,
                b""
            )
            .status()
            .as_u16(),
            403
        );
    }

    #[tokio::test]
    async fn full_http_pipeline_routes_catalog_and_rejects_query_strings() {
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
            .uri("/v1/admin/images")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("operator", admin_req).await, 503);

        let member_admin_req = Request::builder()
            .method("GET")
            .uri("/v1/admin/images")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", member_admin_req).await, 403);

        let member_ws_req = Request::builder()
            .method("GET")
            .uri("/v1/workspace/images")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", member_ws_req).await, 503);

        let with_query = Request::builder()
            .method("GET")
            .uri("/v1/workspace/images?all=true")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", with_query).await, 400);
    }
}
