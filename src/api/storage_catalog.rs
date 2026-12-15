//! Admin and tenant-scoped dynamic storage catalog and disk reclamation APIs (RC63).
//! Admin routes (`/v1/admin/storage*`) require Operator or human Manager.
//! Member routes (`/v1/workspace/storage*`) require human Member and are strictly
//! scoped to the authenticated actor's own records.

use super::*;
use cells_core::storage_catalog::{
    AttachVolume, CreateCache, CreateSnapshot, CreateVolume, DEFAULT_OWNER_QUOTA_GIB,
    ReclaimOrphan, RecordOrphanDisk, UpsertStoragePool, slug, volume_id,
};

pub(super) const ADMIN_PREFIX: &str = "/v1/admin/storage";
pub(super) const MEMBER_PREFIX: &str = "/v1/workspace/storage";

pub(super) fn route(path: &str) -> bool {
    path == ADMIN_PREFIX
        || path.starts_with("/v1/admin/storage/")
        || path == MEMBER_PREFIX
        || path.starts_with("/v1/workspace/storage/")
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
    cells_core::compute::label(actor)
        && actor != "operator"
        && roster.get(actor).is_some_and(Account::member)
}

fn map_err(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Denied => denied(),
        pg::tasks::Error::Unknown => error(404, "not found"),
        pg::tasks::Error::Conflict => error(409, "storage conflict"),
        pg::tasks::Error::Full => error(429, "storage quota or pool capacity exceeded"),
        pg::tasks::Error::ServiceBusy | pg::tasks::Error::Unavailable => {
            error(503, "storage catalog unavailable")
        }
    }
}

fn require_key(key: Option<&str>) -> Result<&str, Answer> {
    match key {
        Some(request_id) if valid_hex(request_id) => Ok(request_id),
        _ => Err(error(
            400,
            "Idempotency-Key must be 32 lowercase hex digits",
        )),
    }
}

fn require_get(key: Option<&str>, bytes: &[u8]) -> Result<(), Answer> {
    if key.is_some() || !bytes.is_empty() {
        return Err(bad());
    }
    Ok(())
}

fn require_writer(hub: &Hub) -> Result<&pg::Writer, Answer> {
    hub.writer.as_ref().ok_or_else(failed)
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
    if path == ADMIN_PREFIX || path.starts_with("/v1/admin/storage/") {
        if !admin_authorized(roster, actor) {
            return denied();
        }
        return serve_admin(hub, actor, method, path, key, bytes);
    }
    if path == MEMBER_PREFIX || path.starts_with("/v1/workspace/storage/") {
        if !member_authorized(roster, actor) {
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
    let tail = path
        .strip_prefix(ADMIN_PREFIX)
        .unwrap_or("")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();

    match (method, tail.as_slice()) {
        ("GET", []) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_storage_summary(None) {
                Ok(summary) => reply(200, json!(summary)),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["pools"]) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_storage_pools() {
                Ok(pools) => reply(200, json!({"pools": pools})),
                Err(err) => map_err(err),
            }
        }
        ("POST" | "PUT", ["pools"]) => {
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = UpsertStoragePool::parse(bytes) else {
                return error(
                    400,
                    "Invalid storage pool payload. Check pool ID, name, region, zone, backend, and capacity.",
                );
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.upsert_storage_pool(&req, actor, Some(request_id)) {
                Ok(pool) => reply(200, json!({"pool": pool})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["volumes"]) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_volumes(None) {
                Ok(volumes) => reply(200, json!({"volumes": volumes})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["volumes"]) => {
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = CreateVolume::parse(bytes) else {
                return bad();
            };
            let owner = req.owner.as_deref().unwrap_or(actor);
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.create_volume(
                &req,
                owner,
                DEFAULT_OWNER_QUOTA_GIB,
                actor,
                Some(request_id),
            ) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["volumes", id]) => {
            if !volume_id(id) {
                return bad();
            }
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.get_volume(id, None) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(err) => map_err(err),
            }
        }
        ("DELETE", ["volumes", id]) => {
            if !volume_id(id) || !bytes.is_empty() {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.delete_volume(id, None, actor, Some(request_id)) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["volumes", id, "attach"]) => {
            if !volume_id(id) {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = AttachVolume::parse(bytes) else {
                return bad();
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.attach_volume(
                id,
                &req.cell_id,
                req.mount_path.as_deref(),
                None,
                actor,
                Some(request_id),
            ) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["volumes", id, "detach"]) => {
            if !volume_id(id) || !bytes.is_empty() {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.detach_volume(id, None, actor, Some(request_id)) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["snapshots"]) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_snapshots(None) {
                Ok(snapshots) => reply(200, json!({"snapshots": snapshots})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["snapshots"]) => {
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = CreateSnapshot::parse(bytes) else {
                return bad();
            };
            let owner = req.owner.as_deref().unwrap_or(actor);
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.create_snapshot(&req, owner, None, actor, Some(request_id)) {
                Ok(snapshot) => reply(200, json!({"snapshot": snapshot})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["snapshots", id]) => {
            if !slug(id) {
                return bad();
            }
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.get_snapshot(id, None) {
                Ok(snapshot) => reply(200, json!({"snapshot": snapshot})),
                Err(err) => map_err(err),
            }
        }
        ("DELETE", ["snapshots", id]) => {
            if !slug(id) || !bytes.is_empty() {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.delete_snapshot(id, None, actor, Some(request_id)) {
                Ok(snapshot) => reply(200, json!({"snapshot": snapshot})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["caches"]) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_caches(None) {
                Ok(caches) => reply(200, json!({"caches": caches})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["caches"]) => {
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = CreateCache::parse(bytes) else {
                return bad();
            };
            let owner = req.owner.as_deref().unwrap_or(actor);
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.upsert_cache(&req, owner, None, actor, Some(request_id)) {
                Ok(cache) => reply(200, json!({"cache": cache})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["caches", id]) => {
            if !slug(id) {
                return bad();
            }
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.get_cache(id, None) {
                Ok(cache) => reply(200, json!({"cache": cache})),
                Err(err) => map_err(err),
            }
        }
        ("DELETE", ["caches", id]) => {
            if !slug(id) || !bytes.is_empty() {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.delete_cache(id, None, actor, Some(request_id)) {
                Ok(cache) => reply(200, json!({"cache": cache})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["orphans"]) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_orphan_disks(true) {
                Ok(orphans) => reply(200, json!({"orphans": orphans})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["orphans"]) => {
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = RecordOrphanDisk::parse(bytes) else {
                return bad();
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.record_orphan_disk(&req, actor, Some(request_id)) {
                Ok(orphan) => reply(200, json!({"orphan": orphan})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["orphans", id, "reclaim"]) => {
            if !slug(id) {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let req = if bytes.is_empty() {
                ReclaimOrphan::default()
            } else {
                let Some(parsed) = ReclaimOrphan::parse(bytes) else {
                    return bad();
                };
                parsed
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.reclaim_orphan_disk(id, &req, actor, Some(request_id)) {
                Ok(orphan) => reply(200, json!({"orphan": orphan})),
                Err(err) => map_err(err),
            }
        }
        (
            _,
            []
            | ["pools"]
            | ["volumes"]
            | ["volumes", _]
            | ["volumes", _, "attach" | "detach"]
            | ["snapshots"]
            | ["snapshots", _]
            | ["caches"]
            | ["caches", _]
            | ["orphans"]
            | ["orphans", _, "reclaim"],
        ) => denied(),
        _ => error(404, "unknown route"),
    }
}

fn serve_member(
    hub: &Hub,
    actor: &str,
    method: &str,
    path: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    let tail = path
        .strip_prefix(MEMBER_PREFIX)
        .unwrap_or("")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();

    match (method, tail.as_slice()) {
        ("GET", []) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_storage_summary(Some(actor)) {
                Ok(summary) => reply(200, json!(summary)),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["pools"]) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_storage_pools() {
                Ok(pools) => {
                    let active: Vec<_> = pools
                        .into_iter()
                        .filter(|p| p.status == cells_core::storage_catalog::PoolStatus::Healthy)
                        .collect();
                    reply(200, json!({"pools": active}))
                }
                Err(err) => map_err(err),
            }
        }
        ("GET", ["volumes"]) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_volumes(Some(actor)) {
                Ok(volumes) => reply(200, json!({"volumes": volumes})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["volumes"]) => {
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = CreateVolume::parse(bytes) else {
                return error(
                    400,
                    "Invalid volume request. Provide a valid name, storage pool ID, and size (1-16384 GiB).",
                );
            };
            if req.owner.as_deref().is_some_and(|owner| owner != actor) {
                return denied();
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.create_volume(
                &req,
                actor,
                DEFAULT_OWNER_QUOTA_GIB,
                actor,
                Some(request_id),
            ) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(pg::tasks::Error::Unknown) => error(
                    404,
                    "Storage pool not found. Ask an administrator to register an active storage pool first.",
                ),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["volumes", id]) => {
            if !volume_id(id) {
                return bad();
            }
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.get_volume(id, Some(actor)) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(err) => map_err(err),
            }
        }
        ("DELETE", ["volumes", id]) => {
            if !volume_id(id) || !bytes.is_empty() {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.delete_volume(id, Some(actor), actor, Some(request_id)) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["volumes", id, "attach"]) => {
            if !volume_id(id) {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = AttachVolume::parse(bytes) else {
                return bad();
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.attach_volume(
                id,
                &req.cell_id,
                req.mount_path.as_deref(),
                Some(actor),
                actor,
                Some(request_id),
            ) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["volumes", id, "detach"]) => {
            if !volume_id(id) || !bytes.is_empty() {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.detach_volume(id, Some(actor), actor, Some(request_id)) {
                Ok(volume) => reply(200, json!({"volume": volume})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["snapshots"]) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_snapshots(Some(actor)) {
                Ok(snapshots) => reply(200, json!({"snapshots": snapshots})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["snapshots"]) => {
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = CreateSnapshot::parse(bytes) else {
                return bad();
            };
            if req.owner.as_deref().is_some_and(|owner| owner != actor) {
                return denied();
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.create_snapshot(&req, actor, Some(actor), actor, Some(request_id)) {
                Ok(snapshot) => reply(200, json!({"snapshot": snapshot})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["snapshots", id]) => {
            if !slug(id) {
                return bad();
            }
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.get_snapshot(id, Some(actor)) {
                Ok(snapshot) => reply(200, json!({"snapshot": snapshot})),
                Err(err) => map_err(err),
            }
        }
        ("DELETE", ["snapshots", id]) => {
            if !slug(id) || !bytes.is_empty() {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.delete_snapshot(id, Some(actor), actor, Some(request_id)) {
                Ok(snapshot) => reply(200, json!({"snapshot": snapshot})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["caches"]) => {
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.list_caches(Some(actor)) {
                Ok(caches) => reply(200, json!({"caches": caches})),
                Err(err) => map_err(err),
            }
        }
        ("POST", ["caches"]) => {
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let Some(req) = CreateCache::parse(bytes) else {
                return bad();
            };
            if req.owner.as_deref().is_some_and(|owner| owner != actor) {
                return denied();
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.upsert_cache(&req, actor, Some(actor), actor, Some(request_id)) {
                Ok(cache) => reply(200, json!({"cache": cache})),
                Err(err) => map_err(err),
            }
        }
        ("GET", ["caches", id]) => {
            if !slug(id) {
                return bad();
            }
            if let Err(ans) = require_get(key, bytes) {
                return ans;
            }
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.get_cache(id, Some(actor)) {
                Ok(cache) => reply(200, json!({"cache": cache})),
                Err(err) => map_err(err),
            }
        }
        ("DELETE", ["caches", id]) => {
            if !slug(id) || !bytes.is_empty() {
                return bad();
            }
            let request_id = match require_key(key) {
                Ok(id) => id,
                Err(ans) => return ans,
            };
            let writer = match require_writer(hub) {
                Ok(w) => w,
                Err(ans) => return ans,
            };
            match writer.delete_cache(id, Some(actor), actor, Some(request_id)) {
                Ok(cache) => reply(200, json!({"cache": cache})),
                Err(err) => map_err(err),
            }
        }
        (
            _,
            []
            | ["pools"]
            | ["volumes"]
            | ["volumes", _]
            | ["volumes", _, "attach" | "detach"]
            | ["snapshots"]
            | ["snapshots", _]
            | ["caches"]
            | ["caches", _],
        ) => denied(),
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
        map.insert("bob".into(), acct(Role::Member, "user", 0));
        map.insert("runner-one".into(), acct(Role::Runner, "service", 1));
        map.insert("sub-one".into(), acct(Role::Submitter, "service", 0));
        map.insert("viewer-one".into(), acct(Role::Viewer, "service", 0));
        map
    }

    #[test]
    fn admin_storage_routes_deny_non_admins() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "a".repeat(32);
        let pool_body = br#"{"id":"pool-a","name":"Pool A","region":"us-east","zone":"us-east-1a","backend":"zfs","total_gib":500,"used_gib":0,"reserved_gib":0,"status":"healthy"}"#;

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
                ("GET", "/v1/admin/storage", None, &b""[..]),
                ("GET", "/v1/admin/storage/pools", None, &b""[..]),
                (
                    "POST",
                    "/v1/admin/storage/pools",
                    Some(key.as_str()),
                    &pool_body[..],
                ),
                ("GET", "/v1/admin/storage/volumes", None, &b""[..]),
                (
                    "DELETE",
                    "/v1/admin/storage/volumes/vol-0123456789abcdef",
                    Some(key.as_str()),
                    &b""[..],
                ),
                ("GET", "/v1/admin/storage/snapshots", None, &b""[..]),
                ("GET", "/v1/admin/storage/caches", None, &b""[..]),
                ("GET", "/v1/admin/storage/orphans", None, &b""[..]),
                (
                    "POST",
                    "/v1/admin/storage/orphans/orphan-1/reclaim",
                    Some(key.as_str()),
                    &b"{}"[..],
                ),
                ("GET", "/v1/admin/storage/unknown", None, &b""[..]),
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
    fn admin_routes_enforce_strict_inputs_and_fail_closed_without_ledger() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "b".repeat(32);
        let valid_pool = br#"{"id":"pool-a","name":"Pool A","region":"us-east","zone":"us-east-1a","backend":"local-ext4","total_gib":500,"used_gib":10,"reserved_gib":0,"status":"healthy"}"#;
        let valid_orphan = br#"{"id":"orphan-1","host":"coder-01","pool_id":"pool-a","path":"/var/lib/cells/orphans/disk-1.raw","size_mib":1024,"reason":"unreferenced"}"#;
        let bad_orphan = br#"{"id":"orphan-2","host":"coder-01","pool_id":"pool-a","path":"/var/lib/cells/../etc/passwd","size_mib":1024,"reason":"unreferenced"}"#;

        for actor in ["operator", "admin-one"] {
            for path in [
                "/v1/admin/storage",
                "/v1/admin/storage/pools",
                "/v1/admin/storage/volumes",
                "/v1/admin/storage/volumes/vol-0123456789abcdef",
                "/v1/admin/storage/snapshots",
                "/v1/admin/storage/snapshots/snap-1",
                "/v1/admin/storage/caches",
                "/v1/admin/storage/caches/cache-1",
                "/v1/admin/storage/orphans",
            ] {
                // Valid GET fails closed with 503 when ledger is absent.
                assert_eq!(
                    serve(&hub, actor, &roster, "GET", path, None, b"")
                        .status()
                        .as_u16(),
                    503,
                    "actor={actor} GET {path}"
                );
                // GET with Idempotency-Key rejected with 400.
                assert_eq!(
                    serve(&hub, actor, &roster, "GET", path, Some(&key), b"")
                        .status()
                        .as_u16(),
                    400,
                    "actor={actor} GET+key {path}"
                );
            }

            // Valid POST pool / orphan / reclaim reach ledger check -> 503.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/storage/pools",
                    Some(&key),
                    valid_pool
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
                    "/v1/admin/storage/orphans",
                    Some(&key),
                    valid_orphan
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
                    "/v1/admin/storage/orphans/orphan-1/reclaim",
                    Some(&key),
                    b"{}"
                )
                .status()
                .as_u16(),
                503
            );

            // Path traversal rejected with 400 before touching ledger.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/storage/orphans",
                    Some(&key),
                    bad_orphan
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
                    "/v1/admin/storage/orphans/orphan-1/reclaim",
                    Some(&key),
                    br#"{"expected_path":"/etc/passwd"}"#
                )
                .status()
                .as_u16(),
                400
            );

            // Missing Idempotency-Key on mutating requests rejected with 400.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/storage/pools",
                    None,
                    valid_pool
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
                    "/v1/admin/storage/volumes/vol-0123456789abcdef",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                400
            );

            // Unknown admin subpath returns 404.
            assert_eq!(
                serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/storage/nope",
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
    fn member_workspace_routes_enforce_role_and_owner_scoping() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "c".repeat(32);

        // Non-members (including operator, manager, runners, viewers) denied on /v1/workspace/storage*.
        for actor in [
            "operator",
            "admin-one",
            "runner-one",
            "sub-one",
            "viewer-one",
            "bad-mgr",
            "ghost",
        ] {
            for path in [
                "/v1/workspace/storage",
                "/v1/workspace/storage/volumes",
                "/v1/workspace/storage/snapshots",
                "/v1/workspace/storage/caches",
            ] {
                assert_eq!(
                    serve(&hub, actor, &roster, "GET", path, None, b"")
                        .status()
                        .as_u16(),
                    403,
                    "actor={actor} GET {path}"
                );
            }
        }

        // Member reaches ledger check -> 503 for own routes.
        for path in [
            "/v1/workspace/storage",
            "/v1/workspace/storage/volumes",
            "/v1/workspace/storage/volumes/vol-0123456789abcdef",
            "/v1/workspace/storage/snapshots",
            "/v1/workspace/storage/snapshots/snap-1",
            "/v1/workspace/storage/caches",
            "/v1/workspace/storage/caches/cache-1",
        ] {
            assert_eq!(
                serve(&hub, "alice", &roster, "GET", path, None, b"")
                    .status()
                    .as_u16(),
                503,
                "alice GET {path}"
            );
        }

        // Member cannot spoof another owner when creating volume/snapshot/cache -> 403.
        let spoof_vol = br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","owner":"bob","size_gib":10}"#;
        let spoof_snap =
            br#"{"id":"snap-1","name":"Snap","pool_id":"pool-a","owner":"bob","size_gib":10}"#;
        let spoof_cache = br#"{"id":"cache-1","name":"Cargo","ecosystem":"cargo","pool_id":"pool-a","owner":"bob","size_mib":256}"#;
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/storage/volumes",
                Some(&key),
                spoof_vol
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
                "/v1/workspace/storage/snapshots",
                Some(&key),
                spoof_snap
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
                "/v1/workspace/storage/caches",
                Some(&key),
                spoof_cache
            )
            .status()
            .as_u16(),
            403
        );

        // Member creating for self (omitting owner or matching owner) passes auth -> 503.
        let own_vol =
            br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","size_gib":10}"#;
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/storage/volumes",
                Some(&key),
                own_vol
            )
            .status()
            .as_u16(),
            503
        );

        // Members can read active storage pools (fails closed 503 without ledger)
        // but cannot mutate pools (403) or view host orphan disks (404).
        assert_eq!(
            serve(
                &hub,
                "alice",
                &roster,
                "GET",
                "/v1/workspace/storage/pools",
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
                "alice",
                &roster,
                "POST",
                "/v1/workspace/storage/pools",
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
                "alice",
                &roster,
                "GET",
                "/v1/workspace/storage/orphans",
                None,
                b""
            )
            .status()
            .as_u16(),
            404
        );
    }

    #[tokio::test]
    async fn full_http_pipeline_routes_storage_catalog_and_rejects_queries() {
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

        // Member denied on admin route through full HTTP pipeline.
        let req = Request::builder()
            .method("GET")
            .uri("/v1/admin/storage")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", req).await, 403);

        // Query string rejected with 400.
        let req = Request::builder()
            .method("GET")
            .uri("/v1/admin/storage?owner=alice")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("operator", req).await, 400);

        // Operator reaches admin storage ledger check -> 503.
        let req = Request::builder()
            .method("GET")
            .uri("/v1/admin/storage")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("operator", req).await, 503);

        // Member reaches workspace storage ledger check -> 503.
        let req = Request::builder()
            .method("GET")
            .uri("/v1/workspace/storage")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(send("alice", req).await, 503);
    }
}
