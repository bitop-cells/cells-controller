//! Controller-to-worker live storage dataplane dispatch and API handlers (RC82).
//!
//! Dispatches `vol-create`, `vol-delete`, `vol-snapshot`, `vol-snapshot-delete`,
//! `vol-restore`, `orphan-scan`, and `orphan-reclaim` over the existing `Hub`
//! worker link queue with strict JSON validation and fail-closed semantics.

use super::*;
use cells_core::compute::label;
use cells_core::storage_catalog::{
    CreateSnapshot, CreateVolume, DEFAULT_OWNER_QUOTA_GIB, MAX, MAX_NAME_LEN, OrphanReason,
    PoolStatus, ReclaimOrphan, RecordOrphanDisk, SnapshotState, VolumeState, orphan_disk_path,
    sha256_valid, slug, text_valid, volume_id,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const MAX_WORKER_SIZE_GIB: u64 = 16_384;
const MAX_SCAN_RESULTS: usize = 256;
const MAX_REQUEST_BYTES: usize = 8192;

fn strict_parse_json<T>(bytes: &[u8], limit: usize) -> Option<T>
where
    T: serde::de::DeserializeOwned + Serialize,
{
    if bytes.is_empty() || bytes.len() > limit {
        return None;
    }
    if *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
        return None;
    }
    let parsed: T = serde_json::from_slice(bytes).ok()?;
    let wire: Value = serde_json::from_slice(bytes).ok()?;
    (wire == serde_json::to_value(&parsed).ok()?).then_some(parsed)
}

fn valid_access_mode(mode: &str) -> bool {
    matches!(mode, "rwo" | "rwx" | "rox")
}

fn valid_s3_bucket(bucket: &str) -> bool {
    (3..=63).contains(&bucket.len())
        && !bucket.contains("..")
        && bucket
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bucket
            .as_bytes()
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
}

fn valid_s3_key(key: &str) -> bool {
    (1..=512).contains(&key.len())
        && !key.starts_with('/')
        && !key.contains("..")
        && !key.contains("//")
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

fn valid_s3_endpoint(ep: &str) -> bool {
    (9..=256).contains(&ep.len())
        && (ep.starts_with("https://") || ep.starts_with("http://"))
        && ep.bytes().all(|b| b > 0x20 && b < 0x7f)
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct S3Target {
    pub bucket: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

impl S3Target {
    fn valid(&self) -> bool {
        valid_s3_bucket(&self.bucket)
            && valid_s3_key(&self.key)
            && self.endpoint.as_deref().is_none_or(valid_s3_endpoint)
            && self.region.as_deref().is_none_or(slug)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateVolumeRequest {
    pub id: String,
    pub name: String,
    pub pool_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub size_gib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
}

impl CreateVolumeRequest {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse_json(bytes, MAX_REQUEST_BYTES)?;
        let catalog = parsed.to_catalog();
        if !catalog.valid() {
            return None;
        }
        if !parsed.host.as_deref().is_none_or(label)
            || !parsed.access_mode.as_deref().is_none_or(valid_access_mode)
            || !parsed.uid.is_none_or(|u| u > 0)
            || !parsed.gid.is_none_or(|g| g > 0)
        {
            return None;
        }
        if parsed.host.is_some() && !(1..=MAX_WORKER_SIZE_GIB).contains(&parsed.size_gib) {
            return None;
        }
        Some(parsed)
    }

    fn to_catalog(&self) -> CreateVolume {
        CreateVolume {
            id: self.id.clone(),
            name: self.name.clone(),
            pool_id: self.pool_id.clone(),
            owner: self.owner.clone(),
            team_id: self.team_id.clone(),
            size_gib: self.size_gib,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateSnapshotRequest {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_volume_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_cell_id: Option<String>,
    pub pool_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub size_gib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<SnapshotState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_target: Option<S3Target>,
}

impl CreateSnapshotRequest {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse_json(bytes, MAX_REQUEST_BYTES)?;
        if !parsed.to_catalog(parsed.sha256.clone()).valid() {
            return None;
        }
        if !parsed.host.as_deref().is_none_or(label)
            || !parsed.s3_target.as_ref().is_none_or(S3Target::valid)
        {
            return None;
        }
        if parsed.host.is_some() && parsed.source_volume_id.is_none() {
            return None;
        }
        Some(parsed)
    }

    fn to_catalog(&self, sha256: Option<String>) -> CreateSnapshot {
        CreateSnapshot {
            id: self.id.clone(),
            name: self.name.clone(),
            source_volume_id: self.source_volume_id.clone(),
            source_cell_id: self.source_cell_id.clone(),
            pool_id: self.pool_id.clone(),
            owner: self.owner.clone(),
            team_id: self.team_id.clone(),
            size_gib: self.size_gib,
            sha256,
            state: self.state,
        }
    }
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteTargetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_mode: Option<String>,
}

impl DeleteTargetRequest {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self::default());
        }
        let parsed: Self = strict_parse_json(bytes, 2048)?;
        if !parsed.host.as_deref().is_none_or(label)
            || !parsed.access_mode.as_deref().is_none_or(valid_access_mode)
        {
            return None;
        }
        Some(parsed)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RestoreSnapshotRequest {
    pub host: String,
    pub target_volume_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_volume_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
}

impl RestoreSnapshotRequest {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse_json(bytes, 4096)?;
        if !label(&parsed.host)
            || !volume_id(&parsed.target_volume_id)
            || !parsed
                .target_volume_name
                .as_deref()
                .is_none_or(|n| text_valid(n, MAX_NAME_LEN))
            || !parsed.pool_id.as_deref().is_none_or(slug)
            || !parsed.expected_sha256.as_deref().is_none_or(sha256_valid)
        {
            return None;
        }
        Some(parsed)
    }
}

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OrphanScanRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_id: Option<String>,
}

impl OrphanScanRequest {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return Some(Self::default());
        }
        let parsed: Self = strict_parse_json(bytes, 2048)?;
        if !parsed.host.as_deref().is_none_or(label) || !parsed.pool_id.as_deref().is_none_or(slug)
        {
            return None;
        }
        Some(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ScannedOrphan {
    pub path: String,
    pub size_mib: u64,
    pub reason: OrphanReason,
}

#[derive(Debug, Clone)]
pub(super) struct VolCreateDispatch<'a> {
    pub volume_id: &'a str,
    pub pool_id: &'a str,
    pub size_gib: u64,
    pub access_mode: &'a str,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone)]
pub(super) struct VolSnapshotDispatch<'a> {
    pub snapshot_id: &'a str,
    pub volume_id: &'a str,
    pub s3_target: Option<&'a S3Target>,
}

#[derive(Debug, Clone)]
pub(super) struct VolRestoreDispatch<'a> {
    pub snapshot_id: &'a str,
    pub target_volume_id: &'a str,
    pub expected_sha256: Option<&'a str>,
    pub pool_id: Option<&'a str>,
}

pub(super) fn worker_connected(hub: &Hub, host: &str) -> bool {
    label(host)
        && hub.hosts.iter().any(|h| h == host)
        && hub
            .sessions
            .lock()
            .is_ok_and(|sessions| sessions.contains_key(host))
}

pub(super) fn connected_workers(hub: &Hub) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(sessions) = hub.sessions.lock() {
        for host in &hub.hosts {
            if sessions.contains_key(host) {
                out.push(host.clone());
            }
        }
    }
    out.sort();
    out
}

fn worker_err_message(val: &Value) -> String {
    val["error"]
        .as_str()
        .unwrap_or("worker storage operation failed")
        .to_owned()
}

pub(super) fn dispatch_vol_create(
    hub: &Hub,
    host: &str,
    spec: &VolCreateDispatch<'_>,
) -> Result<Value, String> {
    if !label(host)
        || !volume_id(spec.volume_id)
        || !slug(spec.pool_id)
        || !(1..=MAX_WORKER_SIZE_GIB).contains(&spec.size_gib)
        || !valid_access_mode(spec.access_mode)
        || spec.uid == Some(0)
        || spec.gid == Some(0)
    {
        return Err("invalid volume create dispatch specification".into());
    }
    if !worker_connected(hub, host) {
        return Err("target storage worker is offline".into());
    }
    let mut payload = json!({
        "volume_id": spec.volume_id,
        "pool_id": spec.pool_id,
        "size_gib": spec.size_gib,
        "access_mode": spec.access_mode,
    });
    if let Some(u) = spec.uid {
        payload["uid"] = json!(u);
    }
    if let Some(g) = spec.gid {
        payload["gid"] = json!(g);
    }
    let spec_json = payload.to_string();
    let receipt = hub
        .send(host, &["vol-create", &spec_json])
        .map_err(|e| worker_err_message(&e))?;
    if receipt["volume_id"].as_str() != Some(spec.volume_id)
        || receipt["path"].as_str().is_none_or(str::is_empty)
        || receipt["sha256_manifest"]
            .as_str()
            .is_none_or(|d| !sha256_valid(d))
    {
        return Err("malformed worker vol-create receipt".into());
    }
    Ok(receipt)
}

pub(super) fn dispatch_vol_delete(
    hub: &Hub,
    host: &str,
    vol_id: &str,
    access_mode: Option<&str>,
) -> Result<Value, String> {
    if !label(host) || !volume_id(vol_id) || !access_mode.is_none_or(valid_access_mode) {
        return Err("invalid volume delete dispatch specification".into());
    }
    if !worker_connected(hub, host) {
        return Err("target storage worker is offline".into());
    }
    let mut payload = json!({ "volume_id": vol_id });
    if let Some(mode) = access_mode {
        payload["access_mode"] = json!(mode);
    }
    let spec_json = payload.to_string();
    let receipt = hub
        .send(host, &["vol-delete", &spec_json])
        .map_err(|e| worker_err_message(&e))?;
    if receipt["volume_id"].as_str() != Some(vol_id) || receipt["removed"].as_bool() != Some(true) {
        return Err("malformed worker vol-delete receipt".into());
    }
    Ok(receipt)
}

pub(super) fn dispatch_vol_snapshot(
    hub: &Hub,
    host: &str,
    spec: &VolSnapshotDispatch<'_>,
) -> Result<Value, String> {
    if !label(host)
        || !slug(spec.snapshot_id)
        || !volume_id(spec.volume_id)
        || !spec.s3_target.is_none_or(S3Target::valid)
    {
        return Err("invalid volume snapshot dispatch specification".into());
    }
    if !worker_connected(hub, host) {
        return Err("target storage worker is offline".into());
    }
    let mut payload = json!({
        "snapshot_id": spec.snapshot_id,
        "volume_id": spec.volume_id,
    });
    if let Some(target) = spec.s3_target {
        payload["s3_target"] = json!(target);
    }
    let spec_json = payload.to_string();
    let receipt = hub
        .send(host, &["vol-snapshot", &spec_json])
        .map_err(|e| worker_err_message(&e))?;
    if receipt["snapshot_id"].as_str() != Some(spec.snapshot_id)
        || receipt["volume_id"].as_str() != Some(spec.volume_id)
        || receipt["sha256"].as_str().is_none_or(|d| !sha256_valid(d))
        || receipt["path"].as_str().is_none_or(str::is_empty)
    {
        return Err("malformed worker vol-snapshot receipt".into());
    }
    Ok(receipt)
}

pub(super) fn dispatch_vol_snapshot_delete(
    hub: &Hub,
    host: &str,
    snapshot_id: &str,
) -> Result<Value, String> {
    if !label(host) || !slug(snapshot_id) {
        return Err("invalid snapshot delete dispatch specification".into());
    }
    if !worker_connected(hub, host) {
        return Err("target storage worker is offline".into());
    }
    let spec_json = json!({ "snapshot_id": snapshot_id }).to_string();
    let receipt = hub
        .send(host, &["vol-snapshot-delete", &spec_json])
        .map_err(|e| worker_err_message(&e))?;
    if receipt["snapshot_id"].as_str() != Some(snapshot_id)
        || receipt["removed"].as_bool() != Some(true)
    {
        return Err("malformed worker vol-snapshot-delete receipt".into());
    }
    Ok(receipt)
}

pub(super) fn dispatch_vol_restore(
    hub: &Hub,
    host: &str,
    spec: &VolRestoreDispatch<'_>,
) -> Result<Value, String> {
    if !label(host)
        || !slug(spec.snapshot_id)
        || !volume_id(spec.target_volume_id)
        || !spec.expected_sha256.is_none_or(sha256_valid)
        || !spec.pool_id.is_none_or(slug)
    {
        return Err("invalid volume restore dispatch specification".into());
    }
    if !worker_connected(hub, host) {
        return Err("target storage worker is offline".into());
    }
    let mut payload = json!({
        "snapshot_id": spec.snapshot_id,
        "target_volume_id": spec.target_volume_id,
    });
    if let Some(sha) = spec.expected_sha256 {
        payload["expected_sha256"] = json!(sha);
    }
    if let Some(pool) = spec.pool_id {
        payload["pool_id"] = json!(pool);
    }
    let spec_json = payload.to_string();
    let receipt = hub
        .send(host, &["vol-restore", &spec_json])
        .map_err(|e| worker_err_message(&e))?;
    if receipt["volume_id"].as_str() != Some(spec.target_volume_id)
        || receipt["sha256"].as_str().is_none_or(|d| !sha256_valid(d))
        || receipt["path"].as_str().is_none_or(str::is_empty)
    {
        return Err("malformed worker vol-restore receipt".into());
    }
    if let Some(expected) = spec.expected_sha256
        && receipt["sha256"].as_str() != Some(expected)
    {
        return Err("worker vol-restore sha256 mismatch".into());
    }
    Ok(receipt)
}

pub(super) fn dispatch_orphan_scan(hub: &Hub, host: &str) -> Result<Vec<ScannedOrphan>, String> {
    if !label(host) {
        return Err("invalid host label".into());
    }
    if !worker_connected(hub, host) {
        return Err("target storage worker is offline".into());
    }
    let reply_val = hub
        .send(host, &["orphan-scan"])
        .map_err(|e| worker_err_message(&e))?;
    let items = reply_val["orphans"]
        .as_array()
        .ok_or_else(|| "malformed worker orphan-scan response".to_owned())?;
    if items.len() > MAX_SCAN_RESULTS {
        return Err("worker orphan-scan exceeded result bound".into());
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(path) = item["path"].as_str() else {
            return Err("orphan-scan item missing path".into());
        };
        if !orphan_disk_path(path) {
            return Err("orphan-scan reported unsafe or unconfined path".into());
        }
        let Some(size_mib) = item["size_mib"].as_u64() else {
            return Err("orphan-scan item missing size_mib".into());
        };
        if !(1..=MAX).contains(&size_mib) {
            return Err("orphan-scan item size_mib out of range".into());
        }
        let Some(reason) = item["reason"].as_str().and_then(OrphanReason::parse) else {
            return Err("orphan-scan item has invalid reason".into());
        };
        out.push(ScannedOrphan {
            path: path.to_owned(),
            size_mib,
            reason,
        });
    }
    Ok(out)
}

pub(super) fn dispatch_orphan_reclaim(hub: &Hub, host: &str, path: &str) -> Result<Value, String> {
    if !label(host) || !orphan_disk_path(path) {
        return Err("invalid orphan reclaim target".into());
    }
    if !worker_connected(hub, host) {
        return Err("owning storage worker is offline".into());
    }
    let receipt = hub
        .send(host, &["orphan-reclaim", path])
        .map_err(|e| worker_err_message(&e))?;
    if receipt["reclaimed"].as_bool() != Some(true) || receipt["path"].as_str() != Some(path) {
        return Err("malformed worker orphan-reclaim receipt".into());
    }
    Ok(receipt)
}

fn deterministic_orphan_id(host: &str, path: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(host.as_bytes());
    hasher.update(b":");
    hasher.update(path.as_bytes());
    let digest = hasher.finalize();
    let mut id = String::from("orph-");
    for byte in digest.iter().take(8) {
        use std::fmt::Write;
        let _ = write!(&mut id, "{byte:02x}");
    }
    id
}

fn map_pg_err(err: pg::tasks::Error) -> Answer {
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

pub(super) fn create_volume(
    hub: &Hub,
    actor: &str,
    owner_scope: Option<&str>,
    request_id: &str,
    bytes: &[u8],
) -> Answer {
    let Some(req) = CreateVolumeRequest::parse(bytes) else {
        return if owner_scope.is_some() {
            error(
                400,
                "Invalid volume request. Provide a valid name, storage pool ID, and size (1-16384 GiB).",
            )
        } else {
            bad()
        };
    };
    if let Some(scoped) = owner_scope
        && req.owner.as_deref().is_some_and(|o| o != scoped)
    {
        return denied();
    }
    let owner = owner_scope.unwrap_or_else(|| req.owner.as_deref().unwrap_or(actor));
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };
    let catalog_req = req.to_catalog();

    let Some(target_host) = req.host.as_deref() else {
        return match writer.create_volume(
            &catalog_req,
            owner,
            DEFAULT_OWNER_QUOTA_GIB,
            actor,
            Some(request_id),
        ) {
            Ok(volume) => reply(200, json!({"volume": volume, "worker_synced": false})),
            Err(pg::tasks::Error::Unknown) if owner_scope.is_some() => error(
                404,
                "Storage pool not found. Ask an administrator to register an active storage pool first.",
            ),
            Err(err) => map_pg_err(err),
        };
    };

    if !worker_connected(hub, target_host) {
        return error(503, "target storage worker is offline");
    }
    let pools = match writer.list_storage_pools() {
        Ok(p) => p,
        Err(err) => return map_pg_err(err),
    };
    let Some(pool) = pools.iter().find(|p| p.id == req.pool_id) else {
        return if owner_scope.is_some() {
            error(
                404,
                "Storage pool not found. Ask an administrator to register an active storage pool first.",
            )
        } else {
            error(404, "not found")
        };
    };
    if pool.status == PoolStatus::Draining {
        return error(409, "storage pool is draining");
    }

    let access_mode = req.access_mode.as_deref().unwrap_or("rwo");
    let receipt = match dispatch_vol_create(
        hub,
        target_host,
        &VolCreateDispatch {
            volume_id: &req.id,
            pool_id: &req.pool_id,
            size_gib: req.size_gib,
            access_mode,
            uid: req.uid,
            gid: req.gid,
        },
    ) {
        Ok(r) => r,
        Err(msg) => return error(502, &format!("worker rejected volume creation: {msg}")),
    };

    match writer.create_volume(
        &catalog_req,
        owner,
        DEFAULT_OWNER_QUOTA_GIB,
        actor,
        Some(request_id),
    ) {
        Ok(volume) => reply(
            200,
            json!({
                "volume": volume,
                "worker_synced": true,
                "worker_receipt": receipt,
            }),
        ),
        Err(err) => {
            let _ = dispatch_vol_delete(hub, target_host, &req.id, Some(access_mode));
            map_pg_err(err)
        }
    }
}

pub(super) fn delete_volume(
    hub: &Hub,
    actor: &str,
    owner_scope: Option<&str>,
    id: &str,
    request_id: &str,
    bytes: &[u8],
) -> Answer {
    let Some(target) = DeleteTargetRequest::parse(bytes) else {
        return bad();
    };
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };

    let Some(target_host) = target.host.as_deref() else {
        return match writer.delete_volume(id, owner_scope, actor, Some(request_id)) {
            Ok(volume) => reply(200, json!({"volume": volume, "worker_synced": false})),
            Err(err) => map_pg_err(err),
        };
    };

    let existing = match writer.get_volume(id, owner_scope) {
        Ok(v) => v,
        Err(err) => return map_pg_err(err),
    };
    if existing.state == VolumeState::Attached {
        return error(409, "volume is attached; detach before deleting");
    }
    if !worker_connected(hub, target_host) {
        return error(503, "target storage worker is offline");
    }
    let receipt = match dispatch_vol_delete(hub, target_host, id, target.access_mode.as_deref()) {
        Ok(r) => r,
        Err(msg) => return error(502, &format!("worker rejected volume deletion: {msg}")),
    };
    match writer.delete_volume(id, owner_scope, actor, Some(request_id)) {
        Ok(volume) => reply(
            200,
            json!({
                "volume": volume,
                "worker_synced": true,
                "worker_receipt": receipt,
            }),
        ),
        Err(err) => map_pg_err(err),
    }
}

pub(super) fn create_snapshot(
    hub: &Hub,
    actor: &str,
    owner_scope: Option<&str>,
    request_id: &str,
    bytes: &[u8],
) -> Answer {
    let Some(req) = CreateSnapshotRequest::parse(bytes) else {
        return bad();
    };
    if let Some(scoped) = owner_scope
        && req.owner.as_deref().is_some_and(|o| o != scoped)
    {
        return denied();
    }
    let owner = owner_scope.unwrap_or_else(|| req.owner.as_deref().unwrap_or(actor));
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };

    let Some(target_host) = req.host.as_deref() else {
        let catalog_req = req.to_catalog(req.sha256.clone());
        return match writer.create_snapshot(
            &catalog_req,
            owner,
            owner_scope,
            actor,
            Some(request_id),
        ) {
            Ok(snapshot) => reply(200, json!({"snapshot": snapshot, "worker_synced": false})),
            Err(err) => map_pg_err(err),
        };
    };

    let Some(source_volume_id) = req.source_volume_id.as_deref() else {
        return bad();
    };
    if !worker_connected(hub, target_host) {
        return error(503, "target storage worker is offline");
    }
    if let Err(err) = writer.get_volume(source_volume_id, owner_scope) {
        return map_pg_err(err);
    }

    let receipt = match dispatch_vol_snapshot(
        hub,
        target_host,
        &VolSnapshotDispatch {
            snapshot_id: &req.id,
            volume_id: source_volume_id,
            s3_target: req.s3_target.as_ref(),
        },
    ) {
        Ok(r) => r,
        Err(msg) => return error(502, &format!("worker rejected snapshot creation: {msg}")),
    };
    let Some(worker_sha256) = receipt["sha256"].as_str().map(str::to_owned) else {
        let _ = dispatch_vol_snapshot_delete(hub, target_host, &req.id);
        return error(502, "worker snapshot receipt missing sha256");
    };
    if let Some(expected) = req.sha256.as_deref()
        && expected != worker_sha256
    {
        let _ = dispatch_vol_snapshot_delete(hub, target_host, &req.id);
        return error(409, "snapshot sha256 mismatch with worker receipt");
    }

    let catalog_req = req.to_catalog(Some(worker_sha256));
    match writer.create_snapshot(&catalog_req, owner, owner_scope, actor, Some(request_id)) {
        Ok(snapshot) => reply(
            200,
            json!({
                "snapshot": snapshot,
                "worker_synced": true,
                "worker_receipt": receipt,
            }),
        ),
        Err(err) => {
            let _ = dispatch_vol_snapshot_delete(hub, target_host, &req.id);
            map_pg_err(err)
        }
    }
}

pub(super) fn delete_snapshot(
    hub: &Hub,
    actor: &str,
    owner_scope: Option<&str>,
    id: &str,
    request_id: &str,
    bytes: &[u8],
) -> Answer {
    let Some(target) = DeleteTargetRequest::parse(bytes) else {
        return bad();
    };
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };

    let Some(target_host) = target.host.as_deref() else {
        return match writer.delete_snapshot(id, owner_scope, actor, Some(request_id)) {
            Ok(snapshot) => reply(200, json!({"snapshot": snapshot, "worker_synced": false})),
            Err(err) => map_pg_err(err),
        };
    };

    if let Err(err) = writer.get_snapshot(id, owner_scope) {
        return map_pg_err(err);
    }
    if !worker_connected(hub, target_host) {
        return error(503, "target storage worker is offline");
    }
    let receipt = match dispatch_vol_snapshot_delete(hub, target_host, id) {
        Ok(r) => r,
        Err(msg) => return error(502, &format!("worker rejected snapshot deletion: {msg}")),
    };
    match writer.delete_snapshot(id, owner_scope, actor, Some(request_id)) {
        Ok(snapshot) => reply(
            200,
            json!({
                "snapshot": snapshot,
                "worker_synced": true,
                "worker_receipt": receipt,
            }),
        ),
        Err(err) => map_pg_err(err),
    }
}

pub(super) fn restore_snapshot(
    hub: &Hub,
    actor: &str,
    owner_scope: Option<&str>,
    snapshot_id: &str,
    request_id: &str,
    bytes: &[u8],
) -> Answer {
    let Some(req) = RestoreSnapshotRequest::parse(bytes) else {
        return bad();
    };
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };
    let snapshot = match writer.get_snapshot(snapshot_id, owner_scope) {
        Ok(s) => s,
        Err(err) => return map_pg_err(err),
    };
    if !worker_connected(hub, &req.host) {
        return error(503, "target storage worker is offline");
    }
    let expected_sha256 = req
        .expected_sha256
        .as_deref()
        .or(snapshot.sha256.as_deref());
    let pool_id = req.pool_id.as_deref().unwrap_or(&snapshot.pool_id);
    let receipt = match dispatch_vol_restore(
        hub,
        &req.host,
        &VolRestoreDispatch {
            snapshot_id,
            target_volume_id: &req.target_volume_id,
            expected_sha256,
            pool_id: Some(pool_id),
        },
    ) {
        Ok(r) => r,
        Err(msg) => return error(502, &format!("worker rejected snapshot restore: {msg}")),
    };

    let restored_size_gib = receipt["size_gib"]
        .as_u64()
        .filter(|&n| (1..=MAX_WORKER_SIZE_GIB).contains(&n))
        .unwrap_or(snapshot.size_gib);
    let vol_owner = owner_scope.unwrap_or(&snapshot.owner);
    let vol_req = CreateVolume {
        id: req.target_volume_id.clone(),
        name: req
            .target_volume_name
            .unwrap_or_else(|| req.target_volume_id.clone()),
        pool_id: pool_id.to_owned(),
        owner: Some(vol_owner.to_owned()),
        team_id: snapshot.team_id.clone(),
        size_gib: restored_size_gib,
    };
    match writer.create_volume(
        &vol_req,
        vol_owner,
        DEFAULT_OWNER_QUOTA_GIB,
        actor,
        Some(request_id),
    ) {
        Ok(volume) => reply(
            200,
            json!({
                "volume": volume,
                "snapshot_id": snapshot_id,
                "worker_synced": true,
                "worker_receipt": receipt,
            }),
        ),
        Err(err) => {
            let _ = dispatch_vol_delete(hub, &req.host, &req.target_volume_id, None);
            map_pg_err(err)
        }
    }
}

pub(super) fn scan_orphans(hub: &Hub, actor: &str, bytes: &[u8]) -> Answer {
    let Some(req) = OrphanScanRequest::parse(bytes) else {
        return bad();
    };
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };

    let targets = if let Some(host) = req.host.as_deref() {
        if !worker_connected(hub, host) {
            return error(503, "target storage worker is offline");
        }
        vec![host.to_owned()]
    } else {
        connected_workers(hub)
    };

    let pools = match writer.list_storage_pools() {
        Ok(p) => p,
        Err(err) => return map_pg_err(err),
    };
    let default_pool_id = if let Some(explicit) = req.pool_id.as_deref() {
        if !pools.iter().any(|p| p.id == explicit) {
            return error(404, "storage pool not found");
        }
        Some(explicit.to_owned())
    } else {
        pools
            .iter()
            .find(|p| p.status == PoolStatus::Healthy)
            .or_else(|| pools.first())
            .map(|p| p.id.clone())
    };

    let existing = match writer.list_orphan_disks(true) {
        Ok(list) => list,
        Err(err) => return map_pg_err(err),
    };
    let mut known_ids: BTreeSet<String> = existing.iter().map(|o| o.id.clone()).collect();
    let mut known_paths: BTreeSet<String> = existing.iter().map(|o| o.path.clone()).collect();

    let mut discovered = Vec::new();
    let mut recorded = Vec::new();
    let mut errors = Vec::new();
    let mut skipped_existing = 0u64;

    for host in &targets {
        let items = match dispatch_orphan_scan(hub, host) {
            Ok(list) => list,
            Err(msg) => {
                errors.push(json!({"host": host, "error": msg}));
                continue;
            }
        };
        for item in items {
            let id = deterministic_orphan_id(host, &item.path);
            discovered.push(json!({
                "id": id,
                "host": host,
                "path": item.path,
                "size_mib": item.size_mib,
                "reason": item.reason.as_str(),
            }));
            if known_ids.contains(&id) || known_paths.contains(&item.path) {
                skipped_existing += 1;
                continue;
            }
            let Some(pool_id) = default_pool_id.as_deref() else {
                errors.push(json!({
                    "host": host,
                    "path": item.path,
                    "error": "no storage pool registered to record orphan",
                }));
                continue;
            };
            let record_req = RecordOrphanDisk {
                id: id.clone(),
                host: host.clone(),
                pool_id: pool_id.to_owned(),
                path: item.path.clone(),
                size_mib: item.size_mib,
                reason: item.reason,
            };
            match writer.record_orphan_disk(&record_req, actor, None) {
                Ok(saved) => {
                    known_ids.insert(saved.id.clone());
                    known_paths.insert(saved.path.clone());
                    recorded.push(saved);
                }
                Err(pg::tasks::Error::Conflict) => {
                    known_ids.insert(id);
                    known_paths.insert(item.path);
                    skipped_existing += 1;
                }
                Err(_) => {
                    errors.push(json!({
                        "host": host,
                        "path": item.path,
                        "error": "failed to persist discovered orphan",
                    }));
                }
            }
        }
    }

    reply(
        200,
        json!({
            "scanned_hosts": targets,
            "discovered": discovered,
            "recorded": recorded,
            "skipped_existing": skipped_existing,
            "errors": errors,
        }),
    )
}

pub(super) fn reclaim_orphan(
    hub: &Hub,
    actor: &str,
    id: &str,
    request_id: &str,
    req: &ReclaimOrphan,
) -> Answer {
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };
    let orphans = match writer.list_orphan_disks(true) {
        Ok(list) => list,
        Err(err) => return map_pg_err(err),
    };
    let Some(existing) = orphans.into_iter().find(|o| o.id == id) else {
        return error(404, "not found");
    };
    if let Some(expected) = req.expected_path.as_deref()
        && expected != existing.path
    {
        return bad();
    }

    let mut worker_synced = false;
    let mut worker_receipt = None;
    if existing.reclaimed_at.is_none() && worker_connected(hub, &existing.host) {
        match dispatch_orphan_reclaim(hub, &existing.host, &existing.path) {
            Ok(receipt) => {
                worker_synced = true;
                worker_receipt = Some(receipt);
            }
            Err(msg) => {
                return error(502, &format!("worker rejected orphan reclamation: {msg}"));
            }
        }
    }

    match writer.reclaim_orphan_disk(id, req, actor, Some(request_id)) {
        Ok(orphan) => {
            let mut body = json!({
                "orphan": orphan,
                "worker_synced": worker_synced,
            });
            if let Some(receipt) = worker_receipt {
                body["worker_receipt"] = receipt;
            }
            reply(200, body)
        }
        Err(err) => map_pg_err(err),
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
        map.insert("alice".into(), acct(Role::Member, "user", 0));
        map.insert("runner-one".into(), acct(Role::Runner, "service", 1));
        map.insert("viewer-one".into(), acct(Role::Viewer, "service", 0));
        map
    }

    fn hub_with_mock_worker<F>(host: &str, handler: F) -> (Hub, thread::JoinHandle<()>)
    where
        F: Fn(Vec<String>) -> Reply + Send + 'static,
    {
        let mut hub = isolated_hub();
        hub.hosts.push(host.to_owned());
        let (tx, rx) = mpsc::sync_channel::<Job>(4);
        hub.sessions.lock().unwrap().insert(
            host.to_owned(),
            Session {
                #[cfg(feature = "insights")]
                stats: StatsLink::Ready,
                inventory: observations::Inventory::default(),
                stream_epoch: Arc::new(()),
                control: None,
                tx,
                waiting: true,
            },
        );
        let handle = thread::spawn(move || {
            while let Ok(job) = rx.recv() {
                let res = handler(job.args);
                let _ = job.reply.send(res);
            }
        });
        (hub, handle)
    }

    #[test]
    fn strict_json_validation_accepts_valid_and_rejects_malformed_requests() {
        let ok_vol = br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","size_gib":10,"host":"worker-1","access_mode":"rwx","uid":1000,"gid":1000}"#;
        let parsed = CreateVolumeRequest::parse(ok_vol).unwrap();
        assert_eq!(parsed.host.as_deref(), Some("worker-1"));
        assert_eq!(parsed.access_mode.as_deref(), Some("rwx"));

        // Unknown field, bad access_mode, root uid, size > 16384 when host set, bad host label.
        for bad_vol in [
            &br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","size_gib":10,"unknown":1}"#[..],
            &br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","size_gib":10,"access_mode":"invalid"}"#[..],
            &br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","size_gib":10,"uid":0}"#[..],
            &br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","size_gib":16385,"host":"worker-1"}"#[..],
            &br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","size_gib":10,"host":"../evil"}"#[..],
        ] {
            assert!(CreateVolumeRequest::parse(bad_vol).is_none());
        }

        // Snapshot with explicit host requires source_volume_id.
        let snap_no_src =
            br#"{"id":"snap-1","name":"Snap","pool_id":"pool-a","size_gib":1,"host":"worker-1"}"#;
        assert!(CreateSnapshotRequest::parse(snap_no_src).is_none());

        let snap_ok = br#"{"id":"snap-1","name":"Snap","source_volume_id":"vol-0123456789abcdef","pool_id":"pool-a","size_gib":1,"host":"worker-1","s3_target":{"bucket":"cells-snaps","key":"a/b.snap","endpoint":"https://s3.bitop.dev"}}"#;
        assert!(CreateSnapshotRequest::parse(snap_ok).is_some());

        // Restore request strict validation.
        let restore_ok = br#"{"host":"worker-1","target_volume_id":"vol-0123456789abcdef","expected_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        assert!(RestoreSnapshotRequest::parse(restore_ok).is_some());
        let restore_bad_sha = br#"{"host":"worker-1","target_volume_id":"vol-0123456789abcdef","expected_sha256":"not-a-sha"}"#;
        assert!(RestoreSnapshotRequest::parse(restore_bad_sha).is_none());

        // Orphan scan options strict validation.
        assert!(OrphanScanRequest::parse(b"").is_some());
        assert!(OrphanScanRequest::parse(br#"{}"#).is_some());
        assert!(OrphanScanRequest::parse(br#"{"host":"worker-1","pool_id":"pool-a"}"#).is_some());
        assert!(OrphanScanRequest::parse(br#"{"host":"../bad"}"#).is_none());
        assert!(OrphanScanRequest::parse(br#"{"extra":true}"#).is_none());
    }

    #[test]
    fn orphan_scan_and_snapshot_restore_routes_enforce_auth_and_keys() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "d".repeat(32);

        // Non-admins denied on POST /v1/admin/storage/orphans/scan (403).
        for actor in ["alice", "runner-one", "viewer-one", "ghost"] {
            assert_eq!(
                storage_catalog::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/storage/orphans/scan",
                    Some(&key),
                    b"{}"
                )
                .status()
                .as_u16(),
                403
            );
        }

        // Admin GET on /v1/admin/storage/orphans/scan denied (403).
        assert_eq!(
            storage_catalog::serve(
                &hub,
                "operator",
                &roster,
                "GET",
                "/v1/admin/storage/orphans/scan",
                None,
                b""
            )
            .status()
            .as_u16(),
            403
        );

        // Missing Idempotency-Key -> 400.
        assert_eq!(
            storage_catalog::serve(
                &hub,
                "operator",
                &roster,
                "POST",
                "/v1/admin/storage/orphans/scan",
                None,
                b"{}"
            )
            .status()
            .as_u16(),
            400
        );

        // Invalid JSON -> 400.
        assert_eq!(
            storage_catalog::serve(
                &hub,
                "admin-one",
                &roster,
                "POST",
                "/v1/admin/storage/orphans/scan",
                Some(&key),
                br#"{"unknown":1}"#
            )
            .status()
            .as_u16(),
            400
        );

        // Valid admin scan reaches ledger check -> 503 without PG.
        assert_eq!(
            storage_catalog::serve(
                &hub,
                "operator",
                &roster,
                "POST",
                "/v1/admin/storage/orphans/scan",
                Some(&key),
                b"{}"
            )
            .status()
            .as_u16(),
            503
        );

        // Restore route auth & strict input checks.
        let restore_body = br#"{"host":"worker-1","target_volume_id":"vol-0123456789abcdef"}"#;
        assert_eq!(
            storage_catalog::serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/admin/storage/snapshots/snap-1/restore",
                Some(&key),
                restore_body
            )
            .status()
            .as_u16(),
            403
        );
        assert_eq!(
            storage_catalog::serve(
                &hub,
                "operator",
                &roster,
                "POST",
                "/v1/workspace/storage/snapshots/snap-1/restore",
                Some(&key),
                restore_body
            )
            .status()
            .as_u16(),
            403
        );
        assert_eq!(
            storage_catalog::serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/storage/snapshots/snap-1/restore",
                Some(&key),
                restore_body
            )
            .status()
            .as_u16(),
            503
        );
        assert_eq!(
            storage_catalog::serve(
                &hub,
                "operator",
                &roster,
                "POST",
                "/v1/admin/storage/snapshots/snap-1/restore",
                Some(&key),
                br#"{"host":"../bad","target_volume_id":"vol-0123456789abcdef"}"#
            )
            .status()
            .as_u16(),
            400
        );
    }

    #[test]
    fn worker_dispatch_helpers_roundtrip_and_fail_closed() {
        let sha = "a".repeat(64);
        let sha_clone = sha.clone();
        let (hub, handle) = hub_with_mock_worker("worker-1", move |args| {
            match args.first().map(String::as_str) {
                Some("vol-create") => Ok(json!({
                    "volume_id": "vol-0123456789abcdef",
                    "path": "/var/lib/cells/volumes/vol-0123456789abcdef.img",
                    "size_gib": 4,
                    "access_mode": "rwo",
                    "sha256_manifest": sha_clone,
                })),
                Some("vol-delete") => Ok(json!({
                    "volume_id": "vol-0123456789abcdef",
                    "removed": true,
                })),
                Some("vol-snapshot") => Ok(json!({
                    "snapshot_id": "snap-1",
                    "volume_id": "vol-0123456789abcdef",
                    "size_bytes": 4096,
                    "sha256": sha_clone,
                    "path": "/var/lib/cells/snapshots/snap-1.snap",
                })),
                Some("vol-restore") => Ok(json!({
                    "snapshot_id": "snap-1",
                    "volume_id": "vol-fedcba9876543210",
                    "path": "/var/lib/cells/volumes/vol-fedcba9876543210.img",
                    "size_gib": 4,
                    "access_mode": "rwo",
                    "sha256": sha_clone,
                    "sha256_manifest": sha_clone,
                })),
                Some("orphan-scan") => Ok(json!({
                    "orphans": [
                        {
                            "path": "/var/lib/cells/volumes/stray.img",
                            "size_mib": 12,
                            "reason": "unreferenced"
                        }
                    ],
                    "truncated": false
                })),
                Some("orphan-reclaim") => {
                    let p = args.get(1).cloned().unwrap_or_default();
                    if p.ends_with("refused.img") {
                        Err(json!({"error": "refusing to reclaim referenced active storage path"}))
                    } else {
                        Ok(json!({"path": p, "reclaimed": true}))
                    }
                }
                _ => Err(json!({"error": "unexpected command"})),
            }
        });

        assert!(worker_connected(&hub, "worker-1"));
        assert!(!worker_connected(&hub, "worker-offline"));
        assert_eq!(connected_workers(&hub), vec!["worker-1".to_owned()]);

        // Live vol-create succeeds over Hub session.
        let created = dispatch_vol_create(
            &hub,
            "worker-1",
            &VolCreateDispatch {
                volume_id: "vol-0123456789abcdef",
                pool_id: "pool-a",
                size_gib: 4,
                access_mode: "rwo",
                uid: None,
                gid: None,
            },
        )
        .unwrap();
        assert_eq!(created["volume_id"], "vol-0123456789abcdef");

        // Offline worker fails closed.
        assert!(
            dispatch_vol_create(
                &hub,
                "worker-offline",
                &VolCreateDispatch {
                    volume_id: "vol-0123456789abcdef",
                    pool_id: "pool-a",
                    size_gib: 4,
                    access_mode: "rwo",
                    uid: None,
                    gid: None,
                },
            )
            .is_err()
        );

        // Live vol-snapshot & vol-restore succeed.
        let snapped = dispatch_vol_snapshot(
            &hub,
            "worker-1",
            &VolSnapshotDispatch {
                snapshot_id: "snap-1",
                volume_id: "vol-0123456789abcdef",
                s3_target: None,
            },
        )
        .unwrap();
        assert_eq!(snapped["sha256"], sha);

        let restored = dispatch_vol_restore(
            &hub,
            "worker-1",
            &VolRestoreDispatch {
                snapshot_id: "snap-1",
                target_volume_id: "vol-fedcba9876543210",
                expected_sha256: Some(&sha),
                pool_id: Some("pool-a"),
            },
        )
        .unwrap();
        assert_eq!(restored["volume_id"], "vol-fedcba9876543210");

        // Mismatched expected SHA-256 fails closed.
        let bad_sha = "b".repeat(64);
        assert!(
            dispatch_vol_restore(
                &hub,
                "worker-1",
                &VolRestoreDispatch {
                    snapshot_id: "snap-1",
                    target_volume_id: "vol-fedcba9876543210",
                    expected_sha256: Some(&bad_sha),
                    pool_id: None,
                },
            )
            .is_err()
        );

        // Live orphan-scan & orphan-reclaim succeed, and worker rejection fails closed.
        let orphans = dispatch_orphan_scan(&hub, "worker-1").unwrap();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].path, "/var/lib/cells/volumes/stray.img");
        assert_eq!(orphans[0].reason, OrphanReason::Unreferenced);

        let reclaimed =
            dispatch_orphan_reclaim(&hub, "worker-1", "/var/lib/cells/volumes/stray.img").unwrap();
        assert_eq!(reclaimed["reclaimed"], true);

        // Worker rejection fails closed.
        assert!(
            dispatch_orphan_reclaim(&hub, "worker-1", "/var/lib/cells/volumes/refused.img")
                .is_err()
        );
        // Unconfined path fails closed before reaching worker.
        assert!(dispatch_orphan_reclaim(&hub, "worker-1", "/etc/passwd").is_err());

        // Live vol-delete succeeds.
        let deleted = dispatch_vol_delete(&hub, "worker-1", "vol-0123456789abcdef", None).unwrap();
        assert_eq!(deleted["removed"], true);

        drop(hub);
        handle.join().unwrap();
    }

    #[test]
    fn orphan_scan_rejects_malicious_worker_path_traversal() {
        let (hub, handle) = hub_with_mock_worker("worker-evil", |_args| {
            Ok(json!({
                "orphans": [
                    {
                        "path": "/var/lib/cells/../../etc/shadow",
                        "size_mib": 1,
                        "reason": "unreferenced"
                    }
                ],
                "truncated": false
            }))
        });
        assert!(dispatch_orphan_scan(&hub, "worker-evil").is_err());
        drop(hub);
        handle.join().unwrap();
    }
}
