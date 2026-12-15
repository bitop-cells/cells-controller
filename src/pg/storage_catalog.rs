//! Durable dynamic storage catalog and disk reclamation store (RC63).
//! All write operations serialize under advisory lock `438496305003` and
//! append immutable control-plane audit entries to `cp_storage_audit`.

use super::{Writer, tasks::Error};
use cells_core::{
    compute::label,
    storage_catalog::{
        CacheEcosystem, CacheItem, CreateCache, CreateSnapshot, CreateVolume, MAX, OrphanDisk,
        OrphanReason, PoolStatus, ReclaimOrphan, RecordOrphanDisk, SnapshotItem, SnapshotState,
        StorageBackend, StoragePool, StorageSummary, UpsertStoragePool, VolumeItem, VolumeState,
        cell_id, check_pool_capacity, check_quota, key, mount_path_valid, orphan_disk_path, slug,
        summarize, volume_id,
    },
};
use postgres::{IsolationLevel, Row, Transaction};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Error>;

const ADVISORY_LOCK: i64 = 438_496_305_003;

/// Pure volume transition validation used by both unit tests and PG transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VolumeOp {
    Attach,
    Detach,
    Delete,
}

pub(crate) fn permit_volume_op(state: VolumeState, op: VolumeOp) -> Result<()> {
    match (state, op) {
        (VolumeState::Available, VolumeOp::Attach)
        | (VolumeState::Attached, VolumeOp::Detach)
        | (
            VolumeState::Available | VolumeState::Deleting | VolumeState::Quarantined,
            VolumeOp::Delete,
        ) => Ok(()),
        _ => Err(Error::Conflict),
    }
}

/// Pure tenant ownership check: `owner_filter = None` is admin/operator scope;
/// `Some(actor)` requires exact match against the record's `owner`.
pub(crate) fn check_owner_access(owner: &str, owner_filter: Option<&str>) -> Result<()> {
    match owner_filter {
        None => Ok(()),
        Some(expected) if expected == owner => Ok(()),
        Some(_) => Err(Error::Denied),
    }
}

/// Pure orphan disk reclamation decision ensuring path safety and idempotency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReclaimDecision {
    ReclaimNow,
    AlreadyReclaimed,
}

pub(crate) fn plan_orphan_reclaim(
    orphan: &OrphanDisk,
    req: &ReclaimOrphan,
) -> Result<ReclaimDecision> {
    if !orphan_disk_path(&orphan.path) || !req.valid() {
        return Err(Error::Invalid);
    }
    if let Some(expected) = req.expected_path.as_deref()
        && expected != orphan.path
    {
        return Err(Error::Invalid);
    }
    if orphan.reclaimed_at.is_some() {
        Ok(ReclaimDecision::AlreadyReclaimed)
    } else {
        Ok(ReclaimDecision::ReclaimNow)
    }
}

fn non_neg_u64(row: &Row, col: &str) -> Result<u64> {
    let raw: i64 = row.try_get(col)?;
    u64::try_from(raw)
        .ok()
        .filter(|&v| v <= MAX)
        .ok_or(Error::Unavailable)
}

fn optional_u64(row: &Row, col: &str) -> Result<Option<u64>> {
    match row.try_get::<_, Option<i64>>(col)? {
        None => Ok(None),
        Some(raw) => u64::try_from(raw)
            .ok()
            .filter(|&v| v <= MAX)
            .map(Some)
            .ok_or(Error::Unavailable),
    }
}

fn now_secs() -> Result<u64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    (1..=MAX)
        .contains(&secs)
        .then_some(secs)
        .ok_or(Error::Unavailable)
}

const POOL_COLUMNS: &str = "
    id, name, region, zone, backend, total_gib, used_gib, reserved_gib, status,
    floor(extract(epoch FROM updated_at))::bigint AS updated_at
";

const VOLUME_COLUMNS: &str = "
    id, name, pool_id, owner, team_id, size_gib, state, attached_cell_id, mount_path,
    floor(extract(epoch FROM created_at))::bigint AS created_at,
    floor(extract(epoch FROM updated_at))::bigint AS updated_at
";

const SNAPSHOT_COLUMNS: &str = "
    id, name, source_volume_id, source_cell_id, pool_id, owner, team_id, size_gib, sha256, state,
    floor(extract(epoch FROM created_at))::bigint AS created_at
";

const CACHE_COLUMNS: &str = "
    id, name, ecosystem, pool_id, owner, team_id, size_mib, hit_count,
    floor(extract(epoch FROM last_used_at))::bigint AS last_used_at,
    floor(extract(epoch FROM created_at))::bigint AS created_at
";

const ORPHAN_COLUMNS: &str = "
    id, host, pool_id, path, size_mib, reason,
    floor(extract(epoch FROM detected_at))::bigint AS detected_at,
    floor(extract(epoch FROM reclaimed_at))::bigint AS reclaimed_at,
    reclaimed_by
";

fn decode_pool(row: &Row) -> Result<StoragePool> {
    let pool = StoragePool {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        region: row.try_get("region")?,
        zone: row.try_get("zone")?,
        backend: StorageBackend::parse(row.try_get("backend")?).ok_or(Error::Unavailable)?,
        total_gib: non_neg_u64(row, "total_gib")?,
        used_gib: non_neg_u64(row, "used_gib")?,
        reserved_gib: non_neg_u64(row, "reserved_gib")?,
        status: PoolStatus::parse(row.try_get("status")?).ok_or(Error::Unavailable)?,
        updated_at: non_neg_u64(row, "updated_at")?,
    };
    pool.valid().then_some(pool).ok_or(Error::Unavailable)
}

fn decode_volume(row: &Row) -> Result<VolumeItem> {
    let vol = VolumeItem {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        pool_id: row.try_get("pool_id")?,
        owner: row.try_get("owner")?,
        team_id: row.try_get("team_id")?,
        size_gib: non_neg_u64(row, "size_gib")?,
        state: VolumeState::parse(row.try_get("state")?).ok_or(Error::Unavailable)?,
        attached_cell_id: row.try_get("attached_cell_id")?,
        mount_path: row.try_get("mount_path")?,
        created_at: non_neg_u64(row, "created_at")?,
        updated_at: non_neg_u64(row, "updated_at")?,
    };
    vol.valid().then_some(vol).ok_or(Error::Unavailable)
}

fn decode_snapshot(row: &Row) -> Result<SnapshotItem> {
    let snap = SnapshotItem {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        source_volume_id: row.try_get("source_volume_id")?,
        source_cell_id: row.try_get("source_cell_id")?,
        pool_id: row.try_get("pool_id")?,
        owner: row.try_get("owner")?,
        team_id: row.try_get("team_id")?,
        size_gib: non_neg_u64(row, "size_gib")?,
        sha256: row.try_get("sha256")?,
        state: SnapshotState::parse(row.try_get("state")?).ok_or(Error::Unavailable)?,
        created_at: non_neg_u64(row, "created_at")?,
    };
    snap.valid().then_some(snap).ok_or(Error::Unavailable)
}

fn decode_cache(row: &Row) -> Result<CacheItem> {
    let cache = CacheItem {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        ecosystem: CacheEcosystem::parse(row.try_get("ecosystem")?).ok_or(Error::Unavailable)?,
        pool_id: row.try_get("pool_id")?,
        owner: row.try_get("owner")?,
        team_id: row.try_get("team_id")?,
        size_mib: non_neg_u64(row, "size_mib")?,
        hit_count: non_neg_u64(row, "hit_count")?,
        last_used_at: non_neg_u64(row, "last_used_at")?,
        created_at: non_neg_u64(row, "created_at")?,
    };
    cache.valid().then_some(cache).ok_or(Error::Unavailable)
}

fn decode_orphan(row: &Row) -> Result<OrphanDisk> {
    let orphan = OrphanDisk {
        id: row.try_get("id")?,
        host: row.try_get("host")?,
        pool_id: row.try_get("pool_id")?,
        path: row.try_get("path")?,
        size_mib: non_neg_u64(row, "size_mib")?,
        reason: OrphanReason::parse(row.try_get("reason")?).ok_or(Error::Unavailable)?,
        detected_at: non_neg_u64(row, "detected_at")?,
        reclaimed_at: optional_u64(row, "reclaimed_at")?,
        reclaimed_by: row.try_get("reclaimed_by")?,
    };
    orphan.valid().then_some(orphan).ok_or(Error::Unavailable)
}

struct AuditEntry<'a> {
    resource_kind: &'a str,
    resource_id: &'a str,
    action: &'a str,
    actor: &'a str,
    owner: Option<&'a str>,
    request_id: Option<&'a str>,
    detail: Option<&'a str>,
}

fn check_request_unused(tx: &mut Transaction<'_>, request_id: Option<&str>) -> Result<()> {
    if let Some(req_id) = request_id
        && tx
            .query_opt(
                "SELECT 1 FROM cp_storage_audit WHERE request_id = $1",
                &[&req_id],
            )?
            .is_some()
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn append_audit(tx: &mut Transaction<'_>, entry: &AuditEntry<'_>) -> Result<()> {
    let inserted = tx.execute(
        "INSERT INTO cp_storage_audit
         (resource_kind, resource_id, action, actor, owner, request_id, detail)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (request_id) DO NOTHING",
        &[
            &entry.resource_kind,
            &entry.resource_id,
            &entry.action,
            &entry.actor,
            &entry.owner,
            &entry.request_id,
            &entry.detail,
        ],
    )?;
    if inserted != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn query_pools(tx: &mut Transaction<'_>) -> Result<Vec<StoragePool>> {
    let sql = format!("SELECT {POOL_COLUMNS} FROM cp_storage_pools ORDER BY id ASC");
    let mut out = Vec::new();
    for row in tx.query(&sql, &[])? {
        out.push(decode_pool(&row)?);
    }
    Ok(out)
}

fn query_volumes(tx: &mut Transaction<'_>, owner_filter: Option<&str>) -> Result<Vec<VolumeItem>> {
    let rows = match owner_filter {
        Some(owner) => tx.query(
            &format!("SELECT {VOLUME_COLUMNS} FROM cp_volumes WHERE owner = $1 ORDER BY id ASC"),
            &[&owner],
        )?,
        None => tx.query(
            &format!("SELECT {VOLUME_COLUMNS} FROM cp_volumes ORDER BY id ASC"),
            &[],
        )?,
    };
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_volume(&row)?);
    }
    Ok(out)
}

fn query_snapshots(
    tx: &mut Transaction<'_>,
    owner_filter: Option<&str>,
) -> Result<Vec<SnapshotItem>> {
    let rows = match owner_filter {
        Some(owner) => tx.query(
            &format!(
                "SELECT {SNAPSHOT_COLUMNS} FROM cp_snapshots WHERE owner = $1 ORDER BY id ASC"
            ),
            &[&owner],
        )?,
        None => tx.query(
            &format!("SELECT {SNAPSHOT_COLUMNS} FROM cp_snapshots ORDER BY id ASC"),
            &[],
        )?,
    };
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_snapshot(&row)?);
    }
    Ok(out)
}

fn query_caches(tx: &mut Transaction<'_>, owner_filter: Option<&str>) -> Result<Vec<CacheItem>> {
    let rows = match owner_filter {
        Some(owner) => tx.query(
            &format!("SELECT {CACHE_COLUMNS} FROM cp_caches WHERE owner = $1 ORDER BY id ASC"),
            &[&owner],
        )?,
        None => tx.query(
            &format!("SELECT {CACHE_COLUMNS} FROM cp_caches ORDER BY id ASC"),
            &[],
        )?,
    };
    let mut out = Vec::new();
    for row in rows {
        out.push(decode_cache(&row)?);
    }
    Ok(out)
}

fn query_orphans(tx: &mut Transaction<'_>, include_reclaimed: bool) -> Result<Vec<OrphanDisk>> {
    let sql = if include_reclaimed {
        format!("SELECT {ORPHAN_COLUMNS} FROM cp_orphan_disks ORDER BY detected_at DESC, id ASC")
    } else {
        format!(
            "SELECT {ORPHAN_COLUMNS} FROM cp_orphan_disks
             WHERE reclaimed_at IS NULL
             ORDER BY detected_at DESC, id ASC"
        )
    };
    let mut out = Vec::new();
    for row in tx.query(&sql, &[])? {
        out.push(decode_orphan(&row)?);
    }
    Ok(out)
}

impl Writer {
    fn storage_tx<T>(&self, f: impl FnOnce(&mut Transaction<'_>) -> Result<T>) -> Result<T> {
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK])?;
        let out = f(&mut tx)?;
        tx.commit()?;
        Ok(out)
    }

    pub fn list_storage_summary(&self, owner_filter: Option<&str>) -> Result<StorageSummary> {
        if let Some(owner) = owner_filter
            && !label(owner)
        {
            return Err(Error::Invalid);
        }
        let observed_at = now_secs()?;
        self.1.snapshot(|tx| {
            let pools = query_pools(tx)?;
            let volumes = query_volumes(tx, owner_filter)?;
            let snapshots = query_snapshots(tx, owner_filter)?;
            let caches = query_caches(tx, owner_filter)?;
            // Tenant-scoped views never expose host orphan disk inventory.
            let orphans = if owner_filter.is_some() {
                Vec::new()
            } else {
                query_orphans(tx, true)?
            };
            summarize(observed_at, pools, &volumes, &snapshots, &caches, &orphans)
                .ok_or(Error::Unavailable)
        })
    }

    pub fn upsert_storage_pool(
        &self,
        pool: &UpsertStoragePool,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<StoragePool> {
        if !pool.valid() || !label(actor) || !request_id.is_none_or(key) {
            return Err(Error::Invalid);
        }
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            let row = tx.query_one(
                &format!(
                    "INSERT INTO cp_storage_pools
                     (id, name, region, zone, backend, total_gib, used_gib, reserved_gib, status, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, clock_timestamp())
                     ON CONFLICT (id) DO UPDATE SET
                         name = EXCLUDED.name,
                         region = EXCLUDED.region,
                         zone = EXCLUDED.zone,
                         backend = EXCLUDED.backend,
                         total_gib = EXCLUDED.total_gib,
                         used_gib = EXCLUDED.used_gib,
                         reserved_gib = EXCLUDED.reserved_gib,
                         status = EXCLUDED.status,
                         updated_at = clock_timestamp()
                     RETURNING {POOL_COLUMNS}"
                ),
                &[
                    &pool.id,
                    &pool.name,
                    &pool.region,
                    &pool.zone,
                    &pool.backend.as_str(),
                    &(pool.total_gib as i64),
                    &(pool.used_gib as i64),
                    &(pool.reserved_gib as i64),
                    &pool.status.as_str(),
                ],
            )?;
            let saved = decode_pool(&row)?;
            let detail = format!("status={} total_gib={}", saved.status.as_str(), saved.total_gib);
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "pool",
                    resource_id: &saved.id,
                    action: "pool_upserted",
                    actor,
                    owner: None,
                    request_id,
                    detail: Some(&detail),
                },
            )?;
            Ok(saved)
        })
    }

    pub fn list_storage_pools(&self) -> Result<Vec<StoragePool>> {
        self.1.snapshot(query_pools)
    }

    pub fn create_volume(
        &self,
        req: &CreateVolume,
        owner: &str,
        max_gib: u64,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<VolumeItem> {
        if !req.valid()
            || !label(owner)
            || !label(actor)
            || max_gib > MAX
            || !request_id.is_none_or(key)
        {
            return Err(Error::Invalid);
        }
        if let Some(req_owner) = req.owner.as_deref()
            && req_owner != owner
        {
            return Err(Error::Denied);
        }
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            if tx
                .query_opt("SELECT 1 FROM cp_volumes WHERE id = $1", &[&req.id])?
                .is_some()
            {
                return Err(Error::Conflict);
            }
            let Some(pool_row) = tx.query_opt(
                &format!("SELECT {POOL_COLUMNS} FROM cp_storage_pools WHERE id = $1"),
                &[&req.pool_id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let pool = decode_pool(&pool_row)?;
            if pool.status == PoolStatus::Draining {
                return Err(Error::Conflict);
            }
            if !check_pool_capacity(&pool, req.size_gib) {
                return Err(Error::Full);
            }
            let current_gib_raw: i64 = tx
                .query_one(
                    "SELECT COALESCE(SUM(size_gib), 0)::bigint
                     FROM cp_volumes
                     WHERE owner = $1 AND state <> 'deleting'",
                    &[&owner],
                )?
                .try_get(0)?;
            let current_gib = u64::try_from(current_gib_raw).map_err(|_| Error::Unavailable)?;
            if !check_quota(current_gib, req.size_gib, max_gib) {
                return Err(Error::Full);
            }
            let row = tx.query_one(
                &format!(
                    "INSERT INTO cp_volumes
                     (id, name, pool_id, owner, team_id, size_gib, state, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, 'available', clock_timestamp(), clock_timestamp())
                     RETURNING {VOLUME_COLUMNS}"
                ),
                &[
                    &req.id,
                    &req.name,
                    &req.pool_id,
                    &owner,
                    &req.team_id,
                    &(req.size_gib as i64),
                ],
            )?;
            let updated_pools = tx.execute(
                "UPDATE cp_storage_pools
                 SET reserved_gib = reserved_gib + $2,
                     updated_at = clock_timestamp()
                 WHERE id = $1 AND used_gib + reserved_gib + $2 <= total_gib",
                &[&req.pool_id, &(req.size_gib as i64)],
            )?;
            if updated_pools != 1 {
                return Err(Error::Full);
            }
            let vol = decode_volume(&row)?;
            let detail = format!("pool={} size_gib={}", vol.pool_id, vol.size_gib);
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "volume",
                    resource_id: &vol.id,
                    action: "volume_created",
                    actor,
                    owner: Some(owner),
                    request_id,
                    detail: Some(&detail),
                },
            )?;
            Ok(vol)
        })
    }

    pub fn attach_volume(
        &self,
        id: &str,
        target_cell_id: &str,
        mount_path: Option<&str>,
        owner_filter: Option<&str>,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<VolumeItem> {
        if !volume_id(id)
            || !cell_id(target_cell_id)
            || !mount_path.is_none_or(mount_path_valid)
            || !owner_filter.is_none_or(label)
            || !label(actor)
            || !request_id.is_none_or(key)
        {
            return Err(Error::Invalid);
        }
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            let Some(existing_row) = tx.query_opt(
                &format!("SELECT {VOLUME_COLUMNS} FROM cp_volumes WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let existing = decode_volume(&existing_row)?;
            check_owner_access(&existing.owner, owner_filter)?;
            permit_volume_op(existing.state, VolumeOp::Attach)?;
            let row = tx.query_one(
                &format!(
                    "UPDATE cp_volumes
                     SET state = 'attached',
                         attached_cell_id = $2,
                         mount_path = $3,
                         updated_at = GREATEST(created_at, clock_timestamp())
                     WHERE id = $1 AND state = 'available'
                     RETURNING {VOLUME_COLUMNS}"
                ),
                &[&id, &target_cell_id, &mount_path],
            )?;
            let updated = decode_volume(&row)?;
            let detail = format!("cell={target_cell_id}");
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "volume",
                    resource_id: &updated.id,
                    action: "volume_attached",
                    actor,
                    owner: Some(&updated.owner),
                    request_id,
                    detail: Some(&detail),
                },
            )?;
            Ok(updated)
        })
    }

    pub fn detach_volume(
        &self,
        id: &str,
        owner_filter: Option<&str>,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<VolumeItem> {
        if !volume_id(id)
            || !owner_filter.is_none_or(label)
            || !label(actor)
            || !request_id.is_none_or(key)
        {
            return Err(Error::Invalid);
        }
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            let Some(existing_row) = tx.query_opt(
                &format!("SELECT {VOLUME_COLUMNS} FROM cp_volumes WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let existing = decode_volume(&existing_row)?;
            check_owner_access(&existing.owner, owner_filter)?;
            permit_volume_op(existing.state, VolumeOp::Detach)?;
            let row = tx.query_one(
                &format!(
                    "UPDATE cp_volumes
                     SET state = 'available',
                         attached_cell_id = NULL,
                         mount_path = NULL,
                         updated_at = GREATEST(created_at, clock_timestamp())
                     WHERE id = $1 AND state = 'attached'
                     RETURNING {VOLUME_COLUMNS}"
                ),
                &[&id],
            )?;
            let updated = decode_volume(&row)?;
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "volume",
                    resource_id: &updated.id,
                    action: "volume_detached",
                    actor,
                    owner: Some(&updated.owner),
                    request_id,
                    detail: None,
                },
            )?;
            Ok(updated)
        })
    }

    pub fn delete_volume(
        &self,
        id: &str,
        owner_filter: Option<&str>,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<VolumeItem> {
        if !volume_id(id)
            || !owner_filter.is_none_or(label)
            || !label(actor)
            || !request_id.is_none_or(key)
        {
            return Err(Error::Invalid);
        }
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            let Some(existing_row) = tx.query_opt(
                &format!("SELECT {VOLUME_COLUMNS} FROM cp_volumes WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let existing = decode_volume(&existing_row)?;
            check_owner_access(&existing.owner, owner_filter)?;
            permit_volume_op(existing.state, VolumeOp::Delete)?;
            let deleted = tx.execute(
                "DELETE FROM cp_volumes WHERE id = $1 AND state <> 'attached'",
                &[&id],
            )?;
            if deleted != 1 {
                return Err(Error::Conflict);
            }
            tx.execute(
                "UPDATE cp_storage_pools
                 SET reserved_gib = GREATEST(0, reserved_gib - $2),
                     updated_at = clock_timestamp()
                 WHERE id = $1",
                &[&existing.pool_id, &(existing.size_gib as i64)],
            )?;
            let detail = format!("pool={} size_gib={}", existing.pool_id, existing.size_gib);
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "volume",
                    resource_id: &existing.id,
                    action: "volume_deleted",
                    actor,
                    owner: Some(&existing.owner),
                    request_id,
                    detail: Some(&detail),
                },
            )?;
            Ok(existing)
        })
    }

    pub fn list_volumes(&self, owner_filter: Option<&str>) -> Result<Vec<VolumeItem>> {
        if !owner_filter.is_none_or(label) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| query_volumes(tx, owner_filter))
    }

    pub fn get_volume(&self, id: &str, owner_filter: Option<&str>) -> Result<VolumeItem> {
        if !volume_id(id) || !owner_filter.is_none_or(label) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let Some(row) = tx.query_opt(
                &format!("SELECT {VOLUME_COLUMNS} FROM cp_volumes WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let vol = decode_volume(&row)?;
            check_owner_access(&vol.owner, owner_filter)?;
            Ok(vol)
        })
    }

    pub fn create_snapshot(
        &self,
        req: &CreateSnapshot,
        owner: &str,
        owner_filter: Option<&str>,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<SnapshotItem> {
        if !req.valid()
            || !label(owner)
            || !owner_filter.is_none_or(label)
            || !label(actor)
            || !request_id.is_none_or(key)
        {
            return Err(Error::Invalid);
        }
        if let Some(req_owner) = req.owner.as_deref()
            && req_owner != owner
        {
            return Err(Error::Denied);
        }
        check_owner_access(owner, owner_filter)?;
        let state = req.state.unwrap_or(SnapshotState::Ready);
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            if tx
                .query_opt("SELECT 1 FROM cp_snapshots WHERE id = $1", &[&req.id])?
                .is_some()
            {
                return Err(Error::Conflict);
            }
            let Some(pool_row) = tx.query_opt(
                &format!("SELECT {POOL_COLUMNS} FROM cp_storage_pools WHERE id = $1"),
                &[&req.pool_id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let pool = decode_pool(&pool_row)?;
            if pool.status == PoolStatus::Draining {
                return Err(Error::Conflict);
            }
            if let Some(vol_id) = req.source_volume_id.as_deref() {
                let Some(vol_row) = tx.query_opt(
                    &format!("SELECT {VOLUME_COLUMNS} FROM cp_volumes WHERE id = $1"),
                    &[&vol_id],
                )?
                else {
                    return Err(Error::Unknown);
                };
                let vol = decode_volume(&vol_row)?;
                check_owner_access(&vol.owner, owner_filter)?;
            }
            let row = tx.query_one(
                &format!(
                    "INSERT INTO cp_snapshots
                     (id, name, source_volume_id, source_cell_id, pool_id, owner, team_id, size_gib, sha256, state, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, clock_timestamp())
                     RETURNING {SNAPSHOT_COLUMNS}"
                ),
                &[
                    &req.id,
                    &req.name,
                    &req.source_volume_id,
                    &req.source_cell_id,
                    &req.pool_id,
                    &owner,
                    &req.team_id,
                    &(req.size_gib as i64),
                    &req.sha256,
                    &state.as_str(),
                ],
            )?;
            let snap = decode_snapshot(&row)?;
            let detail = format!("pool={} size_gib={}", snap.pool_id, snap.size_gib);
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "snapshot",
                    resource_id: &snap.id,
                    action: "snapshot_created",
                    actor,
                    owner: Some(owner),
                    request_id,
                    detail: Some(&detail),
                },
            )?;
            Ok(snap)
        })
    }

    pub fn delete_snapshot(
        &self,
        id: &str,
        owner_filter: Option<&str>,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<SnapshotItem> {
        if !slug(id)
            || !owner_filter.is_none_or(label)
            || !label(actor)
            || !request_id.is_none_or(key)
        {
            return Err(Error::Invalid);
        }
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            let Some(existing_row) = tx.query_opt(
                &format!("SELECT {SNAPSHOT_COLUMNS} FROM cp_snapshots WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let existing = decode_snapshot(&existing_row)?;
            check_owner_access(&existing.owner, owner_filter)?;
            let deleted = tx.execute("DELETE FROM cp_snapshots WHERE id = $1", &[&id])?;
            if deleted != 1 {
                return Err(Error::Conflict);
            }
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "snapshot",
                    resource_id: &existing.id,
                    action: "snapshot_deleted",
                    actor,
                    owner: Some(&existing.owner),
                    request_id,
                    detail: None,
                },
            )?;
            Ok(existing)
        })
    }

    pub fn list_snapshots(&self, owner_filter: Option<&str>) -> Result<Vec<SnapshotItem>> {
        if !owner_filter.is_none_or(label) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| query_snapshots(tx, owner_filter))
    }

    pub fn get_snapshot(&self, id: &str, owner_filter: Option<&str>) -> Result<SnapshotItem> {
        if !slug(id) || !owner_filter.is_none_or(label) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let Some(row) = tx.query_opt(
                &format!("SELECT {SNAPSHOT_COLUMNS} FROM cp_snapshots WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let snap = decode_snapshot(&row)?;
            check_owner_access(&snap.owner, owner_filter)?;
            Ok(snap)
        })
    }

    pub fn upsert_cache(
        &self,
        req: &CreateCache,
        owner: &str,
        owner_filter: Option<&str>,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<CacheItem> {
        if !req.valid()
            || !label(owner)
            || !owner_filter.is_none_or(label)
            || !label(actor)
            || !request_id.is_none_or(key)
        {
            return Err(Error::Invalid);
        }
        if let Some(req_owner) = req.owner.as_deref()
            && req_owner != owner
        {
            return Err(Error::Denied);
        }
        check_owner_access(owner, owner_filter)?;
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            let Some(pool_row) = tx.query_opt(
                &format!("SELECT {POOL_COLUMNS} FROM cp_storage_pools WHERE id = $1"),
                &[&req.pool_id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let pool = decode_pool(&pool_row)?;

            let existing = tx
                .query_opt(
                    &format!("SELECT {CACHE_COLUMNS} FROM cp_caches WHERE id = $1"),
                    &[&req.id],
                )?
                .map(|r| decode_cache(&r))
                .transpose()?;

            let row = if let Some(prev) = existing {
                check_owner_access(&prev.owner, owner_filter)?;
                tx.query_one(
                    &format!(
                        "UPDATE cp_caches
                         SET name = $2,
                             ecosystem = $3,
                             pool_id = $4,
                             owner = $5,
                             team_id = $6,
                             size_mib = $7,
                             hit_count = LEAST($8, hit_count + 1),
                             last_used_at = GREATEST(created_at, clock_timestamp())
                         WHERE id = $1
                         RETURNING {CACHE_COLUMNS}"
                    ),
                    &[
                        &req.id,
                        &req.name,
                        &req.ecosystem.as_str(),
                        &req.pool_id,
                        &owner,
                        &req.team_id,
                        &(req.size_mib as i64),
                        &(MAX as i64),
                    ],
                )?
            } else {
                if pool.status == PoolStatus::Draining {
                    return Err(Error::Conflict);
                }
                tx.query_one(
                    &format!(
                        "INSERT INTO cp_caches
                         (id, name, ecosystem, pool_id, owner, team_id, size_mib, hit_count, last_used_at, created_at)
                         VALUES ($1, $2, $3, $4, $5, $6, $7, 0, clock_timestamp(), clock_timestamp())
                         RETURNING {CACHE_COLUMNS}"
                    ),
                    &[
                        &req.id,
                        &req.name,
                        &req.ecosystem.as_str(),
                        &req.pool_id,
                        &owner,
                        &req.team_id,
                        &(req.size_mib as i64),
                    ],
                )?
            };
            let cache = decode_cache(&row)?;
            let detail = format!(
                "ecosystem={} size_mib={}",
                cache.ecosystem.as_str(),
                cache.size_mib
            );
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "cache",
                    resource_id: &cache.id,
                    action: "cache_upserted",
                    actor,
                    owner: Some(&cache.owner),
                    request_id,
                    detail: Some(&detail),
                },
            )?;
            Ok(cache)
        })
    }

    pub fn delete_cache(
        &self,
        id: &str,
        owner_filter: Option<&str>,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<CacheItem> {
        if !slug(id)
            || !owner_filter.is_none_or(label)
            || !label(actor)
            || !request_id.is_none_or(key)
        {
            return Err(Error::Invalid);
        }
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            let Some(existing_row) = tx.query_opt(
                &format!("SELECT {CACHE_COLUMNS} FROM cp_caches WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let existing = decode_cache(&existing_row)?;
            check_owner_access(&existing.owner, owner_filter)?;
            let deleted = tx.execute("DELETE FROM cp_caches WHERE id = $1", &[&id])?;
            if deleted != 1 {
                return Err(Error::Conflict);
            }
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "cache",
                    resource_id: &existing.id,
                    action: "cache_deleted",
                    actor,
                    owner: Some(&existing.owner),
                    request_id,
                    detail: None,
                },
            )?;
            Ok(existing)
        })
    }

    pub fn list_caches(&self, owner_filter: Option<&str>) -> Result<Vec<CacheItem>> {
        if !owner_filter.is_none_or(label) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| query_caches(tx, owner_filter))
    }

    pub fn get_cache(&self, id: &str, owner_filter: Option<&str>) -> Result<CacheItem> {
        if !slug(id) || !owner_filter.is_none_or(label) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let Some(row) = tx.query_opt(
                &format!("SELECT {CACHE_COLUMNS} FROM cp_caches WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let cache = decode_cache(&row)?;
            check_owner_access(&cache.owner, owner_filter)?;
            Ok(cache)
        })
    }

    pub fn record_orphan_disk(
        &self,
        req: &RecordOrphanDisk,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<OrphanDisk> {
        if !req.valid() || !label(actor) || !request_id.is_none_or(key) {
            return Err(Error::Invalid);
        }
        self.storage_tx(|tx| {
            check_request_unused(tx, request_id)?;
            if tx
                .query_opt(
                    "SELECT 1 FROM cp_storage_pools WHERE id = $1",
                    &[&req.pool_id],
                )?
                .is_none()
            {
                return Err(Error::Unknown);
            }
            if tx
                .query_opt(
                    "SELECT 1 FROM cp_orphan_disks WHERE id = $1 OR path = $2",
                    &[&req.id, &req.path],
                )?
                .is_some()
            {
                return Err(Error::Conflict);
            }
            let row = tx.query_one(
                &format!(
                    "INSERT INTO cp_orphan_disks
                     (id, host, pool_id, path, size_mib, reason, detected_at)
                     VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp())
                     RETURNING {ORPHAN_COLUMNS}"
                ),
                &[
                    &req.id,
                    &req.host,
                    &req.pool_id,
                    &req.path,
                    &(req.size_mib as i64),
                    &req.reason.as_str(),
                ],
            )?;
            let orphan = decode_orphan(&row)?;
            let detail = format!("host={} size_mib={}", orphan.host, orphan.size_mib);
            append_audit(
                tx,
                &AuditEntry {
                    resource_kind: "orphan",
                    resource_id: &orphan.id,
                    action: "orphan_recorded",
                    actor,
                    owner: None,
                    request_id,
                    detail: Some(&detail),
                },
            )?;
            Ok(orphan)
        })
    }

    pub fn list_orphan_disks(&self, include_reclaimed: bool) -> Result<Vec<OrphanDisk>> {
        self.1.snapshot(|tx| query_orphans(tx, include_reclaimed))
    }

    /// Reclaim an orphan disk idempotently with an audit trail. Refuses any
    /// invalid path or path mismatch. Re-reclaiming an already-reclaimed record
    /// returns the existing record without appending duplicate audit entries.
    pub fn reclaim_orphan_disk(
        &self,
        id: &str,
        req: &ReclaimOrphan,
        actor: &str,
        request_id: Option<&str>,
    ) -> Result<OrphanDisk> {
        if !slug(id) || !req.valid() || !label(actor) || !request_id.is_none_or(key) {
            return Err(Error::Invalid);
        }
        self.storage_tx(|tx| {
            let Some(existing_row) = tx.query_opt(
                &format!("SELECT {ORPHAN_COLUMNS} FROM cp_orphan_disks WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let raw_path: String = existing_row.try_get("path")?;
            if !orphan_disk_path(&raw_path) {
                return Err(Error::Invalid);
            }
            let existing = decode_orphan(&existing_row)?;
            match plan_orphan_reclaim(&existing, req)? {
                ReclaimDecision::AlreadyReclaimed => Ok(existing),
                ReclaimDecision::ReclaimNow => {
                    check_request_unused(tx, request_id)?;
                    let row = tx.query_one(
                        &format!(
                            "UPDATE cp_orphan_disks
                             SET reclaimed_at = GREATEST(detected_at, clock_timestamp()),
                                 reclaimed_by = $2
                             WHERE id = $1 AND reclaimed_at IS NULL
                             RETURNING {ORPHAN_COLUMNS}"
                        ),
                        &[&id, &actor],
                    )?;
                    let reclaimed = decode_orphan(&row)?;
                    let fallback_detail =
                        format!("host={} size_mib={}", reclaimed.host, reclaimed.size_mib);
                    let detail = req.note.as_deref().unwrap_or(&fallback_detail);
                    append_audit(
                        tx,
                        &AuditEntry {
                            resource_kind: "orphan",
                            resource_id: &reclaimed.id,
                            action: "orphan_reclaimed",
                            actor,
                            owner: None,
                            request_id,
                            detail: Some(detail),
                        },
                    )?;
                    Ok(reclaimed)
                }
            }
        })
    }
}

#[cfg(test)]
pub(super) fn test_storage_catalog(writer: &Writer) {
    let pool_req = UpsertStoragePool {
        id: "pool-nvme-1".into(),
        name: "Primary NVMe".into(),
        region: "us-east-1".into(),
        zone: "us-east-1a".into(),
        backend: StorageBackend::Zfs,
        total_gib: 100,
        used_gib: 10,
        reserved_gib: 10,
        status: PoolStatus::Healthy,
    };
    let k1 = "1".repeat(32);
    let pool = writer
        .upsert_storage_pool(&pool_req, "operator", Some(&k1))
        .unwrap();
    assert_eq!(pool.free_gib(), Some(80));
    assert_eq!(writer.list_storage_pools().unwrap().len(), 1);
    // Replaying request_id fails with Conflict.
    assert_eq!(
        writer.upsert_storage_pool(&pool_req, "operator", Some(&k1)),
        Err(Error::Conflict)
    );

    // Create volume for alice within quota (max_gib = 60) and pool capacity (free = 80).
    let vol_id = format!("vol-{}", "a1b2c3d4".repeat(2));
    let vol_req = CreateVolume {
        id: vol_id.clone(),
        name: "Alice Work".into(),
        pool_id: "pool-nvme-1".into(),
        owner: Some("alice".into()),
        team_id: Some("eng".into()),
        size_gib: 40,
    };
    let vol = writer
        .create_volume(&vol_req, "alice", 60, "alice", Some(&"2".repeat(32)))
        .unwrap();
    assert_eq!(vol.state, VolumeState::Available);

    // Second volume exceeding alice's 60 GiB quota is rejected with Full.
    let over_quota = CreateVolume {
        id: "alice-extra".into(),
        name: "Too Big".into(),
        pool_id: "pool-nvme-1".into(),
        owner: Some("alice".into()),
        team_id: None,
        size_gib: 25,
    };
    assert_eq!(
        writer.create_volume(&over_quota, "alice", 60, "alice", Some(&"3".repeat(32))),
        Err(Error::Full)
    );

    // Bob exceeding pool free capacity (only 40 GiB left) is rejected with Full.
    let over_pool = CreateVolume {
        id: "bob-huge".into(),
        name: "Huge".into(),
        pool_id: "pool-nvme-1".into(),
        owner: Some("bob".into()),
        team_id: None,
        size_gib: 45,
    };
    assert_eq!(
        writer.create_volume(&over_pool, "bob", 100, "bob", Some(&"4".repeat(32))),
        Err(Error::Full)
    );

    // Cross-tenant read and delete return Denied.
    assert_eq!(writer.get_volume(&vol_id, Some("bob")), Err(Error::Denied));
    assert_eq!(
        writer.delete_volume(&vol_id, Some("bob"), "bob", Some(&"5".repeat(32))),
        Err(Error::Denied)
    );

    // Attach volume -> deleting attached volume is refused with Conflict.
    let cid = format!("c-{}", "f".repeat(32));
    let attached = writer
        .attach_volume(
            &vol_id,
            &cid,
            Some("/mnt/work"),
            Some("alice"),
            "alice",
            Some(&"6".repeat(32)),
        )
        .unwrap();
    assert_eq!(attached.state, VolumeState::Attached);
    assert_eq!(
        writer.delete_volume(&vol_id, Some("alice"), "alice", Some(&"7".repeat(32))),
        Err(Error::Conflict)
    );

    // Snapshot creation & cross-tenant protection.
    let snap_req = CreateSnapshot {
        id: "snap-alice-1".into(),
        name: "Checkpoint 1".into(),
        source_volume_id: Some(vol_id.clone()),
        source_cell_id: Some(cid.clone()),
        pool_id: "pool-nvme-1".into(),
        owner: Some("alice".into()),
        team_id: Some("eng".into()),
        size_gib: 15,
        sha256: Some("a".repeat(64)),
        state: None,
    };
    assert_eq!(
        writer.create_snapshot(
            &CreateSnapshot {
                owner: Some("bob".into()),
                ..snap_req.clone()
            },
            "bob",
            Some("bob"),
            "bob",
            Some(&"8".repeat(32)),
        ),
        Err(Error::Denied)
    );
    let snap = writer
        .create_snapshot(
            &snap_req,
            "alice",
            Some("alice"),
            "alice",
            Some(&"9".repeat(32)),
        )
        .unwrap();
    assert_eq!(snap.state, SnapshotState::Ready);
    assert_eq!(writer.list_snapshots(Some("alice")).unwrap().len(), 1);
    assert!(writer.list_snapshots(Some("bob")).unwrap().is_empty());

    // Cache upsert increments hit_count on update; cross-tenant overwrite denied.
    let cache_req = CreateCache {
        id: "cargo-alice".into(),
        name: "Cargo Cache".into(),
        ecosystem: CacheEcosystem::Cargo,
        pool_id: "pool-nvme-1".into(),
        owner: Some("alice".into()),
        team_id: None,
        size_mib: 1024,
    };
    let c1 = writer
        .upsert_cache(
            &cache_req,
            "alice",
            Some("alice"),
            "alice",
            Some(&"a".repeat(32)),
        )
        .unwrap();
    assert_eq!(c1.hit_count, 0);
    let c2 = writer
        .upsert_cache(
            &cache_req,
            "alice",
            Some("alice"),
            "alice",
            Some(&"b".repeat(32)),
        )
        .unwrap();
    assert_eq!(c2.hit_count, 1);
    assert_eq!(
        writer.upsert_cache(
            &CreateCache {
                owner: Some("bob".into()),
                ..cache_req.clone()
            },
            "bob",
            Some("bob"),
            "bob",
            Some(&"c".repeat(32)),
        ),
        Err(Error::Denied)
    );

    // Orphan disk recording rejects invalid paths, accepts valid paths, and reclaims idempotently.
    let bad_orphan = RecordOrphanDisk {
        id: "orphan-bad".into(),
        host: "coder-01".into(),
        pool_id: "pool-nvme-1".into(),
        path: "/var/lib/cells/../etc/passwd".into(),
        size_mib: 512,
        reason: OrphanReason::Unreferenced,
    };
    assert_eq!(
        writer.record_orphan_disk(&bad_orphan, "operator", Some(&"d".repeat(32))),
        Err(Error::Invalid)
    );
    let orphan_req = RecordOrphanDisk {
        id: "orphan-01".into(),
        host: "coder-01".into(),
        pool_id: "pool-nvme-1".into(),
        path: "/var/lib/cells/orphans/stale-01.raw".into(),
        size_mib: 2048,
        reason: OrphanReason::IncompleteDelete,
    };
    let orphan = writer
        .record_orphan_disk(&orphan_req, "operator", Some(&"e".repeat(32)))
        .unwrap();
    assert!(orphan.reclaimed_at.is_none());
    assert_eq!(writer.list_orphan_disks(false).unwrap().len(), 1);

    // Summary before reclamation: admin sees orphan, member does not.
    let admin_summary = writer.list_storage_summary(None).unwrap();
    assert_eq!(admin_summary.volume_count, 1);
    assert_eq!(admin_summary.orphan_count, 1);
    assert_eq!(admin_summary.reclaimable_orphan_mib, 2048);
    let alice_summary = writer.list_storage_summary(Some("alice")).unwrap();
    assert_eq!(alice_summary.volume_count, 1);
    assert_eq!(alice_summary.orphan_count, 0);
    assert_eq!(alice_summary.reclaimable_orphan_mib, 0);

    let reclaim_req = ReclaimOrphan {
        note: Some("reclaimed stale image".into()),
        expected_path: Some("/var/lib/cells/orphans/stale-01.raw".into()),
    };
    let reclaimed_1 = writer
        .reclaim_orphan_disk("orphan-01", &reclaim_req, "operator", Some(&"f".repeat(32)))
        .unwrap();
    assert!(reclaimed_1.reclaimed_at.is_some());
    assert_eq!(reclaimed_1.reclaimed_by.as_deref(), Some("operator"));
    // Idempotent second reclaim returns identical record without error or duplicate audit row.
    let reclaimed_2 = writer
        .reclaim_orphan_disk("orphan-01", &reclaim_req, "operator", Some(&"0".repeat(32)))
        .unwrap();
    assert_eq!(reclaimed_1, reclaimed_2);
    assert!(writer.list_orphan_disks(false).unwrap().is_empty());
    assert_eq!(writer.list_orphan_disks(true).unwrap().len(), 1);

    // Detach -> delete volume restores pool reserved_gib.
    writer
        .detach_volume(&vol_id, Some("alice"), "alice", Some(&"a1".repeat(16)))
        .unwrap();
    writer
        .delete_volume(&vol_id, Some("alice"), "alice", Some(&"a2".repeat(16)))
        .unwrap();
    let pools_after = writer.list_storage_pools().unwrap();
    assert_eq!(pools_after[0].reserved_gib, 10);

    // Clean up snapshot & cache.
    writer
        .delete_snapshot(
            "snap-alice-1",
            Some("alice"),
            "alice",
            Some(&"a3".repeat(16)),
        )
        .unwrap();
    writer
        .delete_cache(
            "cargo-alice",
            Some("alice"),
            "alice",
            Some(&"a4".repeat(16)),
        )
        .unwrap();
    assert!(writer.list_volumes(Some("alice")).unwrap().is_empty());
    assert!(writer.list_snapshots(Some("alice")).unwrap().is_empty());
    assert!(writer.list_caches(Some("alice")).unwrap().is_empty());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_state_transitions_enforce_attach_detach_and_delete_safety() {
        assert_eq!(
            permit_volume_op(VolumeState::Available, VolumeOp::Attach),
            Ok(())
        );
        assert_eq!(
            permit_volume_op(VolumeState::Attached, VolumeOp::Attach),
            Err(Error::Conflict)
        );
        assert_eq!(
            permit_volume_op(VolumeState::Quarantined, VolumeOp::Attach),
            Err(Error::Conflict)
        );
        assert_eq!(
            permit_volume_op(VolumeState::Attached, VolumeOp::Detach),
            Ok(())
        );
        assert_eq!(
            permit_volume_op(VolumeState::Available, VolumeOp::Detach),
            Err(Error::Conflict)
        );
        // Attached volumes must never be deleted.
        assert_eq!(
            permit_volume_op(VolumeState::Attached, VolumeOp::Delete),
            Err(Error::Conflict)
        );
        assert_eq!(
            permit_volume_op(VolumeState::Available, VolumeOp::Delete),
            Ok(())
        );
        assert_eq!(
            permit_volume_op(VolumeState::Quarantined, VolumeOp::Delete),
            Ok(())
        );
    }

    #[test]
    fn owner_access_enforces_tenant_isolation() {
        assert_eq!(check_owner_access("alice", None), Ok(()));
        assert_eq!(check_owner_access("alice", Some("alice")), Ok(()));
        assert_eq!(check_owner_access("alice", Some("bob")), Err(Error::Denied));
    }

    #[test]
    fn orphan_reclaim_plan_rejects_bad_paths_and_is_idempotent() {
        let mut orphan = OrphanDisk {
            id: "orphan-1".into(),
            host: "coder-01".into(),
            pool_id: "pool-a".into(),
            path: "/var/lib/cells/orphans/disk-1.raw".into(),
            size_mib: 512,
            reason: OrphanReason::Unreferenced,
            detected_at: 1000,
            reclaimed_at: None,
            reclaimed_by: None,
        };
        assert_eq!(
            plan_orphan_reclaim(&orphan, &ReclaimOrphan::default()),
            Ok(ReclaimDecision::ReclaimNow)
        );

        // Path mismatch refused
        assert_eq!(
            plan_orphan_reclaim(
                &orphan,
                &ReclaimOrphan {
                    note: None,
                    expected_path: Some("/srv/cells/orphans/other.raw".into()),
                }
            ),
            Err(Error::Invalid)
        );

        // Already reclaimed -> idempotent
        orphan.reclaimed_at = Some(1005);
        orphan.reclaimed_by = Some("operator".into());
        assert_eq!(
            plan_orphan_reclaim(&orphan, &ReclaimOrphan::default()),
            Ok(ReclaimDecision::AlreadyReclaimed)
        );

        // Invalid path always refused even if somehow constructed
        orphan.path = "/var/lib/cells/../etc/passwd".into();
        assert_eq!(
            plan_orphan_reclaim(&orphan, &ReclaimOrphan::default()),
            Err(Error::Invalid)
        );
    }
}
