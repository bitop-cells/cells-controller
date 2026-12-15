//! Durable live GPU / iGPU inventory store, 1:1 exclusive host device locking,
//! and deterministic placement evaluation via `cells_core::gpu::evaluate_placement` (RC90).
//!
//! All mutating operations serialize under advisory lock `438496305003` and
//! record append-only audit rows in `cp_gpu_audit` with `request_id` uniqueness.

use super::{Writer, tasks::Error};
use cells_core::{
    Isolation, Resources,
    compute::label,
    gpu::{
        AcceleratorKind, AcceleratorVendor, DeviceInventory, GpuCellSpec, GpuHost, GpuPlan,
        MAX_LEASE_SECONDS, PoolPolicy, ProviderCapability, ProviderClass, evaluate_placement,
    },
};
use postgres::{IsolationLevel, Row};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Error>;

pub(crate) const ADVISORY_LOCK_KEY: i64 = 438_496_305_003;
const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;
const MAX_DEVICES_PER_HOST: usize = 64;
const MAX_DEVICE_INDEX: u32 = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuVendor {
    Nvidia,
    Intel,
    Amd,
}

impl GpuVendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nvidia => "nvidia",
            Self::Intel => "intel",
            Self::Amd => "amd",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "nvidia" => Some(Self::Nvidia),
            "intel" => Some(Self::Intel),
            "amd" => Some(Self::Amd),
            _ => None,
        }
    }

    pub fn to_core(self) -> AcceleratorVendor {
        match self {
            Self::Nvidia => AcceleratorVendor::Nvidia,
            Self::Intel => AcceleratorVendor::Intel,
            Self::Amd => AcceleratorVendor::Amd,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuKind {
    DiscreteGpu,
    IgpuRender,
}

impl GpuKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DiscreteGpu => "discrete_gpu",
            Self::IgpuRender => "igpu_render",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "discrete_gpu" => Some(Self::DiscreteGpu),
            "igpu_render" => Some(Self::IgpuRender),
            _ => None,
        }
    }
}

fn default_exclusive() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveredHostGpu {
    pub device_id: String,
    pub vendor: GpuVendor,
    pub kind: GpuKind,
    pub model: String,
    #[serde(default)]
    pub vram_mib: Option<u32>,
    pub device_paths: Vec<String>,
    #[serde(default = "default_exclusive")]
    pub exclusive: bool,
    #[serde(default)]
    pub claimed_by_cell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci_bus_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_memory: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostGpuRecord {
    pub host: String,
    pub device_id: String,
    pub vendor: GpuVendor,
    pub kind: GpuKind,
    pub model: String,
    pub vram_mib: Option<u32>,
    pub device_paths: Vec<String>,
    pub exclusive: bool,
    pub claimed_by_cell: Option<String>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncHostGpusResult {
    pub host: String,
    pub synced: usize,
    pub pruned: usize,
    pub devices: Vec<HostGpuRecord>,
}

pub fn valid_host_label(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 64
        && !host.starts_with('-')
        && !host.ends_with('-')
        && !host.starts_with('_')
        && !host.ends_with('_')
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub fn valid_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

pub fn valid_cell_id(id: &str) -> bool {
    id.strip_prefix("c-").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub fn valid_request_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn valid_model_name(model: &str) -> bool {
    let trimmed = model.trim();
    !trimmed.is_empty() && model.len() <= 128 && !model.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub fn valid_device_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 64
        || path.contains("..")
        || path.contains("//")
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    if matches!(
        path,
        "/dev/nvidiactl" | "/dev/nvidia-uvm" | "/dev/nvidia-uvm-tools" | "/dev/nvidia-modeset"
    ) {
        return true;
    }
    if let Some(num) = path.strip_prefix("/dev/nvidia") {
        if num.is_empty()
            || num.len() > 3
            || !num.bytes().all(|b| b.is_ascii_digit())
            || (num.len() > 1 && num.starts_with('0'))
        {
            return false;
        }
        return num.parse::<u32>().is_ok_and(|n| n <= MAX_DEVICE_INDEX);
    }
    if let Some(num) = path.strip_prefix("/dev/dri/renderD") {
        if !(3..=4).contains(&num.len())
            || !num.bytes().all(|b| b.is_ascii_digit())
            || num.starts_with('0')
        {
            return false;
        }
        return num.parse::<u32>().is_ok_and(|n| (128..=9999).contains(&n));
    }
    false
}

pub fn validate_discovered_device(dev: &DiscoveredHostGpu) -> bool {
    if !valid_device_id(&dev.device_id) || !valid_model_name(&dev.model) {
        return false;
    }
    if dev.vram_mib == Some(0) {
        return false;
    }
    if dev.kind == GpuKind::DiscreteGpu && !dev.exclusive {
        return false;
    }
    if dev.device_paths.is_empty() || dev.device_paths.len() > 16 {
        return false;
    }
    let mut seen = BTreeSet::new();
    for path in &dev.device_paths {
        if !valid_device_path(path) || !seen.insert(path.as_str()) {
            return false;
        }
    }
    if let Some(cell) = &dev.claimed_by_cell
        && !valid_cell_id(cell)
    {
        return false;
    }
    true
}

/// Derive a canonical `cells_core::compute::label`-compliant accelerator profile
/// slug from `(vendor, model)`.
pub fn canonical_profile(vendor: GpuVendor, model: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in model.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    let prefix = vendor.as_str();
    let mut out = if slug.is_empty() {
        format!("{prefix}-gpu")
    } else if slug.starts_with(|c: char| c.is_ascii_lowercase()) {
        slug
    } else {
        format!("{prefix}-{slug}")
    };
    if out.len() > 32 {
        out.truncate(32);
        while out.ends_with('-') {
            out.pop();
        }
    }
    if label(&out) {
        out
    } else {
        format!("{prefix}-gpu")
    }
}

fn now_secs() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
        .filter(|&s| s <= MAX_SAFE_INT)
        .ok_or(Error::Unavailable)
}

fn decode_row(row: &Row) -> Result<HostGpuRecord> {
    let vendor = GpuVendor::parse(row.try_get("vendor")?).ok_or(Error::Unavailable)?;
    let kind = GpuKind::parse(row.try_get("kind")?).ok_or(Error::Unavailable)?;
    let vram_raw: Option<i64> = row.try_get("vram_mib")?;
    let vram_mib = match vram_raw {
        None => None,
        Some(v) => Some(
            u32::try_from(v)
                .ok()
                .filter(|&n| n > 0)
                .ok_or(Error::Unavailable)?,
        ),
    };
    let paths_raw: String = row.try_get("device_paths_json")?;
    let device_paths: Vec<String> =
        serde_json::from_str(&paths_raw).map_err(|_| Error::Unavailable)?;
    let updated_raw: i64 = row.try_get("updated_at")?;
    let updated_at = u64::try_from(updated_raw)
        .ok()
        .filter(|&n| n <= MAX_SAFE_INT)
        .ok_or(Error::Unavailable)?;
    Ok(HostGpuRecord {
        host: row.try_get("host")?,
        device_id: row.try_get("device_id")?,
        vendor,
        kind,
        model: row.try_get("model")?,
        vram_mib,
        device_paths,
        exclusive: row.try_get("exclusive")?,
        claimed_by_cell: row.try_get("claimed_by_cell")?,
        updated_at,
    })
}

const GPU_COLUMNS: &str = "
    host, device_id, vendor, kind, model, vram_mib, device_paths_json,
    exclusive, claimed_by_cell, updated_at
";

fn default_gpu_providers() -> Vec<ProviderCapability> {
    vec![
        ProviderCapability {
            provider_id: "gpu-passthrough".into(),
            class: ProviderClass::GpuPassthrough,
            version: "1.0.0".into(),
            supported_isolation: vec![Isolation::Microvm],
            verified: true,
            supports_devices: true,
            overhead: Resources {
                vcpu: 1,
                memory_mib: 512,
                scratch_gib: 2,
            },
            cost_units_per_hour: 200,
            device_cost_units_per_hour: 1500,
            max_lease_seconds: MAX_LEASE_SECONDS,
        },
        ProviderCapability {
            provider_id: "containerd-gpu-oci".into(),
            class: ProviderClass::OciContainer,
            version: "1.0.0".into(),
            supported_isolation: vec![Isolation::Container],
            verified: true,
            supports_devices: true,
            overhead: Resources {
                vcpu: 0,
                memory_mib: 64,
                scratch_gib: 0,
            },
            cost_units_per_hour: 50,
            device_cost_units_per_hour: 1000,
            max_lease_seconds: MAX_LEASE_SECONDS,
        },
    ]
}

/// Build deterministic `cells_core::gpu::GpuHost` snapshots from `cp_host_gpus` records.
pub fn build_gpu_hosts(records: &[HostGpuRecord]) -> Vec<GpuHost> {
    let mut by_host: BTreeMap<&str, Vec<&HostGpuRecord>> = BTreeMap::new();
    for rec in records {
        if label(&rec.host) {
            by_host.entry(rec.host.as_str()).or_default().push(rec);
        }
    }

    let mut hosts = Vec::with_capacity(by_host.len());
    for (host_id, host_recs) in by_host {
        // Aggregate discrete 1:1 units per canonical AcceleratorKind on this host.
        let mut by_kind: BTreeMap<AcceleratorKind, (u32, u32)> = BTreeMap::new();
        let mut has_discrete = false;
        for rec in host_recs {
            if rec.kind == GpuKind::DiscreteGpu {
                has_discrete = true;
            }
            let kind = AcceleratorKind {
                vendor: rec.vendor.to_core(),
                profile: canonical_profile(rec.vendor, &rec.model),
                vram_mib: rec.vram_mib.unwrap_or(1).max(1),
            };
            let entry = by_kind.entry(kind).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            if rec.claimed_by_cell.is_some() {
                entry.1 = entry.1.saturating_add(1);
            }
        }

        let devices = by_kind
            .into_iter()
            .map(|(kind, (total_units, allocated_units))| DeviceInventory {
                kind,
                total_units,
                allocated_units,
                driver_version: None,
                verified: true,
                passthrough_ready: true,
            })
            .collect();

        hosts.push(GpuHost {
            id: host_id.to_owned(),
            accepting: true,
            available: Resources {
                vcpu: 64,
                memory_mib: 131_072,
                scratch_gib: 1024,
            },
            gpu_pool_reserved: has_discrete,
            providers: default_gpu_providers(),
            devices,
        });
    }
    hosts
}

/// Pure fleet placement evaluation over `HostGpuRecord` rows using `cells_core::gpu::evaluate_placement`.
pub fn evaluate_gpu_fleet(
    records: &[HostGpuRecord],
    spec: &GpuCellSpec,
    pool_policy: &PoolPolicy,
) -> std::result::Result<GpuPlan, cells_core::gpu::Invalid> {
    let mut effective_spec = spec.clone();
    effective_spec.policy = pool_policy.clone();
    let hosts = build_gpu_hosts(records);
    evaluate_placement(&effective_spec, &hosts)
}

impl Writer {
    /// Upsert discovered GPUs for `host` while preserving active claims on
    /// devices still present and pruning claims for disappeared devices.
    pub fn sync_host_gpus(
        &self,
        host: &str,
        devices: &[DiscoveredHostGpu],
    ) -> Result<SyncHostGpusResult> {
        if !valid_host_label(host) || devices.len() > MAX_DEVICES_PER_HOST {
            return Err(Error::Invalid);
        }
        let mut seen_ids = BTreeSet::new();
        for dev in devices {
            if !validate_discovered_device(dev) || !seen_ids.insert(dev.device_id.as_str()) {
                return Err(Error::Invalid);
            }
        }
        let ts = i64::try_from(now_secs()?).map_err(|_| Error::Unavailable)?;

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let existing_rows = tx.query(
            "SELECT device_id, claimed_by_cell FROM cp_host_gpus WHERE host = $1",
            &[&host],
        )?;
        let mut existing_claims: BTreeMap<String, Option<String>> = BTreeMap::new();
        for row in existing_rows {
            let dev_id: String = row.try_get("device_id")?;
            let claimed: Option<String> = row.try_get("claimed_by_cell")?;
            existing_claims.insert(dev_id, claimed);
        }

        // Prune devices (and any claims on them) that disappeared from this host.
        let mut pruned = 0usize;
        for old_id in existing_claims.keys() {
            if !seen_ids.contains(old_id.as_str()) {
                let n = tx.execute(
                    "DELETE FROM cp_host_gpus WHERE host = $1 AND device_id = $2",
                    &[&host, old_id],
                )?;
                pruned += usize::try_from(n).unwrap_or(0);
            }
        }

        let mut saved = Vec::with_capacity(devices.len());
        for dev in devices {
            let paths_json =
                serde_json::to_string(&dev.device_paths).map_err(|_| Error::Invalid)?;
            let vram_i64 = dev.vram_mib.map(i64::from);
            // Preserve controller-recorded active claim; if none in DB, adopt host-reported claim.
            let claimed_by_cell = existing_claims
                .get(&dev.device_id)
                .and_then(|c| c.clone())
                .or_else(|| dev.claimed_by_cell.clone());
            let row = tx.query_one(
                &format!(
                    "INSERT INTO cp_host_gpus
                     (host, device_id, vendor, kind, model, vram_mib, device_paths_json,
                      exclusive, claimed_by_cell, updated_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                     ON CONFLICT (host, device_id) DO UPDATE SET
                        vendor = EXCLUDED.vendor,
                        kind = EXCLUDED.kind,
                        model = EXCLUDED.model,
                        vram_mib = EXCLUDED.vram_mib,
                        device_paths_json = EXCLUDED.device_paths_json,
                        exclusive = EXCLUDED.exclusive,
                        claimed_by_cell = COALESCE(cp_host_gpus.claimed_by_cell, EXCLUDED.claimed_by_cell),
                        updated_at = EXCLUDED.updated_at
                     RETURNING {GPU_COLUMNS}"
                ),
                &[
                    &host,
                    &dev.device_id,
                    &dev.vendor.as_str(),
                    &dev.kind.as_str(),
                    &dev.model,
                    &vram_i64,
                    &paths_json,
                    &dev.exclusive,
                    &claimed_by_cell,
                    &ts,
                ],
            )?;
            saved.push(decode_row(&row)?);
        }

        tx.commit()?;
        saved.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        Ok(SyncHostGpusResult {
            host: host.to_owned(),
            synced: saved.len(),
            pruned,
            devices: saved,
        })
    }

    /// List GPU inventory & active claims across the fleet or for a single host.
    pub fn list_host_gpus(&self, host_filter: Option<&str>) -> Result<Vec<HostGpuRecord>> {
        if let Some(host) = host_filter
            && !valid_host_label(host)
        {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let rows = match host_filter {
            Some(host) => db.query(
                &format!(
                    "SELECT {GPU_COLUMNS} FROM cp_host_gpus
                     WHERE host = $1
                     ORDER BY host ASC, device_id ASC"
                ),
                &[&host],
            )?,
            None => db.query(
                &format!(
                    "SELECT {GPU_COLUMNS} FROM cp_host_gpus
                     ORDER BY host ASC, device_id ASC"
                ),
                &[],
            )?,
        };
        rows.iter().map(decode_row).collect()
    }

    /// Claim a host GPU for `cell_id` with strict 1:1 exclusive locking and
    /// append-only `cp_gpu_audit` logging (`request_id` uniqueness).
    pub fn claim_host_gpu(
        &self,
        host: &str,
        device_id: &str,
        cell_id: &str,
        request_id: &str,
    ) -> Result<HostGpuRecord> {
        if !valid_host_label(host)
            || !valid_device_id(device_id)
            || !valid_cell_id(cell_id)
            || !valid_request_id(request_id)
        {
            return Err(Error::Invalid);
        }
        let ts = i64::try_from(now_secs()?).map_err(|_| Error::Unavailable)?;

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        // Enforce request_id uniqueness / idempotency on cp_gpu_audit.
        if let Some(audit) = tx.query_opt(
            "SELECT action, host, device_id, cell_id FROM cp_gpu_audit WHERE request_id = $1",
            &[&request_id],
        )? {
            let prev_action: String = audit.try_get("action")?;
            let prev_host: Option<String> = audit.try_get("host")?;
            let prev_dev: Option<String> = audit.try_get("device_id")?;
            let prev_cell: Option<String> = audit.try_get("cell_id")?;
            if prev_action == "claim"
                && prev_host.as_deref() == Some(host)
                && prev_dev.as_deref() == Some(device_id)
                && prev_cell.as_deref() == Some(cell_id)
            {
                let row = tx
                    .query_opt(
                        &format!(
                            "SELECT {GPU_COLUMNS} FROM cp_host_gpus
                             WHERE host = $1 AND device_id = $2"
                        ),
                        &[&host, &device_id],
                    )?
                    .ok_or(Error::Unknown)?;
                let rec = decode_row(&row)?;
                if rec.claimed_by_cell.as_deref() == Some(cell_id) {
                    tx.commit()?;
                    return Ok(rec);
                }
            }
            return Err(Error::Conflict);
        }

        let current_row = tx
            .query_opt(
                &format!(
                    "SELECT {GPU_COLUMNS} FROM cp_host_gpus
                     WHERE host = $1 AND device_id = $2"
                ),
                &[&host, &device_id],
            )?
            .ok_or(Error::Unknown)?;
        let current = decode_row(&current_row)?;

        if let Some(existing_owner) = &current.claimed_by_cell
            && existing_owner != cell_id
        {
            return Err(Error::Conflict);
        }

        let updated_row = tx.query_one(
            &format!(
                "UPDATE cp_host_gpus
                 SET claimed_by_cell = $3, updated_at = $4
                 WHERE host = $1 AND device_id = $2
                   AND (claimed_by_cell IS NULL OR claimed_by_cell = $3)
                 RETURNING {GPU_COLUMNS}"
            ),
            &[&host, &device_id, &cell_id, &ts],
        )?;
        let record = decode_row(&updated_row)?;

        let detail = json!({
            "vendor": record.vendor.as_str(),
            "kind": record.kind.as_str(),
            "model": record.model,
        })
        .to_string();
        tx.execute(
            "INSERT INTO cp_gpu_audit
             (request_id, action, host, device_id, cell_id, actor, detail_json)
             VALUES ($1, 'claim', $2, $3, $4, 'controller', $5)",
            &[&request_id, &host, &device_id, &cell_id, &detail],
        )?;

        tx.commit()?;
        Ok(record)
    }

    /// Reclaim all GPU claims held by `cell_id` and record an append-only audit entry.
    pub fn release_host_gpus(&self, cell_id: &str, request_id: &str) -> Result<Vec<HostGpuRecord>> {
        if !valid_cell_id(cell_id) || !valid_request_id(request_id) {
            return Err(Error::Invalid);
        }
        let ts = i64::try_from(now_secs()?).map_err(|_| Error::Unavailable)?;

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        if let Some(audit) = tx.query_opt(
            "SELECT action, cell_id FROM cp_gpu_audit WHERE request_id = $1",
            &[&request_id],
        )? {
            let prev_action: String = audit.try_get("action")?;
            let prev_cell: Option<String> = audit.try_get("cell_id")?;
            if prev_action == "release" && prev_cell.as_deref() == Some(cell_id) {
                tx.commit()?;
                return Ok(Vec::new());
            }
            return Err(Error::Conflict);
        }

        let rows = tx.query(
            &format!(
                "UPDATE cp_host_gpus
                 SET claimed_by_cell = NULL, updated_at = $2
                 WHERE claimed_by_cell = $1
                 RETURNING {GPU_COLUMNS}"
            ),
            &[&cell_id, &ts],
        )?;
        let mut released: Vec<HostGpuRecord> =
            rows.iter().map(decode_row).collect::<Result<_>>()?;
        released.sort_by(|a, b| {
            a.host
                .cmp(&b.host)
                .then_with(|| a.device_id.cmp(&b.device_id))
        });

        let released_refs: Vec<serde_json::Value> = released
            .iter()
            .map(|r| json!({"host": r.host, "device_id": r.device_id}))
            .collect();
        let detail = json!({
            "released_count": released.len(),
            "devices": released_refs,
        })
        .to_string();
        let audit_host = if released.len() == 1 {
            Some(released[0].host.as_str())
        } else {
            None
        };
        let audit_dev = if released.len() == 1 {
            Some(released[0].device_id.as_str())
        } else {
            None
        };
        tx.execute(
            "INSERT INTO cp_gpu_audit
             (request_id, action, host, device_id, cell_id, actor, detail_json)
             VALUES ($1, 'release', $2, $3, $4, 'controller', $5)",
            &[&request_id, &audit_host, &audit_dev, &cell_id, &detail],
        )?;

        tx.commit()?;
        Ok(released)
    }

    /// Load live `cp_host_gpus`, build `GpuHost` snapshots, and run deterministic
    /// `cells_core::gpu::evaluate_placement`.
    pub fn plan_gpu_placement(
        &self,
        spec: &GpuCellSpec,
        pool_policy: &PoolPolicy,
    ) -> Result<GpuPlan> {
        let records = self.list_host_gpus(None)?;
        evaluate_gpu_fleet(&records, spec, pool_policy).map_err(|_| Error::Invalid)
    }
}

#[cfg(test)]
pub(super) fn test_gpu(writer: &Writer) {
    use cells_core::gpu::{DeviceRequirement, RejectionReason};

    let spark_dev = DiscoveredHostGpu {
        device_id: "GPU-gb10-spark-0001".into(),
        vendor: GpuVendor::Nvidia,
        kind: GpuKind::DiscreteGpu,
        model: "NVIDIA GB10".into(),
        vram_mib: Some(124_607),
        device_paths: vec![
            "/dev/nvidia0".into(),
            "/dev/nvidiactl".into(),
            "/dev/nvidia-uvm".into(),
        ],
        exclusive: true,
        claimed_by_cell: None,
        pci_bus_id: Some("0000000F:01:00.0".into()),
        driver_version: Some("580.65.06".into()),
        unified_memory: Some(true),
    };
    let igpu_dev = DiscoveredHostGpu {
        device_id: "renderD128".into(),
        vendor: GpuVendor::Intel,
        kind: GpuKind::IgpuRender,
        model: "Intel iGPU (0x46a6)".into(),
        vram_mib: None,
        device_paths: vec!["/dev/dri/renderD128".into()],
        exclusive: false,
        claimed_by_cell: None,
        pci_bus_id: None,
        driver_version: None,
        unified_memory: Some(true),
    };

    // Sync initial fleet inventory across bitop-spark and intel-node.
    let synced_spark = writer
        .sync_host_gpus("bitop-spark", std::slice::from_ref(&spark_dev))
        .unwrap();
    assert_eq!(synced_spark.synced, 1);
    assert_eq!(synced_spark.pruned, 0);

    let synced_intel = writer
        .sync_host_gpus("intel-node", std::slice::from_ref(&igpu_dev))
        .unwrap();
    assert_eq!(synced_intel.synced, 1);

    let all = writer.list_host_gpus(None).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(writer.list_host_gpus(Some("bitop-spark")).unwrap().len(), 1);

    // Plan placement for ARM64 DGX Spark NVIDIA GB10 workload.
    let spec = GpuCellSpec {
        name: "spark-infer".into(),
        isolation: Isolation::Container,
        resources: Resources {
            vcpu: 4,
            memory_mib: 8192,
            scratch_gib: 20,
        },
        lease_seconds: 3600,
        device: Some(DeviceRequirement {
            vendor: AcceleratorVendor::Nvidia,
            profile: Some("nvidia-gb10".into()),
            count: 1,
            min_vram_mib: 65_536,
            min_driver_version: None,
            exclusive: true,
        }),
        required_provider_class: Some(ProviderClass::OciContainer),
        min_provider_version: None,
        policy: PoolPolicy::default(),
    };
    let oci_policy = PoolPolicy {
        allow_cpu_on_gpu_pool: false,
        allow_remote_provider: false,
        allowed_classes: vec![ProviderClass::OciContainer],
    };
    let plan = writer.plan_gpu_placement(&spec, &oci_policy).unwrap();
    let selected = plan.selected.expect("bitop-spark GB10 should be selected");
    assert_eq!(selected.host, "bitop-spark");
    assert_eq!(selected.reserved_devices, 1);
    assert_eq!(
        selected.accelerator.as_ref().map(|a| a.profile.as_str()),
        Some("nvidia-gb10")
    );

    // Claim GB10 exclusively for cell_a.
    let cell_a = format!("c-{}", "a".repeat(32));
    let cell_b = format!("c-{}", "b".repeat(32));
    let req1 = "1".repeat(32);
    let req2 = "2".repeat(32);
    let req3 = "3".repeat(32);
    let req_rel = "4".repeat(32);

    let claimed = writer
        .claim_host_gpu("bitop-spark", "GPU-gb10-spark-0001", &cell_a, &req1)
        .unwrap();
    assert_eq!(claimed.claimed_by_cell.as_deref(), Some(cell_a.as_str()));

    // Idempotent replay with same request_id succeeds.
    let replay = writer
        .claim_host_gpu("bitop-spark", "GPU-gb10-spark-0001", &cell_a, &req1)
        .unwrap();
    assert_eq!(replay.claimed_by_cell.as_deref(), Some(cell_a.as_str()));

    // Another Cell attempting to claim the same discrete GPU fails with Conflict.
    assert_eq!(
        writer
            .claim_host_gpu("bitop-spark", "GPU-gb10-spark-0001", &cell_b, &req2)
            .unwrap_err(),
        Error::Conflict
    );

    // Reusing req1 for a different cell also conflicts on cp_gpu_audit.request_id uniqueness.
    assert_eq!(
        writer
            .claim_host_gpu("bitop-spark", "GPU-gb10-spark-0001", &cell_b, &req1)
            .unwrap_err(),
        Error::Conflict
    );

    // Syncing bitop-spark again preserves the active claim on GB10.
    let resync = writer
        .sync_host_gpus("bitop-spark", std::slice::from_ref(&spark_dev))
        .unwrap();
    assert_eq!(
        resync.devices[0].claimed_by_cell.as_deref(),
        Some(cell_a.as_str())
    );

    // Placement now rejects bitop-spark with InsufficientDeviceUnits (no oversubscription).
    let full_plan = writer.plan_gpu_placement(&spec, &oci_policy).unwrap();
    assert!(full_plan.selected.is_none());
    let spark_eval = full_plan
        .evaluations
        .iter()
        .find(|e| e.host == "bitop-spark")
        .unwrap();
    assert!(
        spark_eval
            .reasons
            .contains(&RejectionReason::InsufficientDeviceUnits)
    );

    // Release reclaims GB10 and placement admits bitop-spark again.
    let released = writer.release_host_gpus(&cell_a, &req_rel).unwrap();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].claimed_by_cell, None);

    let replan = writer.plan_gpu_placement(&spec, &oci_policy).unwrap();
    assert_eq!(replan.selected.unwrap().host, "bitop-spark");

    // Claim again then prune disappeared device on empty sync.
    writer
        .claim_host_gpu("bitop-spark", "GPU-gb10-spark-0001", &cell_b, &req3)
        .unwrap();
    let pruned = writer.sync_host_gpus("bitop-spark", &[]).unwrap();
    assert_eq!(pruned.synced, 0);
    assert_eq!(pruned.pruned, 1);
    assert!(
        writer
            .list_host_gpus(Some("bitop-spark"))
            .unwrap()
            .is_empty()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_core::gpu::{DeviceRequirement, RejectionReason};

    fn spark_record(claimed_by_cell: Option<&str>) -> HostGpuRecord {
        HostGpuRecord {
            host: "bitop-spark".into(),
            device_id: "GPU-gb10-spark-0001".into(),
            vendor: GpuVendor::Nvidia,
            kind: GpuKind::DiscreteGpu,
            model: "NVIDIA GB10".into(),
            vram_mib: Some(124_607),
            device_paths: vec![
                "/dev/nvidia0".into(),
                "/dev/nvidiactl".into(),
                "/dev/nvidia-uvm".into(),
            ],
            exclusive: true,
            claimed_by_cell: claimed_by_cell.map(str::to_owned),
            updated_at: 1_700_000_000,
        }
    }

    #[test]
    fn canonical_profile_always_satisfies_core_label_rules() {
        for (vendor, model, expected) in [
            (GpuVendor::Nvidia, "NVIDIA GB10", "nvidia-gb10"),
            (GpuVendor::Nvidia, "NVIDIA L40S", "nvidia-l40s"),
            (GpuVendor::Intel, "Intel iGPU (0x46a6)", "intel-igpu-0x46a6"),
            (GpuVendor::Amd, "1234 Custom GPU", "amd-1234-custom-gpu"),
            (
                GpuVendor::Nvidia,
                "NVIDIA RTX 6000 Ada Generation Super Long Name",
                "nvidia-rtx-6000-ada-generation-s",
            ),
        ] {
            let p = canonical_profile(vendor, model);
            assert!(
                label(&p),
                "profile {p} must satisfy cells_core::compute::label"
            );
            assert_eq!(p, expected);
        }
    }

    #[test]
    fn validates_discovered_devices_and_rejects_unconfined_paths() {
        let valid = DiscoveredHostGpu {
            device_id: "GPU-1234".into(),
            vendor: GpuVendor::Nvidia,
            kind: GpuKind::DiscreteGpu,
            model: "NVIDIA GB10".into(),
            vram_mib: Some(124_607),
            device_paths: vec![
                "/dev/nvidia0".into(),
                "/dev/nvidiactl".into(),
                "/dev/nvidia-uvm".into(),
            ],
            exclusive: true,
            claimed_by_cell: None,
            pci_bus_id: None,
            driver_version: None,
            unified_memory: Some(true),
        };
        assert!(validate_discovered_device(&valid));

        // Discrete GPU marked non-exclusive is rejected.
        let mut non_excl = valid.clone();
        non_excl.exclusive = false;
        assert!(!validate_discovered_device(&non_excl));

        // Unconfined device paths are rejected.
        for bad_path in ["/dev/sda", "/dev/kvm", "/dev/dri/../sda", "/dev/dri/card0"] {
            let mut bad = valid.clone();
            bad.device_paths = vec![bad_path.into()];
            assert!(!validate_discovered_device(&bad), "must reject {bad_path}");
        }
    }

    #[test]
    fn evaluates_dgx_spark_gb10_placement_and_1_to_1_exclusivity() {
        let spec = GpuCellSpec {
            name: "llm-serve".into(),
            isolation: Isolation::Container,
            resources: Resources {
                vcpu: 4,
                memory_mib: 16_384,
                scratch_gib: 40,
            },
            lease_seconds: 3600,
            device: Some(DeviceRequirement {
                vendor: AcceleratorVendor::Nvidia,
                profile: Some("nvidia-gb10".into()),
                count: 1,
                min_vram_mib: 65_536,
                min_driver_version: None,
                exclusive: true,
            }),
            required_provider_class: Some(ProviderClass::OciContainer),
            min_provider_version: None,
            policy: PoolPolicy::default(),
        };
        let policy = PoolPolicy {
            allow_cpu_on_gpu_pool: false,
            allow_remote_provider: false,
            allowed_classes: vec![ProviderClass::OciContainer],
        };

        // Unclaimed GB10 on bitop-spark admits the workload.
        let plan = evaluate_gpu_fleet(&[spark_record(None)], &spec, &policy).unwrap();
        let binding = plan.selected.expect("unclaimed GB10 should admit");
        assert_eq!(binding.host, "bitop-spark");
        assert_eq!(binding.provider_class, ProviderClass::OciContainer);
        assert_eq!(binding.reserved_devices, 1);

        // Once claimed 1:1 by another Cell, placement fails closed with InsufficientDeviceUnits.
        let claimed = format!("c-{}", "f".repeat(32));
        let busy = evaluate_gpu_fleet(&[spark_record(Some(&claimed))], &spec, &policy).unwrap();
        assert!(busy.selected.is_none());
        assert!(
            busy.evaluations[0]
                .reasons
                .contains(&RejectionReason::InsufficientDeviceUnits)
        );

        // MicroVM request never falls back to OCI container provider.
        let mut microvm_spec = spec.clone();
        microvm_spec.isolation = Isolation::Microvm;
        microvm_spec.required_provider_class = None;
        let denied = evaluate_gpu_fleet(&[spark_record(None)], &microvm_spec, &policy).unwrap();
        assert!(denied.selected.is_none());
        assert!(
            denied.evaluations[0]
                .reasons
                .contains(&RejectionReason::ProviderIsolationMismatch)
        );
    }
}
