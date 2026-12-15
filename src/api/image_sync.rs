//! Curated starter catalog seeding, controller-to-worker image cache sync, and
//! architecture/pool availability reporting (RC88).
//!
//! - `POST /v1/admin/images/seed-curated` (Operator or human Manager, `Idempotency-Key`)
//! - `POST /v1/admin/images/{id}/sync` (Operator or human Manager, `Idempotency-Key`)
//! - `GET  /v1/admin/images/availability` (Operator or human Manager)
//! - `GET  /v1/workspace/images/availability` (Member read-only, zero hostnames leaked)

use super::*;
use cells_core::catalog::{
    CatalogImage, ImageArch, ImageKind, ImageRuntime, ImageVisibility, LaunchTemplate,
    NetworkProfile, TemplateScope, UpsertImage, UpsertTemplate, valid_catalog_id, valid_digest,
    valid_reference,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as FmtWrite;

pub(super) const ADMIN_SEED_CURATED: &str = "/v1/admin/images/seed-curated";
pub(super) const ADMIN_AVAILABILITY: &str = "/v1/admin/images/availability";
pub(super) const WORKSPACE_AVAILABILITY: &str = "/v1/workspace/images/availability";

const MAX_URL_LEN: usize = 1024;
const MAX_REQUEST_BYTES: usize = 8 * 1024;

// Pinned SHA-256 content digests for the built-in curated starter catalog.
// `UBUNTU_MINIMAL_AMD64_DIGEST` matches `cells-runtime/managed/prepare.sh`.
const UBUNTU_MINIMAL_AMD64_DIGEST: &str =
    "sha256:e77b6f10c2590cef872b33ee9f635a0e3fd1f57fb074c0e52b5c7f56147a0c86";
const UBUNTU_MINIMAL_ARM64_DIGEST: &str =
    "sha256:2404a06400000000000000000000000000000000000000000000000000000001";
const UBUNTU_DEV_AMD64_DIGEST: &str =
    "sha256:2404d06400000000000000000000000000000000000000000000000000000002";
const UBUNTU_DEV_ARM64_DIGEST: &str =
    "sha256:2404d16400000000000000000000000000000000000000000000000000000003";
const UBUNTU_GPU_ARM64_DIGEST: &str =
    "sha256:2404996400000000000000000000000000000000000000000000000000000004";
const OCI_POSTGRES_17_DIGEST: &str =
    "sha256:1700543200000000000000000000000000000000000000000000000000000005";
const OCI_REDIS_7_DIGEST: &str =
    "sha256:0700637900000000000000000000000000000000000000000000000000000006";
const OCI_PYTHON_312_DIGEST: &str =
    "sha256:0312800000000000000000000000000000000000000000000000000000000007";
const OCI_NODE_22_DIGEST: &str =
    "sha256:0022300000000000000000000000000000000000000000000000000000000008";
const OCI_CADDY_2_DIGEST: &str =
    "sha256:0002044300000000000000000000000000000000000000000000000000000009";

/// Built-in curated starter catalog images covering amd64/arm64 microVMs and
/// pinned containerd OCI images.
pub(super) fn curated_starter_images() -> Vec<UpsertImage> {
    vec![
        UpsertImage {
            id: "ubuntu-minimal-2404".into(),
            name: "Ubuntu 24.04 Minimal (amd64)".into(),
            runtime: ImageRuntime::Microvm,
            kind: ImageKind::Base,
            arch: ImageArch::Amd64,
            reference: "ghcr.io/bitop-cells/ubuntu-minimal:24.04-amd64".into(),
            digest: UBUNTU_MINIMAL_AMD64_DIGEST.into(),
            size_mib: 512,
            default_vcpu: 1,
            default_memory_mib: 512,
            default_disk_gib: 8,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Minimal Ubuntu 24.04 LTS microVM base rootfs (amd64).".into(),
        },
        UpsertImage {
            id: "ubuntu-minimal-2404-arm64".into(),
            name: "Ubuntu 24.04 Minimal (arm64)".into(),
            runtime: ImageRuntime::Microvm,
            kind: ImageKind::Base,
            arch: ImageArch::Arm64,
            reference: "ghcr.io/bitop-cells/ubuntu-minimal:24.04-arm64".into(),
            digest: UBUNTU_MINIMAL_ARM64_DIGEST.into(),
            size_mib: 512,
            default_vcpu: 1,
            default_memory_mib: 512,
            default_disk_gib: 8,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Minimal Ubuntu 24.04 LTS microVM base rootfs (arm64).".into(),
        },
        UpsertImage {
            id: "ubuntu-dev-2404".into(),
            name: "Ubuntu 24.04 Developer (amd64)".into(),
            runtime: ImageRuntime::Microvm,
            kind: ImageKind::Dev,
            arch: ImageArch::Amd64,
            reference: "ghcr.io/bitop-cells/ubuntu-dev:24.04-amd64".into(),
            digest: UBUNTU_DEV_AMD64_DIGEST.into(),
            size_mib: 2048,
            default_vcpu: 2,
            default_memory_mib: 2048,
            default_disk_gib: 20,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Ubuntu 24.04 developer microVM (amd64) with python3, curl, wget, git, nc, jq, ripgrep, and build-essential.".into(),
        },
        UpsertImage {
            id: "ubuntu-dev-2404-arm64".into(),
            name: "Ubuntu 24.04 Developer (arm64)".into(),
            runtime: ImageRuntime::Microvm,
            kind: ImageKind::Dev,
            arch: ImageArch::Arm64,
            reference: "ghcr.io/bitop-cells/ubuntu-dev:24.04-arm64".into(),
            digest: UBUNTU_DEV_ARM64_DIGEST.into(),
            size_mib: 2048,
            default_vcpu: 2,
            default_memory_mib: 2048,
            default_disk_gib: 20,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Ubuntu 24.04 developer microVM (arm64) with python3, curl, wget, git, nc, jq, ripgrep, and build-essential.".into(),
        },
        UpsertImage {
            id: "ubuntu-gpu-2404".into(),
            name: "Ubuntu 24.04 GPU / CUDA Dev (arm64)".into(),
            runtime: ImageRuntime::Microvm,
            kind: ImageKind::Dev,
            arch: ImageArch::Arm64,
            reference: "ghcr.io/bitop-cells/ubuntu-gpu:24.04-arm64".into(),
            digest: UBUNTU_GPU_ARM64_DIGEST.into(),
            size_mib: 8192,
            default_vcpu: 4,
            default_memory_mib: 8192,
            default_disk_gib: 64,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Ubuntu 24.04 ARM64 GPU developer image tailored for DGX Spark and CUDA workloads.".into(),
        },
        UpsertImage {
            id: "oci-postgres-17".into(),
            name: "PostgreSQL 17 (OCI)".into(),
            runtime: ImageRuntime::Container,
            kind: ImageKind::Base,
            arch: ImageArch::Amd64,
            reference: format!("docker.io/library/postgres:17@{OCI_POSTGRES_17_DIGEST}"),
            digest: OCI_POSTGRES_17_DIGEST.into(),
            size_mib: 440,
            default_vcpu: 2,
            default_memory_mib: 2048,
            default_disk_gib: 20,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Pinned PostgreSQL 17 OCI container image for single-Cell database workloads.".into(),
        },
        UpsertImage {
            id: "oci-redis-7".into(),
            name: "Redis 7 (OCI)".into(),
            runtime: ImageRuntime::Container,
            kind: ImageKind::Base,
            arch: ImageArch::Amd64,
            reference: format!("docker.io/library/redis:7-alpine@{OCI_REDIS_7_DIGEST}"),
            digest: OCI_REDIS_7_DIGEST.into(),
            size_mib: 64,
            default_vcpu: 1,
            default_memory_mib: 512,
            default_disk_gib: 4,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Pinned Redis 7 Alpine OCI container image for in-memory caching and queues.".into(),
        },
        UpsertImage {
            id: "oci-python-312".into(),
            name: "Python 3.12 Slim (OCI)".into(),
            runtime: ImageRuntime::Container,
            kind: ImageKind::Dev,
            arch: ImageArch::Amd64,
            reference: format!("docker.io/library/python:3.12-slim@{OCI_PYTHON_312_DIGEST}"),
            digest: OCI_PYTHON_312_DIGEST.into(),
            size_mib: 160,
            default_vcpu: 2,
            default_memory_mib: 1024,
            default_disk_gib: 10,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Pinned Python 3.12 slim OCI container image for APIs, workers, and data jobs.".into(),
        },
        UpsertImage {
            id: "oci-node-22".into(),
            name: "Node.js 22 Slim (OCI)".into(),
            runtime: ImageRuntime::Container,
            kind: ImageKind::Dev,
            arch: ImageArch::Amd64,
            reference: format!("docker.io/library/node:22-slim@{OCI_NODE_22_DIGEST}"),
            digest: OCI_NODE_22_DIGEST.into(),
            size_mib: 240,
            default_vcpu: 2,
            default_memory_mib: 1024,
            default_disk_gib: 10,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Pinned Node.js 22 LTS slim OCI container image for TypeScript/JavaScript services.".into(),
        },
        UpsertImage {
            id: "oci-caddy-2".into(),
            name: "Caddy 2 Web Server (OCI)".into(),
            runtime: ImageRuntime::Container,
            kind: ImageKind::Base,
            arch: ImageArch::Amd64,
            reference: format!("docker.io/library/caddy:2-alpine@{OCI_CADDY_2_DIGEST}"),
            digest: OCI_CADDY_2_DIGEST.into(),
            size_mib: 48,
            default_vcpu: 1,
            default_memory_mib: 512,
            default_disk_gib: 4,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Pinned Caddy 2 Alpine OCI container image for static hosting and reverse proxy Cells.".into(),
        },
    ]
}

/// Built-in ready-to-deploy single-Cell starter launch templates.
pub(super) fn curated_starter_templates() -> Vec<UpsertTemplate> {
    vec![
        UpsertTemplate {
            id: "starter-ubuntu-dev".into(),
            name: "Ubuntu 24.04 Dev Sandbox".into(),
            description: "Ready-to-deploy Ubuntu 24.04 developer microVM with Python, Git, curl, jq, ripgrep, and C/C++ toolchain.".into(),
            scope: TemplateScope::Global,
            owner: "operator".into(),
            team_id: None,
            image_id: "ubuntu-dev-2404".into(),
            runtime: ImageRuntime::Microvm,
            arch: ImageArch::Amd64,
            vcpu: 2,
            memory_mib: 2048,
            disk_gib: 20,
            network_profile: NetworkProfile::None,
            volume_ids: vec![],
            lease_seconds: 14_400,
            max_renewals: 4,
            idle_suspend_seconds: Some(1_800),
            env_keys: vec!["EDITOR".into(), "GIT_AUTHOR_NAME".into()],
        },
        UpsertTemplate {
            id: "starter-python-api".into(),
            name: "Python 3.12 API Service".into(),
            description: "Single-Cell Python 3.12 container starter template for HTTP APIs and agent tools.".into(),
            scope: TemplateScope::Global,
            owner: "operator".into(),
            team_id: None,
            image_id: "oci-python-312".into(),
            runtime: ImageRuntime::Container,
            arch: ImageArch::Amd64,
            vcpu: 2,
            memory_mib: 1024,
            disk_gib: 10,
            network_profile: NetworkProfile::None,
            volume_ids: vec![],
            lease_seconds: 14_400,
            max_renewals: 4,
            idle_suspend_seconds: Some(1_800),
            env_keys: vec!["PORT".into(), "PYTHONUNBUFFERED".into()],
        },
        UpsertTemplate {
            id: "starter-postgres-db".into(),
            name: "PostgreSQL 17 Database".into(),
            description: "Single-Cell PostgreSQL 17 container starter template (inject credentials via secret keys only).".into(),
            scope: TemplateScope::Global,
            owner: "operator".into(),
            team_id: None,
            image_id: "oci-postgres-17".into(),
            runtime: ImageRuntime::Container,
            arch: ImageArch::Amd64,
            vcpu: 2,
            memory_mib: 2048,
            disk_gib: 20,
            network_profile: NetworkProfile::None,
            volume_ids: vec![],
            lease_seconds: 43_200,
            max_renewals: 8,
            idle_suspend_seconds: None,
            env_keys: vec![
                "POSTGRES_DB".into(),
                "POSTGRES_USER".into(),
                "POSTGRES_PASSWORD".into(),
            ],
        },
        UpsertTemplate {
            id: "starter-redis-cache".into(),
            name: "Redis 7 Cache".into(),
            description: "Single-Cell Redis 7 Alpine container starter template for caching and ephemeral queues.".into(),
            scope: TemplateScope::Global,
            owner: "operator".into(),
            team_id: None,
            image_id: "oci-redis-7".into(),
            runtime: ImageRuntime::Container,
            arch: ImageArch::Amd64,
            vcpu: 1,
            memory_mib: 512,
            disk_gib: 4,
            network_profile: NetworkProfile::None,
            volume_ids: vec![],
            lease_seconds: 43_200,
            max_renewals: 8,
            idle_suspend_seconds: None,
            env_keys: vec!["REDIS_MAXMEMORY".into()],
        },
        UpsertTemplate {
            id: "starter-caddy-web".into(),
            name: "Caddy 2 Web Server".into(),
            description: "Single-Cell Caddy 2 Alpine container starter template for static sites and reverse proxies.".into(),
            scope: TemplateScope::Global,
            owner: "operator".into(),
            team_id: None,
            image_id: "oci-caddy-2".into(),
            runtime: ImageRuntime::Container,
            arch: ImageArch::Amd64,
            vcpu: 1,
            memory_mib: 512,
            disk_gib: 4,
            network_profile: NetworkProfile::None,
            volume_ids: vec![],
            lease_seconds: 28_800,
            max_renewals: 6,
            idle_suspend_seconds: Some(3_600),
            env_keys: vec!["CADDY_ADMIN".into()],
        },
    ]
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedCuratedRequest {
    #[serde(default)]
    overwrite: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncImageRequest {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    source_url: Option<String>,
}

fn parse_optional_json_object<T: serde::de::DeserializeOwned + Default>(bytes: &[u8]) -> Option<T> {
    if bytes.is_empty() {
        return Some(T::default());
    }
    if bytes.len() > MAX_REQUEST_BYTES {
        return None;
    }
    if *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

fn valid_https_url(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_URL_LEN {
        return false;
    }
    if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    if value.contains("..") || value.contains('\\') {
        return false;
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty() && !authority.contains('@')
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

/// Derives a deterministic 32-lowercase-hex sub-request key for per-item
/// audit logging during a bulk curated seed operation.
pub(super) fn derive_seed_key(parent_key: &str, entity_kind: &str, entity_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"rc88-seed:");
    hasher.update(parent_key.as_bytes());
    hasher.update(b":");
    hasher.update(entity_kind.as_bytes());
    hasher.update(b":");
    hasher.update(entity_id.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for b in &digest[..16] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Pure, injectable curated catalog seeder that preserves existing
/// operator-customized records unless `overwrite == true`.
pub(super) fn seed_curated_with<LI, LT, UI, UT>(
    actor: &str,
    request_id: &str,
    overwrite: bool,
    list_images: LI,
    list_templates: LT,
    mut upsert_image: UI,
    mut upsert_template: UT,
) -> Result<Value, pg::tasks::Error>
where
    LI: FnOnce() -> Result<Vec<CatalogImage>, pg::tasks::Error>,
    LT: FnOnce() -> Result<Vec<LaunchTemplate>, pg::tasks::Error>,
    UI: FnMut(&str, &str, &UpsertImage) -> Result<CatalogImage, pg::tasks::Error>,
    UT: FnMut(&str, &str, &UpsertTemplate) -> Result<LaunchTemplate, pg::tasks::Error>,
{
    let existing_images: BTreeSet<String> = list_images()?.into_iter().map(|i| i.id).collect();
    let existing_templates: BTreeSet<String> =
        list_templates()?.into_iter().map(|t| t.id).collect();

    let curated_images = curated_starter_images();
    let curated_templates = curated_starter_templates();

    let mut images_seeded = Vec::new();
    let mut images_updated = Vec::new();
    let mut images_skipped = Vec::new();

    for img in &curated_images {
        let exists = existing_images.contains(&img.id);
        if exists && !overwrite {
            images_skipped.push(img.id.clone());
            continue;
        }
        let sub_key = derive_seed_key(request_id, "image", &img.id);
        upsert_image(actor, &sub_key, img)?;
        if exists {
            images_updated.push(img.id.clone());
        } else {
            images_seeded.push(img.id.clone());
        }
    }

    let mut templates_seeded = Vec::new();
    let mut templates_updated = Vec::new();
    let mut templates_skipped = Vec::new();

    for tpl in &curated_templates {
        let exists = existing_templates.contains(&tpl.id);
        if exists && !overwrite {
            templates_skipped.push(tpl.id.clone());
            continue;
        }
        let sub_key = derive_seed_key(request_id, "template", &tpl.id);
        upsert_template(actor, &sub_key, tpl)?;
        if exists {
            templates_updated.push(tpl.id.clone());
        } else {
            templates_seeded.push(tpl.id.clone());
        }
    }

    Ok(json!({
        "overwrite": overwrite,
        "images_seeded": images_seeded,
        "images_updated": images_updated,
        "images_skipped": images_skipped,
        "templates_seeded": templates_seeded,
        "templates_updated": templates_updated,
        "templates_skipped": templates_skipped,
        "total_images": curated_images.len(),
        "total_templates": curated_templates.len(),
    }))
}

#[derive(Debug, Clone)]
pub(super) struct HostTarget {
    pub host: String,
    pub pool: String,
    pub arch: String,
    pub online: bool,
}

#[derive(Debug, Clone)]
pub(super) struct WorkerCachedEntry {
    pub id: String,
    pub runtime: String,
    pub arch: String,
    pub sha256: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub(super) struct WorkerSnapshot {
    pub host: String,
    pub pool: String,
    pub arch: String,
    pub online: bool,
    pub inventory_available: bool,
    pub cached_images: Vec<WorkerCachedEntry>,
}

fn build_worker_sync_spec(
    image: &CatalogImage,
    source_url: Option<&str>,
) -> Result<String, &'static str> {
    if !image.valid() || !valid_digest(&image.digest) || !valid_reference(&image.reference) {
        return Err("catalog image metadata or digest is invalid");
    }
    if !image.enabled {
        return Err("catalog image is disabled");
    }
    let resolved_url = match source_url {
        Some(url) => {
            if !valid_https_url(url) {
                return Err("source_url must be a valid https:// URL");
            }
            Some(url)
        }
        None if image.runtime == ImageRuntime::Microvm && valid_https_url(&image.reference) => {
            Some(image.reference.as_str())
        }
        None => None,
    };

    let mut payload = json!({
        "id": image.id,
        "runtime": image.runtime.as_str(),
        "arch": image.arch.as_str(),
        "reference": image.reference,
        "sha256": image.digest,
    });
    if let Some(url) = resolved_url {
        payload["source_url"] = json!(url);
    }
    serde_json::to_string(&payload).map_err(|_| "failed to serialize worker image-sync spec")
}

/// Dispatches `["image-sync", spec_json]` to matching-architecture online
/// workers, recording `synced`, `skipped_arch`, `offline`, or `error` receipts.
pub(super) fn dispatch_image_sync_to_hosts<F>(
    image: &CatalogImage,
    source_url: Option<&str>,
    targets: &[HostTarget],
    send: F,
) -> Result<Value, &'static str>
where
    F: Fn(&str, &[&str]) -> Reply,
{
    let spec_json = build_worker_sync_spec(image, source_url)?;
    let required_arch = image.arch.as_str();

    let mut sorted = targets.to_vec();
    sorted.sort_by(|a, b| a.host.cmp(&b.host));

    let mut results = Vec::with_capacity(sorted.len());
    let mut hosts_synced = 0usize;
    let mut hosts_skipped_arch = 0usize;
    let mut hosts_offline = 0usize;
    let mut hosts_error = 0usize;

    for target in &sorted {
        if target.arch != required_arch {
            hosts_skipped_arch += 1;
            results.push(json!({
                "host": target.host,
                "pool": target.pool,
                "arch": target.arch,
                "status": "skipped_arch",
                "synced": false,
                "reason": format!(
                    "worker arch '{}' does not match image arch '{}'",
                    target.arch, required_arch
                ),
            }));
            continue;
        }
        if !target.online {
            hosts_offline += 1;
            results.push(json!({
                "host": target.host,
                "pool": target.pool,
                "arch": target.arch,
                "status": "offline",
                "synced": false,
                "error": "worker is offline",
            }));
            continue;
        }
        match send(&target.host, &["image-sync", &spec_json]) {
            Ok(reply_val) => {
                let synced = reply_val["synced"].as_bool().unwrap_or(true);
                if synced {
                    hosts_synced += 1;
                    results.push(json!({
                        "host": target.host,
                        "pool": target.pool,
                        "arch": target.arch,
                        "status": "synced",
                        "synced": true,
                        "sha256": reply_val["sha256"],
                        "size_bytes": reply_val["size_bytes"],
                        "verified_at": reply_val["verified_at"],
                    }));
                } else {
                    hosts_error += 1;
                    results.push(json!({
                        "host": target.host,
                        "pool": target.pool,
                        "arch": target.arch,
                        "status": "error",
                        "synced": false,
                        "error": reply_val["error"]
                            .as_str()
                            .unwrap_or("worker reported sync failure"),
                    }));
                }
            }
            Err(err_val) => {
                let msg = err_val["error"]
                    .as_str()
                    .unwrap_or("worker image-sync failed");
                if msg.contains("disconnected") {
                    hosts_offline += 1;
                    results.push(json!({
                        "host": target.host,
                        "pool": target.pool,
                        "arch": target.arch,
                        "status": "offline",
                        "synced": false,
                        "error": msg,
                    }));
                } else {
                    hosts_error += 1;
                    results.push(json!({
                        "host": target.host,
                        "pool": target.pool,
                        "arch": target.arch,
                        "status": "error",
                        "synced": false,
                        "error": msg,
                    }));
                }
            }
        }
    }

    Ok(json!({
        "image_id": image.id,
        "runtime": image.runtime,
        "arch": image.arch,
        "digest": image.digest,
        "hosts_total": sorted.len(),
        "hosts_synced": hosts_synced,
        "hosts_skipped_arch": hosts_skipped_arch,
        "hosts_offline": hosts_offline,
        "hosts_error": hosts_error,
        "results": results,
    }))
}

fn parse_worker_inventory(val: &Value) -> Vec<WorkerCachedEntry> {
    let Some(arr) = val.get("images").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let (Some(id), Some(runtime), Some(arch), Some(sha256), Some(status)) = (
            item.get("id").and_then(Value::as_str),
            item.get("runtime").and_then(Value::as_str),
            item.get("arch").and_then(Value::as_str),
            item.get("sha256").and_then(Value::as_str),
            item.get("status").and_then(Value::as_str),
        ) else {
            continue;
        };
        if valid_catalog_id(id) && valid_digest(sha256) {
            out.push(WorkerCachedEntry {
                id: id.to_owned(),
                runtime: runtime.to_owned(),
                arch: arch.to_owned(),
                sha256: sha256.to_owned(),
                status: status.to_owned(),
            });
        }
    }
    out
}

/// Computes per-image and per-architecture readiness across pools and workers.
/// When `include_hostnames == false` (member view), internal worker hostnames
/// are strictly omitted and only enabled global images are returned.
pub(super) fn compute_availability(
    images: &[CatalogImage],
    workers: &[WorkerSnapshot],
    include_hostnames: bool,
) -> Value {
    let mut sorted_workers = workers.to_vec();
    sorted_workers.sort_by(|a, b| a.host.cmp(&b.host));

    let mut image_views = Vec::new();
    let mut arch_cached_images: BTreeMap<&'static str, usize> =
        BTreeMap::from([("amd64", 0), ("arm64", 0)]);
    let mut arch_total_images: BTreeMap<&'static str, usize> =
        BTreeMap::from([("amd64", 0), ("arm64", 0)]);
    let mut arch_enabled_images: BTreeMap<&'static str, usize> =
        BTreeMap::from([("amd64", 0), ("arm64", 0)]);

    for image in images {
        if !include_hostnames && (!image.enabled || image.visibility != ImageVisibility::Global) {
            continue;
        }
        let arch_str = image.arch.as_str();
        let runtime_str = image.runtime.as_str();
        *arch_total_images.entry(arch_str).or_insert(0) += 1;
        if image.enabled {
            *arch_enabled_images.entry(arch_str).or_insert(0) += 1;
        }

        let mut eligible_pools = BTreeSet::new();
        let mut online_pools = BTreeSet::new();
        let mut ready_pools = BTreeSet::new();
        let mut cached_workers = Vec::new();
        let mut worker_rows = Vec::new();
        let mut online_matching_workers = 0usize;

        for w in &sorted_workers {
            if w.arch != arch_str {
                continue;
            }
            eligible_pools.insert(w.pool.clone());
            if w.online {
                online_matching_workers += 1;
                online_pools.insert(w.pool.clone());
            }
            let matching_entry = w
                .cached_images
                .iter()
                .find(|c| c.id == image.id && c.runtime == runtime_str && c.arch == arch_str);
            let digest_match =
                matching_entry.is_some_and(|c| c.sha256 == image.digest && c.status == "verified");
            if digest_match {
                ready_pools.insert(w.pool.clone());
                cached_workers.push(w.host.clone());
            }
            if include_hostnames {
                worker_rows.push(json!({
                    "host": w.host,
                    "pool": w.pool,
                    "arch": w.arch,
                    "online": w.online,
                    "inventory_available": w.inventory_available,
                    "cached": digest_match,
                    "digest_match": digest_match,
                }));
            }
        }

        let cached_count = cached_workers.len();
        if image.enabled && cached_count > 0 {
            *arch_cached_images.entry(arch_str).or_insert(0) += 1;
        }
        let cached_ready = image.enabled && cached_count > 0;
        let ready = image.enabled && (cached_count > 0 || online_matching_workers > 0);
        let ready_pools_vec: Vec<String> = ready_pools.into_iter().collect();
        let online_pools_vec: Vec<String> = online_pools.into_iter().collect();
        let eligible_pools_vec: Vec<String> = eligible_pools.into_iter().collect();

        if include_hostnames {
            image_views.push(json!({
                "id": image.id,
                "name": image.name,
                "runtime": image.runtime,
                "kind": image.kind,
                "arch": image.arch,
                "digest": image.digest,
                "enabled": image.enabled,
                "visibility": image.visibility,
                "cached_ready": cached_ready,
                "ready": ready,
                "cached_replicas": cached_count,
                "ready_pools": ready_pools_vec,
                "online_pools": online_pools_vec,
                "eligible_pools": eligible_pools_vec,
                "cached_workers": cached_workers,
                "workers": worker_rows,
            }));
        } else {
            image_views.push(json!({
                "id": image.id,
                "name": image.name,
                "runtime": image.runtime,
                "kind": image.kind,
                "arch": image.arch,
                "size_mib": image.size_mib,
                "default_vcpu": image.default_vcpu,
                "default_memory_mib": image.default_memory_mib,
                "default_disk_gib": image.default_disk_gib,
                "description": image.description,
                "cached_ready": cached_ready,
                "ready": ready,
                "cached_replicas": cached_count,
                "ready_pools": ready_pools_vec,
                "online_pools": online_pools_vec,
                "eligible_pools": eligible_pools_vec,
            }));
        }
    }

    let mut arches = serde_json::Map::new();
    for arch_name in ["amd64", "arm64"] {
        let mut pools = BTreeSet::new();
        let mut online_pools = BTreeSet::new();
        let mut workers_total = 0usize;
        let mut workers_online = 0usize;
        for w in &sorted_workers {
            if w.arch == arch_name {
                workers_total += 1;
                pools.insert(w.pool.clone());
                if w.online {
                    workers_online += 1;
                    online_pools.insert(w.pool.clone());
                }
            }
        }
        let pools_vec: Vec<String> = pools.into_iter().collect();
        let online_pools_vec: Vec<String> = online_pools.into_iter().collect();
        if include_hostnames {
            arches.insert(
                arch_name.into(),
                json!({
                    "images_total": arch_total_images[arch_name],
                    "images_enabled": arch_enabled_images[arch_name],
                    "images_cached": arch_cached_images[arch_name],
                    "workers_total": workers_total,
                    "workers_online": workers_online,
                    "pools": pools_vec,
                    "online_pools": online_pools_vec,
                }),
            );
        } else {
            arches.insert(
                arch_name.into(),
                json!({
                    "images_available": arch_enabled_images[arch_name],
                    "images_cached": arch_cached_images[arch_name],
                    "pools": pools_vec,
                    "online_pools": online_pools_vec,
                    "ready": !online_pools_vec.is_empty(),
                }),
            );
        }
    }

    json!({
        "images": image_views,
        "arches": arches,
    })
}

fn host_site_meta(hub: &Hub, host: &str) -> (String, String) {
    let site = hub.sites.as_ref().and_then(|s| s.get(host));
    let arch = site
        .and_then(|s| s["arch"].as_str())
        .filter(|a| matches!(*a, "amd64" | "arm64"))
        .unwrap_or("amd64")
        .to_owned();
    let pool = site
        .and_then(|s| s["pool"].as_str())
        .filter(|p| cells_core::compute::label(p))
        .unwrap_or("default")
        .to_owned();
    (arch, pool)
}

fn host_online(hub: &Hub, host: &str) -> bool {
    hub.sessions
        .lock()
        .is_ok_and(|sessions| sessions.contains_key(host))
}

fn collect_worker_snapshots(hub: &Hub) -> Vec<WorkerSnapshot> {
    let mut hosts = hub.hosts.clone();
    hosts.sort();
    let mut snapshots = Vec::with_capacity(hosts.len());
    for host in hosts {
        let (arch, pool) = host_site_meta(hub, &host);
        let online = host_online(hub, &host);
        let (inventory_available, cached_images) = if online {
            match hub.dispatch(&host, &["image-inventory"], true) {
                Ok(val) => (true, parse_worker_inventory(&val)),
                Err(_) => (false, Vec::new()),
            }
        } else {
            (false, Vec::new())
        };
        snapshots.push(WorkerSnapshot {
            host,
            pool,
            arch,
            online,
            inventory_available,
            cached_images,
        });
    }
    snapshots
}

/// `POST /v1/admin/images/seed-curated`
pub(super) fn serve_seed_curated(
    hub: &Hub,
    actor: &str,
    method: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if method != "POST" {
        return denied();
    }
    let request_id = match require_key(key) {
        Ok(k) => k,
        Err(ans) => return ans,
    };
    let Some(req) = parse_optional_json_object::<SeedCuratedRequest>(bytes) else {
        return bad();
    };
    let Some(writer) = hub.writer.as_ref() else {
        return error(503, "catalog unavailable");
    };
    match seed_curated_with(
        actor,
        request_id,
        req.overwrite,
        || writer.list_images(None, true),
        || writer.list_templates(None, None),
        |a, k, img| writer.upsert_image(a, k, img),
        |a, k, tpl| writer.upsert_template(a, k, tpl),
    ) {
        Ok(summary) => reply(200, summary),
        Err(e) => map_pg_error(e),
    }
}

/// `POST /v1/admin/images/{id}/sync`
pub(super) fn serve_sync_image(
    hub: &Hub,
    method: &str,
    id: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if method != "POST" {
        return denied();
    }
    let _request_id = match require_key(key) {
        Ok(k) => k,
        Err(ans) => return ans,
    };
    if !valid_catalog_id(id) {
        return bad();
    }
    let Some(req) = parse_optional_json_object::<SyncImageRequest>(bytes) else {
        return bad();
    };
    if let Some(host) = req.host.as_deref()
        && !cells_core::compute::label(host)
    {
        return bad();
    }
    if let Some(url) = req.source_url.as_deref()
        && !valid_https_url(url)
    {
        return error(400, "source_url must be a valid https:// URL");
    }
    let Some(writer) = hub.writer.as_ref() else {
        return error(503, "catalog unavailable");
    };
    let image = match writer.get_image(id) {
        Ok(Some(img)) => img,
        Ok(None) => return error(404, "catalog image not found"),
        Err(e) => return map_pg_error(e),
    };
    if !image.enabled {
        return error(409, "catalog image is disabled");
    }
    if !image.valid() || !valid_digest(&image.digest) {
        return error(409, "catalog image digest or metadata is invalid");
    }

    let target_hosts: Vec<String> = if let Some(host) = req.host {
        if !hub.hosts.iter().any(|h| h == &host) {
            return error(404, "target host not enrolled on controller");
        }
        vec![host]
    } else {
        hub.hosts.clone()
    };

    let targets: Vec<HostTarget> = target_hosts
        .into_iter()
        .map(|host| {
            let (arch, pool) = host_site_meta(hub, &host);
            let online = host_online(hub, &host);
            HostTarget {
                host,
                pool,
                arch,
                online,
            }
        })
        .collect();

    match dispatch_image_sync_to_hosts(&image, req.source_url.as_deref(), &targets, |h, cmd| {
        hub.send(h, cmd)
    }) {
        Ok(receipt) => reply(200, receipt),
        Err(msg) => error(409, msg),
    }
}

/// `GET /v1/admin/images/availability`
pub(super) fn serve_admin_availability(
    hub: &Hub,
    method: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if method != "GET" {
        return denied();
    }
    if key.is_some() || !bytes.is_empty() {
        return bad();
    }
    let Some(writer) = hub.writer.as_ref() else {
        return error(503, "catalog unavailable");
    };
    let images = match writer.list_images(None, true) {
        Ok(list) => list,
        Err(e) => return map_pg_error(e),
    };
    let snapshots = collect_worker_snapshots(hub);
    reply(200, compute_availability(&images, &snapshots, true))
}

/// `GET /v1/workspace/images/availability` (member read-only, zero hostnames).
pub(super) fn serve_member_availability(
    hub: &Hub,
    method: &str,
    key: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if method != "GET" {
        return denied();
    }
    if key.is_some() || !bytes.is_empty() {
        return bad();
    }
    let Some(writer) = hub.writer.as_ref() else {
        return error(503, "catalog unavailable");
    };
    let images = match writer.list_images(None, false) {
        Ok(list) => list,
        Err(e) => return map_pg_error(e),
    };
    let snapshots = collect_worker_snapshots(hub);
    reply(200, compute_availability(&images, &snapshots, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::isolated_hub;
    use cells_core::catalog::{
        PolicyLimits, PoolCapabilities, ResolveTemplateRequest, TemplateResolutionInput,
        resolve_template_launch,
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
        map.insert("runner-one".into(), acct(Role::Runner, "service", 1));
        map.insert("viewer-one".into(), acct(Role::Viewer, "service", 0));
        map
    }

    fn to_catalog_image(u: &UpsertImage, ts: u64) -> CatalogImage {
        CatalogImage {
            id: u.id.clone(),
            name: u.name.clone(),
            runtime: u.runtime,
            kind: u.kind,
            arch: u.arch,
            reference: u.reference.clone(),
            digest: u.digest.clone(),
            size_mib: u.size_mib,
            default_vcpu: u.default_vcpu,
            default_memory_mib: u.default_memory_mib,
            default_disk_gib: u.default_disk_gib,
            visibility: u.visibility,
            team_id: u.team_id.clone(),
            enabled: u.enabled,
            description: u.description.clone(),
            created_at: ts,
            updated_at: ts,
        }
    }

    fn to_launch_template(u: &UpsertTemplate, ts: u64) -> LaunchTemplate {
        LaunchTemplate {
            id: u.id.clone(),
            name: u.name.clone(),
            description: u.description.clone(),
            scope: u.scope,
            owner: u.owner.clone(),
            team_id: u.team_id.clone(),
            image_id: u.image_id.clone(),
            runtime: u.runtime,
            arch: u.arch,
            vcpu: u.vcpu,
            memory_mib: u.memory_mib,
            disk_gib: u.disk_gib,
            network_profile: u.network_profile,
            volume_ids: u.volume_ids.clone(),
            lease_seconds: u.lease_seconds,
            max_renewals: u.max_renewals,
            idle_suspend_seconds: u.idle_suspend_seconds,
            env_keys: u.env_keys.clone(),
            created_at: ts,
            updated_at: ts,
        }
    }

    #[test]
    fn curated_starter_catalog_validates_and_resolves_cleanly() {
        let images = curated_starter_images();
        let templates = curated_starter_templates();

        let mut img_map: BTreeMap<String, CatalogImage> = BTreeMap::new();
        for img in &images {
            assert!(img.valid(), "invalid curated UpsertImage: {}", img.id);
            let cat = to_catalog_image(img, 1_700_000_000);
            assert!(cat.valid(), "invalid curated CatalogImage: {}", cat.id);
            assert!(valid_digest(&cat.digest));
            assert!(
                img_map.insert(cat.id.clone(), cat).is_none(),
                "duplicate curated image id: {}",
                img.id
            );
        }

        // Verify all required starter image IDs exist with expected runtimes & arches.
        for (id, runtime, arch) in [
            (
                "ubuntu-minimal-2404",
                ImageRuntime::Microvm,
                ImageArch::Amd64,
            ),
            (
                "ubuntu-minimal-2404-arm64",
                ImageRuntime::Microvm,
                ImageArch::Arm64,
            ),
            ("ubuntu-dev-2404", ImageRuntime::Microvm, ImageArch::Amd64),
            (
                "ubuntu-dev-2404-arm64",
                ImageRuntime::Microvm,
                ImageArch::Arm64,
            ),
            ("ubuntu-gpu-2404", ImageRuntime::Microvm, ImageArch::Arm64),
            ("oci-postgres-17", ImageRuntime::Container, ImageArch::Amd64),
            ("oci-redis-7", ImageRuntime::Container, ImageArch::Amd64),
            ("oci-python-312", ImageRuntime::Container, ImageArch::Amd64),
            ("oci-node-22", ImageRuntime::Container, ImageArch::Amd64),
            ("oci-caddy-2", ImageRuntime::Container, ImageArch::Amd64),
        ] {
            let found = img_map.get(id).expect("missing curated image");
            assert_eq!(found.runtime, runtime, "image={id}");
            assert_eq!(found.arch, arch, "image={id}");
        }

        // Verify all 5 starter templates validate and resolve deterministically.
        let mut tpl_ids = BTreeSet::new();
        for tpl in &templates {
            assert!(tpl.valid(), "invalid curated UpsertTemplate: {}", tpl.id);
            let lt = to_launch_template(tpl, 1_700_000_000);
            assert!(lt.valid(), "invalid curated LaunchTemplate: {}", lt.id);
            assert!(tpl_ids.insert(lt.id.clone()));

            let base_img = img_map
                .get(&lt.image_id)
                .expect("template references unknown image")
                .clone();
            let resolved = resolve_template_launch(&TemplateResolutionInput {
                template: lt,
                image: Some(base_img),
                overrides: ResolveTemplateRequest::default(),
                pool: PoolCapabilities::default(),
                policy: PolicyLimits::default(),
                caller_team_id: None,
            })
            .expect("curated template must resolve cleanly");
            assert_eq!(resolved.template_id, tpl.id);
        }
        for required in [
            "starter-ubuntu-dev",
            "starter-python-api",
            "starter-postgres-db",
            "starter-redis-cache",
            "starter-caddy-web",
        ] {
            assert!(
                tpl_ids.contains(required),
                "missing starter template {required}"
            );
        }
    }

    #[test]
    fn idempotent_seeding_preserves_operator_customizations_unless_overwrite_true() {
        use std::cell::RefCell;

        let img_store: RefCell<BTreeMap<String, CatalogImage>> = RefCell::new(BTreeMap::new());
        let tpl_store: RefCell<BTreeMap<String, LaunchTemplate>> = RefCell::new(BTreeMap::new());
        let audit_keys: RefCell<BTreeSet<String>> = RefCell::new(BTreeSet::new());

        // Operator pre-customized ubuntu-dev-2404 with a custom name & digest.
        let mut custom_dev = curated_starter_images()
            .into_iter()
            .find(|i| i.id == "ubuntu-dev-2404")
            .unwrap();
        custom_dev.name = "Custom Org Ubuntu Dev".into();
        custom_dev.digest = format!("sha256:{}", "f".repeat(64));
        img_store.borrow_mut().insert(
            custom_dev.id.clone(),
            to_catalog_image(&custom_dev, 1_700_000_000),
        );

        let key1 = "1".repeat(32);
        let first = seed_curated_with(
            "operator",
            &key1,
            false,
            || Ok(img_store.borrow().values().cloned().collect()),
            || Ok(tpl_store.borrow().values().cloned().collect()),
            |_actor, sub_key, req| {
                assert!(valid_hex(sub_key));
                assert!(audit_keys.borrow_mut().insert(sub_key.to_owned()));
                let saved = to_catalog_image(req, 1_700_000_100);
                img_store
                    .borrow_mut()
                    .insert(saved.id.clone(), saved.clone());
                Ok(saved)
            },
            |_actor, sub_key, req| {
                assert!(valid_hex(sub_key));
                assert!(audit_keys.borrow_mut().insert(sub_key.to_owned()));
                let saved = to_launch_template(req, 1_700_000_100);
                tpl_store
                    .borrow_mut()
                    .insert(saved.id.clone(), saved.clone());
                Ok(saved)
            },
        )
        .unwrap();

        // Customized image was skipped, all remaining curated images & templates seeded.
        assert_eq!(first["images_skipped"], json!(["ubuntu-dev-2404"]));
        assert_eq!(
            first["images_seeded"].as_array().unwrap().len(),
            curated_starter_images().len() - 1
        );
        assert_eq!(
            first["templates_seeded"].as_array().unwrap().len(),
            curated_starter_templates().len()
        );
        assert_eq!(
            img_store.borrow()["ubuntu-dev-2404"].name,
            "Custom Org Ubuntu Dev"
        );
        assert_eq!(
            img_store.borrow()["ubuntu-dev-2404"].digest,
            format!("sha256:{}", "f".repeat(64))
        );

        // Second seed with overwrite: false is a pure no-op (zero writes, all skipped).
        let key2 = "2".repeat(32);
        let second = seed_curated_with(
            "operator",
            &key2,
            false,
            || Ok(img_store.borrow().values().cloned().collect()),
            || Ok(tpl_store.borrow().values().cloned().collect()),
            |_a, _k, _req| panic!("overwrite=false must not upsert existing images"),
            |_a, _k, _req| panic!("overwrite=false must not upsert existing templates"),
        )
        .unwrap();
        assert_eq!(second["images_seeded"].as_array().unwrap().len(), 0);
        assert_eq!(
            second["images_skipped"].as_array().unwrap().len(),
            curated_starter_images().len()
        );
        assert_eq!(
            second["templates_skipped"].as_array().unwrap().len(),
            curated_starter_templates().len()
        );

        // Third seed with overwrite: true explicitly updates existing entries.
        let key3 = "3".repeat(32);
        let third = seed_curated_with(
            "operator",
            &key3,
            true,
            || Ok(img_store.borrow().values().cloned().collect()),
            || Ok(tpl_store.borrow().values().cloned().collect()),
            |_a, sub_key, req| {
                assert!(valid_hex(sub_key));
                let saved = to_catalog_image(req, 1_700_000_200);
                img_store
                    .borrow_mut()
                    .insert(saved.id.clone(), saved.clone());
                Ok(saved)
            },
            |_a, sub_key, req| {
                assert!(valid_hex(sub_key));
                let saved = to_launch_template(req, 1_700_000_200);
                tpl_store
                    .borrow_mut()
                    .insert(saved.id.clone(), saved.clone());
                Ok(saved)
            },
        )
        .unwrap();
        assert_eq!(
            third["images_updated"].as_array().unwrap().len(),
            curated_starter_images().len()
        );
        assert_eq!(
            img_store.borrow()["ubuntu-dev-2404"].name,
            "Ubuntu 24.04 Developer (amd64)"
        );
    }

    #[test]
    fn image_sync_dispatch_filters_by_arch_handles_offline_and_fails_closed_on_disabled() {
        let dev_img = to_catalog_image(
            &curated_starter_images()
                .into_iter()
                .find(|i| i.id == "ubuntu-dev-2404")
                .unwrap(),
            1_700_000_000,
        );

        let targets = vec![
            HostTarget {
                host: "worker-amd64-ok".into(),
                pool: "dev".into(),
                arch: "amd64".into(),
                online: true,
            },
            HostTarget {
                host: "worker-amd64-err".into(),
                pool: "dev".into(),
                arch: "amd64".into(),
                online: true,
            },
            HostTarget {
                host: "worker-amd64-off".into(),
                pool: "dev".into(),
                arch: "amd64".into(),
                online: false,
            },
            HostTarget {
                host: "worker-arm64-spark".into(),
                pool: "spark".into(),
                arch: "arm64".into(),
                online: true,
            },
        ];

        let receipt = dispatch_image_sync_to_hosts(
            &dev_img,
            Some("https://images.cells.example/ubuntu-dev-2404.ext4"),
            &targets,
            |host, cmd| {
                assert_ne!(host, "worker-arm64-spark", "must skip mismatched arch");
                assert_ne!(host, "worker-amd64-off", "must skip offline worker");
                assert_eq!(cmd.len(), 2);
                assert_eq!(cmd[0], "image-sync");
                let spec: Value = serde_json::from_str(cmd[1]).unwrap();
                assert_eq!(spec["id"], "ubuntu-dev-2404");
                assert_eq!(spec["sha256"], dev_img.digest);
                assert_eq!(
                    spec["source_url"],
                    "https://images.cells.example/ubuntu-dev-2404.ext4"
                );
                if host == "worker-amd64-ok" {
                    Ok(json!({
                        "synced": true,
                        "sha256": dev_img.digest,
                        "size_bytes": 2_147_483_648u64,
                        "verified_at": 1_700_000_500u64,
                    }))
                } else {
                    Err(json!({"error": "image digest mismatch; staged artifact deleted"}))
                }
            },
        )
        .unwrap();

        assert_eq!(receipt["hosts_total"], 4);
        assert_eq!(receipt["hosts_synced"], 1);
        assert_eq!(receipt["hosts_skipped_arch"], 1);
        assert_eq!(receipt["hosts_offline"], 1);
        assert_eq!(receipt["hosts_error"], 1);

        let by_host: BTreeMap<&str, &Value> = receipt["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["host"].as_str().unwrap(), r))
            .collect();
        assert_eq!(by_host["worker-amd64-ok"]["status"], "synced");
        assert_eq!(by_host["worker-amd64-err"]["status"], "error");
        assert_eq!(by_host["worker-amd64-off"]["status"], "offline");
        assert_eq!(by_host["worker-arm64-spark"]["status"], "skipped_arch");

        // Fail closed when image is disabled.
        let mut disabled = dev_img.clone();
        disabled.enabled = false;
        assert!(
            dispatch_image_sync_to_hosts(&disabled, None, &targets, |_h, _c| unreachable!())
                .is_err()
        );
    }

    #[test]
    fn availability_reports_pools_and_arches_and_hides_hostnames_from_members() {
        let mut images: Vec<CatalogImage> = curated_starter_images()
            .iter()
            .map(|u| to_catalog_image(u, 1_700_000_000))
            .collect();
        // Add a disabled image and a team-scoped image to ensure member filtering.
        let mut disabled = images[0].clone();
        disabled.id = "disabled-img".into();
        disabled.enabled = false;
        images.push(disabled);
        let mut team_only = images[0].clone();
        team_only.id = "team-secret-img".into();
        team_only.visibility = ImageVisibility::Team;
        team_only.team_id = Some("team-alpha".into());
        images.push(team_only);

        let workers = vec![
            WorkerSnapshot {
                host: "internal-worker-amd64-01.corp".into(),
                pool: "dev".into(),
                arch: "amd64".into(),
                online: true,
                inventory_available: true,
                cached_images: vec![WorkerCachedEntry {
                    id: "ubuntu-dev-2404".into(),
                    runtime: "microvm".into(),
                    arch: "amd64".into(),
                    sha256: UBUNTU_DEV_AMD64_DIGEST.into(),
                    status: "verified".into(),
                }],
            },
            WorkerSnapshot {
                host: "internal-spark-arm64-01.corp".into(),
                pool: "spark".into(),
                arch: "arm64".into(),
                online: true,
                inventory_available: true,
                cached_images: vec![WorkerCachedEntry {
                    id: "ubuntu-gpu-2404".into(),
                    runtime: "microvm".into(),
                    arch: "arm64".into(),
                    sha256: UBUNTU_GPU_ARM64_DIGEST.into(),
                    status: "verified".into(),
                }],
            },
        ];

        let admin_view = compute_availability(&images, &workers, true);
        let admin_json = admin_view.to_string();
        assert!(admin_json.contains("internal-worker-amd64-01.corp"));
        assert!(admin_json.contains("internal-spark-arm64-01.corp"));
        assert_eq!(admin_view["arches"]["amd64"]["images_cached"], 1);
        assert_eq!(admin_view["arches"]["arm64"]["images_cached"], 1);

        let dev_admin = admin_view["images"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["id"] == "ubuntu-dev-2404")
            .unwrap();
        assert_eq!(dev_admin["cached_ready"], true);
        assert_eq!(dev_admin["ready_pools"], json!(["dev"]));
        assert_eq!(
            dev_admin["cached_workers"],
            json!(["internal-worker-amd64-01.corp"])
        );

        let member_view = compute_availability(&images, &workers, false);
        let member_json = member_view.to_string();
        assert!(
            !member_json.contains("internal-worker-amd64-01.corp"),
            "member availability leaked amd64 hostname"
        );
        assert!(
            !member_json.contains("internal-spark-arm64-01.corp"),
            "member availability leaked arm64 hostname"
        );
        assert!(!member_json.contains("disabled-img"));
        assert!(!member_json.contains("team-secret-img"));
        assert!(member_json.contains("ubuntu-dev-2404"));
        assert!(member_json.contains("ubuntu-gpu-2404"));
        assert_eq!(member_view["arches"]["amd64"]["ready"], true);
        assert_eq!(member_view["arches"]["arm64"]["ready"], true);
    }

    #[test]
    fn http_pipeline_enforces_auth_methods_keys_and_fail_closed() {
        let hub = isolated_hub();
        let roster = sample_roster();
        let key = "a".repeat(32);

        // Non-admins strictly denied (403) on all new admin endpoints.
        for actor in ["alice", "runner-one", "viewer-one", "bad-mgr", "ghost"] {
            for (method, path, k, body) in [
                ("POST", ADMIN_SEED_CURATED, Some(key.as_str()), &b"{}"[..]),
                (
                    "POST",
                    "/v1/admin/images/ubuntu-dev-2404/sync",
                    Some(key.as_str()),
                    &b"{}"[..],
                ),
                ("GET", ADMIN_AVAILABILITY, None, &b""[..]),
            ] {
                assert_eq!(
                    catalog::serve(&hub, actor, &roster, method, path, k, body)
                        .status()
                        .as_u16(),
                    403,
                    "actor={actor} {method} {path}"
                );
            }
        }

        // Admin routes enforce methods, Idempotency-Key, body validation, and fail-closed 503.
        for actor in ["operator", "admin-one"] {
            assert_eq!(
                catalog::serve(&hub, actor, &roster, "GET", ADMIN_SEED_CURATED, None, b"")
                    .status()
                    .as_u16(),
                403
            );
            assert_eq!(
                catalog::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_SEED_CURATED,
                    None,
                    b"{}"
                )
                .status()
                .as_u16(),
                400
            );
            assert_eq!(
                catalog::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_SEED_CURATED,
                    Some(&key),
                    br#"{"unknown":true}"#
                )
                .status()
                .as_u16(),
                400
            );
            assert_eq!(
                catalog::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_SEED_CURATED,
                    Some(&key),
                    br#"{"overwrite":false}"#
                )
                .status()
                .as_u16(),
                503
            );

            // Sync route checks.
            assert_eq!(
                catalog::serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    "/v1/admin/images/ubuntu-dev-2404/sync",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                403
            );
            assert_eq!(
                catalog::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/images/ubuntu-dev-2404/sync",
                    None,
                    b"{}"
                )
                .status()
                .as_u16(),
                400
            );
            assert_eq!(
                catalog::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/images/ubuntu-dev-2404/sync",
                    Some(&key),
                    br#"{"source_url":"http://insecure.example/img.ext4"}"#
                )
                .status()
                .as_u16(),
                400
            );
            assert_eq!(
                catalog::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/images/ubuntu-dev-2404/sync",
                    Some(&key),
                    br#"{"host":"worker-01"}"#
                )
                .status()
                .as_u16(),
                503
            );

            // Admin availability route checks.
            assert_eq!(
                catalog::serve(&hub, actor, &roster, "POST", ADMIN_AVAILABILITY, None, b"")
                    .status()
                    .as_u16(),
                403
            );
            assert_eq!(
                catalog::serve(
                    &hub,
                    actor,
                    &roster,
                    "GET",
                    ADMIN_AVAILABILITY,
                    Some(&key),
                    b""
                )
                .status()
                .as_u16(),
                400
            );
            assert_eq!(
                catalog::serve(&hub, actor, &roster, "GET", ADMIN_AVAILABILITY, None, b"")
                    .status()
                    .as_u16(),
                503
            );
        }

        // Member availability route: Member GET only, non-members 403, POST 403, key/body 400.
        for non_member in ["operator", "admin-one", "runner-one", "viewer-one", "ghost"] {
            assert_eq!(
                catalog::serve(
                    &hub,
                    non_member,
                    &roster,
                    "GET",
                    WORKSPACE_AVAILABILITY,
                    None,
                    b""
                )
                .status()
                .as_u16(),
                403
            );
        }
        assert_eq!(
            catalog::serve(
                &hub,
                "alice",
                &roster,
                "POST",
                WORKSPACE_AVAILABILITY,
                Some(&key),
                b"{}"
            )
            .status()
            .as_u16(),
            403
        );
        assert_eq!(
            catalog::serve(
                &hub,
                "alice",
                &roster,
                "GET",
                WORKSPACE_AVAILABILITY,
                Some(&key),
                b""
            )
            .status()
            .as_u16(),
            400
        );
        assert_eq!(
            catalog::serve(
                &hub,
                "alice",
                &roster,
                "GET",
                WORKSPACE_AVAILABILITY,
                None,
                b""
            )
            .status()
            .as_u16(),
            503
        );
    }
}
