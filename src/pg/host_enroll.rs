//! PostgreSQL-backed dynamic per-host join tokens, pending host enrollment
//! queue, approved host registry, and immutable audit log (RC89).
//!
//! Security invariants:
//! - Plaintext join tokens (`cells_jt_v1.<hex>`) are NEVER persisted; only their
//!   SHA-256 hex digest is stored in `cp_join_tokens.token_hash`.
//! - Token TTL is bounded to `300..=86400` seconds and `max_uses` to `1..=32`.
//! - Host approval is atomic and never re-keys an existing host in `cp_hosts`.
//! - All mutations serialize under advisory lock `438496305003` and append to
//!   `cp_host_enroll_audit`.

use super::{Writer, tasks::Error};
use base64::{Engine, engine::general_purpose::STANDARD as B64_STD};
use postgres::Transaction;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env,
    fmt::Write as _,
    fs::File,
    io::Read,
    net::{Ipv4Addr, Ipv6Addr},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Error>;

const ADVISORY_LOCK_KEY: i64 = 438_496_305_003;

pub const TOKEN_PREFIX: &str = "cells_jt_v1.";
pub const MIN_TTL_SECS: u64 = 300;
pub const DEFAULT_TTL_SECS: u64 = 3600;
pub const MAX_TTL_SECS: u64 = 86_400;
pub const MIN_MAX_USES: u16 = 1;
pub const DEFAULT_MAX_USES: u16 = 1;
pub const MAX_MAX_USES: u16 = 32;
pub const DEFAULT_INSTALLER_URL: &str =
    "https://raw.githubusercontent.com/bitop-cells/cells-cli/main/deploy/install-worker.sh";
pub const DEFAULT_SERVER_URL: &str = "https://cells.local:8443";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintTokenRequest {
    pub region: String,
    #[serde(default = "default_zone")]
    pub zone: String,
    pub pool: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub max_uses: Option<u16>,
    #[serde(default)]
    pub server_url: Option<String>,
}

fn default_zone() -> String {
    "a".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinTokenMeta {
    pub id: String,
    pub region: String,
    pub zone: String,
    pub pool: String,
    pub max_uses: u16,
    pub uses_count: u16,
    pub expires_at: u64,
    pub created_by: String,
    pub revoked_at: Option<u64>,
    pub created_at: u64,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedJoinToken {
    pub token_id: String,
    pub token: String,
    pub expires_at: u64,
    pub region: String,
    pub zone: String,
    pub pool: String,
    pub max_uses: u16,
    pub install_command: String,
    pub join_command: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollHostRequest {
    pub token: String,
    pub host: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub pool: Option<String>,
    pub arch: String,
    #[serde(default)]
    pub runtimes: Vec<String>,
    #[serde(default)]
    pub public_key_b64: String,
    #[serde(default)]
    pub wg_public_key: Option<String>,
    #[serde(default)]
    pub wg_endpoint: Option<String>,
    #[serde(default)]
    pub capabilities: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHostRecord {
    pub host: String,
    pub region: String,
    pub zone: String,
    pub pool: String,
    pub arch: String,
    pub runtimes: Vec<String>,
    pub public_key_b64: String,
    pub wg_public_key: Option<String>,
    pub wg_endpoint: Option<String>,
    pub capabilities: Value,
    pub state: String,
    pub token_id: String,
    pub requested_at: u64,
    pub decided_at: Option<u64>,
    pub decided_by: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedHostRecord {
    pub host: String,
    pub region: String,
    pub zone: String,
    pub pool: String,
    pub arch: String,
    pub trust: String,
    pub cert_fingerprint: Option<String>,
    pub enabled: bool,
    pub approved_by: String,
    pub approved_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApproveHostRequest {
    #[serde(default)]
    pub trust: Option<String>,
    #[serde(default)]
    pub cert_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectHostRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

fn now_secs() -> Result<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    i64::try_from(secs).map_err(|_| Error::Unavailable)
}

fn as_u64(v: i64) -> Result<u64> {
    u64::try_from(v).map_err(|_| Error::Unavailable)
}

fn as_u16(v: i16) -> Result<u16> {
    u16::try_from(v).map_err(|_| Error::Unavailable)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn hash_join_token(plaintext: &str) -> String {
    hex_encode(&Sha256::digest(plaintext.as_bytes()))
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|_| Error::Unavailable)?;
    Ok(buf)
}

/// Generate a fresh high-entropy join token (`cells_jt_v1.<64-hex>`), its ID
/// (`jt_<32-hex>`), and its SHA-256 hex digest.
pub fn generate_join_token() -> Result<(String, String, String)> {
    let id_bytes: [u8; 16] = random_bytes()?;
    let secret_bytes: [u8; 32] = random_bytes()?;
    let id = format!("jt_{}", hex_encode(&id_bytes));
    let token = format!("{TOKEN_PREFIX}{}", hex_encode(&secret_bytes));
    let token_hash = hash_join_token(&token);
    Ok((id, token, token_hash))
}

pub fn valid_label(s: &str, max_len: usize) -> bool {
    if s.is_empty() || s.len() > max_len {
        return false;
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub fn valid_token_id(id: &str) -> bool {
    valid_label(id, 64)
}

pub fn valid_plaintext_token(token: &str) -> bool {
    let Some(hex) = token.strip_prefix(TOKEN_PREFIX) else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn valid_arch(arch: &str) -> bool {
    matches!(arch, "amd64" | "arm64")
}

pub fn valid_runtime(rt: &str) -> bool {
    matches!(rt, "microvm" | "container")
}

pub fn valid_fingerprint(fp: &str) -> bool {
    fp.len() == 64
        && fp
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn valid_public_key_b64(raw: &str) -> bool {
    if raw.is_empty() {
        return true;
    }
    if raw.len() > 4096 || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    B64_STD.decode(raw).is_ok_and(|decoded| !decoded.is_empty())
}

pub fn valid_wg_pubkey(key: &str) -> bool {
    if key.len() != 44 {
        return false;
    }
    B64_STD
        .decode(key)
        .is_ok_and(|decoded| decoded.len() == 32 && B64_STD.encode(&decoded) == key)
}

pub fn valid_wg_endpoint(ep: &str) -> bool {
    if ep.len() < 3 || ep.len() > 260 || ep.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let (host, port_str) = if let Some(rest) = ep.strip_prefix('[') {
        let Some((v6, port)) = rest.split_once("]:") else {
            return false;
        };
        if v6.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        (v6, port)
    } else {
        let Some((h, port)) = ep.rsplit_once(':') else {
            return false;
        };
        let is_v4 = h.parse::<Ipv4Addr>().is_ok_and(|ip| ip.to_string() == h);
        let is_dns = !h.is_empty()
            && h.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !is_v4 && !is_dns {
            return false;
        }
        (h, port)
    };
    !host.is_empty()
        && port_str
            .parse::<u16>()
            .ok()
            .is_some_and(|p| p > 0 && p.to_string() == port_str)
}

pub fn valid_safe_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 256 {
        return false;
    }
    if raw.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(
                b,
                b'\'' | b'"' | b'`' | b'$' | b'\\' | b';' | b'|' | b'&' | b'<' | b'>'
            )
    }) {
        return false;
    }
    if raw.contains('@') || raw.contains('?') || raw.contains('#') || raw.contains("..") {
        return false;
    }
    if let Some(rest) = raw.strip_prefix("https://") {
        !rest.is_empty()
    } else if let Some(rest) = raw.strip_prefix("http://") {
        let host = rest.split('/').next().unwrap_or("");
        host == "localhost"
            || host.starts_with("localhost:")
            || host == "127.0.0.1"
            || host.starts_with("127.0.0.1:")
            || host == "[::1]"
            || host.starts_with("[::1]:")
    } else {
        false
    }
}

pub fn derive_key_fingerprint(public_key_b64: &str) -> Option<String> {
    if public_key_b64.is_empty() {
        return None;
    }
    let decoded = B64_STD.decode(public_key_b64).ok()?;
    if decoded.is_empty() {
        return None;
    }
    Some(hex_encode(&Sha256::digest(&decoded)))
}

pub fn build_install_commands(
    installer_url: &str,
    server_url: &str,
    token: &str,
    region: &str,
    zone: &str,
    pool: &str,
) -> (String, String) {
    let trimmed_server = server_url.trim_end_matches('/');
    let install_command = format!(
        "curl -fsSL {installer_url} | sudo sh -s -- --server {trimmed_server} --token {token} --region {region} --zone {zone} --pool {pool}"
    );
    let join_command = format!(
        "cells-ctl join --server {trimmed_server} --token {token} --region {region} --zone {zone} --pool {pool} --enroll"
    );
    (install_command, join_command)
}

fn resolved_server_url(requested: Option<&str>) -> Result<String> {
    let candidate = if let Some(url) = requested {
        url.to_owned()
    } else if let Ok(v) = env::var("CELLS_PUBLIC_URL") {
        v
    } else if let Ok(v) = env::var("CELLS_API_URL") {
        v
    } else {
        DEFAULT_SERVER_URL.to_owned()
    };
    let trimmed = candidate.trim().trim_end_matches('/').to_owned();
    if !valid_safe_url(&trimmed) {
        return Err(Error::Invalid);
    }
    Ok(trimmed)
}

fn resolved_installer_url() -> String {
    env::var("CELLS_INSTALLER_URL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| valid_safe_url(s))
        .unwrap_or_else(|| DEFAULT_INSTALLER_URL.to_owned())
}

fn record_audit(
    tx: &mut Transaction<'_>,
    actor: &str,
    action: &str,
    kind: &str,
    id: &str,
    summary: &str,
    ts: i64,
) -> Result<()> {
    let truncated: String = summary.chars().take(400).collect();
    tx.execute(
        "INSERT INTO cp_host_enroll_audit
            (actor, action, resource_kind, resource_id, summary, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
        &[&actor, &action, &kind, &id, &truncated, &ts],
    )?;
    Ok(())
}

fn token_meta_from_row(row: &postgres::Row, now: i64) -> Result<JoinTokenMeta> {
    let max_uses = as_u16(row.try_get("max_uses")?)?;
    let uses_count = as_u16(row.try_get("uses_count")?)?;
    let expires_raw: i64 = row.try_get("expires_at")?;
    let revoked_raw: Option<i64> = row.try_get("revoked_at")?;
    let active = revoked_raw.is_none() && expires_raw > now && uses_count < max_uses;
    Ok(JoinTokenMeta {
        id: row.try_get("id")?,
        region: row.try_get("region")?,
        zone: row.try_get("zone")?,
        pool: row.try_get("pool")?,
        max_uses,
        uses_count,
        expires_at: as_u64(expires_raw)?,
        created_by: row.try_get("created_by")?,
        revoked_at: revoked_raw.map(as_u64).transpose()?,
        created_at: as_u64(row.try_get("created_at")?)?,
        active,
    })
}

const PENDING_SELECT: &str = "
    host, region, zone, pool, arch,
    runtimes::text AS runtimes_text,
    public_key_b64, wg_public_key, wg_endpoint,
    capabilities::text AS capabilities_text,
    state, token_id, requested_at, decided_at, decided_by
";

fn pending_from_row(row: &postgres::Row) -> Result<PendingHostRecord> {
    let runtimes_text: String = row.try_get("runtimes_text")?;
    let capabilities_text: String = row.try_get("capabilities_text")?;
    let runtimes: Vec<String> =
        serde_json::from_str(&runtimes_text).map_err(|_| Error::Unavailable)?;
    let capabilities: Value =
        serde_json::from_str(&capabilities_text).map_err(|_| Error::Unavailable)?;
    let decided_at: Option<i64> = row.try_get("decided_at")?;
    Ok(PendingHostRecord {
        host: row.try_get("host")?,
        region: row.try_get("region")?,
        zone: row.try_get("zone")?,
        pool: row.try_get("pool")?,
        arch: row.try_get("arch")?,
        runtimes,
        public_key_b64: row.try_get("public_key_b64")?,
        wg_public_key: row.try_get("wg_public_key")?,
        wg_endpoint: row.try_get("wg_endpoint")?,
        capabilities,
        state: row.try_get("state")?,
        token_id: row.try_get("token_id")?,
        requested_at: as_u64(row.try_get("requested_at")?)?,
        decided_at: decided_at.map(as_u64).transpose()?,
        decided_by: row.try_get("decided_by")?,
    })
}

fn approved_host_from_row(row: &postgres::Row) -> Result<ApprovedHostRecord> {
    Ok(ApprovedHostRecord {
        host: row.try_get("host")?,
        region: row.try_get("region")?,
        zone: row.try_get("zone")?,
        pool: row.try_get("pool")?,
        arch: row.try_get("arch")?,
        trust: row.try_get("trust")?,
        cert_fingerprint: row.try_get("cert_fingerprint")?,
        enabled: row.try_get("enabled")?,
        approved_by: row.try_get("approved_by")?,
        approved_at: as_u64(row.try_get("approved_at")?)?,
        updated_at: as_u64(row.try_get("updated_at")?)?,
    })
}

fn validate_mint_request(req: &MintTokenRequest) -> Result<(u64, u16, String)> {
    if !valid_label(&req.region, 32) || !valid_label(&req.zone, 32) || !valid_label(&req.pool, 48) {
        return Err(Error::Invalid);
    }
    let ttl = req.ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
    if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&ttl) {
        return Err(Error::Invalid);
    }
    let max_uses = req.max_uses.unwrap_or(DEFAULT_MAX_USES);
    if !(MIN_MAX_USES..=MAX_MAX_USES).contains(&max_uses) {
        return Err(Error::Invalid);
    }
    let server_url = resolved_server_url(req.server_url.as_deref())?;
    Ok((ttl, max_uses, server_url))
}

fn validate_enroll_request(req: &EnrollHostRequest) -> Result<(String, String)> {
    if !valid_plaintext_token(&req.token) || !valid_label(&req.host, 64) || !valid_arch(&req.arch) {
        return Err(Error::Invalid);
    }
    if req.runtimes.len() > 8 || req.runtimes.iter().any(|r| !valid_runtime(r)) {
        return Err(Error::Invalid);
    }
    if !valid_public_key_b64(&req.public_key_b64) {
        return Err(Error::Invalid);
    }
    if let Some(pk) = &req.wg_public_key
        && !valid_wg_pubkey(pk)
    {
        return Err(Error::Invalid);
    }
    if let Some(ep) = &req.wg_endpoint
        && !valid_wg_endpoint(ep)
    {
        return Err(Error::Invalid);
    }
    if let Some(r) = &req.region
        && !valid_label(r, 32)
    {
        return Err(Error::Invalid);
    }
    if let Some(z) = &req.zone
        && !valid_label(z, 32)
    {
        return Err(Error::Invalid);
    }
    if let Some(p) = &req.pool
        && !valid_label(p, 48)
    {
        return Err(Error::Invalid);
    }
    let runtimes_json = serde_json::to_string(&req.runtimes).map_err(|_| Error::Invalid)?;
    let capabilities = req.capabilities.clone().unwrap_or_else(|| json!({}));
    if !capabilities.is_object() && !capabilities.is_array() {
        return Err(Error::Invalid);
    }
    let capabilities_json = serde_json::to_string(&capabilities).map_err(|_| Error::Invalid)?;
    if capabilities_json.len() > 16_384 {
        return Err(Error::Invalid);
    }
    Ok((runtimes_json, capabilities_json))
}

/// Optional WireGuard peer registration during host approval when `cp_wg_peers`
/// is installed (under `net-plane`) and the host supplied a valid WG public key.
fn maybe_register_wg_peer(
    tx: &mut Transaction<'_>,
    actor: &str,
    pending: &PendingHostRecord,
    ts: i64,
) -> Result<bool> {
    let Some(wg_pubkey) = pending.wg_public_key.as_deref() else {
        return Ok(false);
    };
    let wg_table_exists: bool = tx
        .query_one("SELECT to_regclass('cp_wg_peers') IS NOT NULL", &[])?
        .get(0);
    if !wg_table_exists {
        return Ok(false);
    }

    let existing_mesh_ip: Option<String> = tx
        .query_opt(
            "SELECT mesh_ip FROM cp_wg_peers WHERE host = $1",
            &[&pending.host],
        )?
        .map(|row| row.get(0));

    let mesh_ip = if let Some(ip) = existing_mesh_ip {
        ip
    } else {
        let rows = tx.query("SELECT mesh_ip FROM cp_wg_peers", &[])?;
        let mut used = BTreeSet::new();
        let mut prefix = "10.100.0".to_owned();
        for row in &rows {
            let ip: String = row.get(0);
            if let Some((p, _)) = ip.rsplit_once('.')
                && used.is_empty()
                && p.split('.').count() == 3
            {
                prefix = p.to_owned();
            }
            used.insert(ip);
        }
        let mut allocated = None;
        for octet in 1u8..=254u8 {
            let candidate = format!("{prefix}.{octet}");
            if !used.contains(&candidate) {
                allocated = Some(candidate);
                break;
            }
        }
        allocated.ok_or(Error::Full)?
    };

    let allowed_ips =
        serde_json::to_string(&vec![format!("{mesh_ip}/32")]).map_err(|_| Error::Unavailable)?;
    let direct_routing = pending.wg_endpoint.is_some();

    tx.execute(
        "INSERT INTO cp_wg_peers
            (host, region, zone, pool, public_key, endpoint, mesh_ip, allowed_ips,
             last_handshake_at, rtt_ms, direct_routing_enabled, status, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, NULL, $9, 'pending', $10)
         ON CONFLICT (host) DO UPDATE SET
            region = EXCLUDED.region,
            zone = EXCLUDED.zone,
            pool = EXCLUDED.pool,
            endpoint = COALESCE(EXCLUDED.endpoint, cp_wg_peers.endpoint),
            direct_routing_enabled = EXCLUDED.direct_routing_enabled,
            updated_at = EXCLUDED.updated_at",
        &[
            &pending.host,
            &pending.region,
            &pending.zone,
            &pending.pool,
            &wg_pubkey,
            &pending.wg_endpoint,
            &mesh_ip,
            &allowed_ips,
            &direct_routing,
            &ts,
        ],
    )?;

    let net_audit_exists: bool = tx
        .query_one("SELECT to_regclass('cp_net_audit') IS NOT NULL", &[])?
        .get(0);
    if net_audit_exists {
        tx.execute(
            "INSERT INTO cp_net_audit (resource_kind, resource_id, action, actor)
             VALUES ('wg_peer', $1, 'upsert', $2)",
            &[&pending.host, &actor],
        )?;
    }

    Ok(true)
}

impl Writer {
    fn enroll_tx<T>(&self, f: impl FnOnce(&mut Transaction<'_>, i64) -> Result<T>) -> Result<T> {
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let mut tx = db.transaction()?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        let ts = now_secs()?;
        let out = f(&mut tx, ts)?;
        tx.commit()?;
        Ok(out)
    }

    pub fn mint_join_token(&self, actor: &str, req: &MintTokenRequest) -> Result<MintedJoinToken> {
        if !valid_label(actor, 64) {
            return Err(Error::Invalid);
        }
        let (ttl, max_uses, server_url) = validate_mint_request(req)?;
        let (token_id, token, token_hash) = generate_join_token()?;
        let installer_url = resolved_installer_url();

        self.enroll_tx(|tx, ts| {
            let ttl_i64 = i64::try_from(ttl).map_err(|_| Error::Invalid)?;
            let expires_at = ts.checked_add(ttl_i64).ok_or(Error::Invalid)?;
            let max_uses_i16 = i16::try_from(max_uses).map_err(|_| Error::Invalid)?;

            tx.execute(
                "INSERT INTO cp_join_tokens
                    (id, token_hash, region, zone, pool, max_uses, uses_count,
                     expires_at, created_by, revoked_at, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, 0, $7, $8, NULL, $9)",
                &[
                    &token_id,
                    &token_hash,
                    &req.region,
                    &req.zone,
                    &req.pool,
                    &max_uses_i16,
                    &expires_at,
                    &actor,
                    &ts,
                ],
            )?;
            record_audit(
                tx,
                actor,
                "mint_token",
                "join_token",
                &token_id,
                &format!(
                    "minted join token {token_id} for {}/{}/{} ttl={}s max_uses={max_uses}",
                    req.region, req.zone, req.pool, ttl
                ),
                ts,
            )?;

            let (install_command, join_command) = build_install_commands(
                &installer_url,
                &server_url,
                &token,
                &req.region,
                &req.zone,
                &req.pool,
            );
            Ok(MintedJoinToken {
                token_id,
                token,
                expires_at: as_u64(expires_at)?,
                region: req.region.clone(),
                zone: req.zone.clone(),
                pool: req.pool.clone(),
                max_uses,
                install_command,
                join_command,
            })
        })
    }

    pub fn list_join_tokens(&self) -> Result<Vec<JoinTokenMeta>> {
        self.enroll_tx(|tx, ts| {
            let rows = tx.query(
                "SELECT id, region, zone, pool, max_uses, uses_count,
                        expires_at, created_by, revoked_at, created_at
                 FROM cp_join_tokens
                 ORDER BY created_at DESC, id ASC
                 LIMIT 200",
                &[],
            )?;
            rows.iter()
                .map(|row| token_meta_from_row(row, ts))
                .collect()
        })
    }

    pub fn revoke_join_token(&self, actor: &str, token_id: &str) -> Result<bool> {
        if !valid_label(actor, 64) || !valid_token_id(token_id) {
            return Err(Error::Invalid);
        }
        self.enroll_tx(|tx, ts| {
            let Some(row) = tx.query_opt(
                "SELECT revoked_at FROM cp_join_tokens WHERE id = $1 FOR UPDATE",
                &[&token_id],
            )?
            else {
                return Ok(false);
            };
            let already_revoked: Option<i64> = row.get(0);
            if already_revoked.is_none() {
                tx.execute(
                    "UPDATE cp_join_tokens SET revoked_at = $2 WHERE id = $1",
                    &[&token_id, &ts],
                )?;
                record_audit(
                    tx,
                    actor,
                    "revoke_token",
                    "join_token",
                    token_id,
                    &format!("revoked join token {token_id}"),
                    ts,
                )?;
            }
            Ok(true)
        })
    }

    pub fn enroll_host(&self, actor: &str, req: &EnrollHostRequest) -> Result<PendingHostRecord> {
        if !valid_label(actor, 64) {
            return Err(Error::Invalid);
        }
        let (runtimes_json, capabilities_json) = validate_enroll_request(req)?;
        let token_hash = hash_join_token(&req.token);

        self.enroll_tx(|tx, ts| {
            let Some(tok_row) = tx.query_opt(
                "SELECT id, region, zone, pool, max_uses, uses_count, expires_at, revoked_at
                 FROM cp_join_tokens
                 WHERE token_hash = $1
                 FOR UPDATE",
                &[&token_hash],
            )?
            else {
                return Err(Error::Denied);
            };

            let token_id: String = tok_row.try_get("id")?;
            let tok_region: String = tok_row.try_get("region")?;
            let tok_zone: String = tok_row.try_get("zone")?;
            let tok_pool: String = tok_row.try_get("pool")?;
            let max_uses: i16 = tok_row.try_get("max_uses")?;
            let uses_count: i16 = tok_row.try_get("uses_count")?;
            let expires_at: i64 = tok_row.try_get("expires_at")?;
            let revoked_at: Option<i64> = tok_row.try_get("revoked_at")?;

            if revoked_at.is_some() || expires_at <= ts || uses_count >= max_uses {
                return Err(Error::Denied);
            }

            if req.region.as_deref().is_some_and(|r| r != tok_region)
                || req.zone.as_deref().is_some_and(|z| z != tok_zone)
                || req.pool.as_deref().is_some_and(|p| p != tok_pool)
            {
                return Err(Error::Invalid);
            }

            // Never allow re-enrollment to overwrite or re-key an already approved host.
            let already_approved_host = tx
                .query_opt("SELECT 1 FROM cp_hosts WHERE host = $1", &[&req.host])?
                .is_some();
            if already_approved_host {
                return Err(Error::Conflict);
            }

            if let Some(existing_pending) = tx.query_opt(
                "SELECT state FROM cp_pending_hosts WHERE host = $1 FOR UPDATE",
                &[&req.host],
            )? {
                let state: String = existing_pending.get(0);
                if state == "approved" {
                    return Err(Error::Conflict);
                }
            }

            let updated = tx.execute(
                "UPDATE cp_join_tokens
                 SET uses_count = uses_count + 1
                 WHERE id = $1 AND revoked_at IS NULL AND expires_at > $2 AND uses_count < max_uses",
                &[&token_id, &ts],
            )?;
            if updated != 1 {
                return Err(Error::Denied);
            }

            let row = tx.query_one(
                &format!(
                    "INSERT INTO cp_pending_hosts
                        (host, region, zone, pool, arch, runtimes, public_key_b64,
                         wg_public_key, wg_endpoint, capabilities, state, token_id,
                         requested_at, decided_at, decided_by)
                     VALUES ($1, $2, $3, $4, $5, $6::text::jsonb, $7, $8, $9, $10::text::jsonb,
                             'pending', $11, $12, NULL, NULL)
                     ON CONFLICT (host) DO UPDATE SET
                        region = EXCLUDED.region,
                        zone = EXCLUDED.zone,
                        pool = EXCLUDED.pool,
                        arch = EXCLUDED.arch,
                        runtimes = EXCLUDED.runtimes,
                        public_key_b64 = EXCLUDED.public_key_b64,
                        wg_public_key = EXCLUDED.wg_public_key,
                        wg_endpoint = EXCLUDED.wg_endpoint,
                        capabilities = EXCLUDED.capabilities,
                        state = 'pending',
                        token_id = EXCLUDED.token_id,
                        requested_at = EXCLUDED.requested_at,
                        decided_at = NULL,
                        decided_by = NULL
                     RETURNING {PENDING_SELECT}"
                ),
                &[
                    &req.host,
                    &tok_region,
                    &tok_zone,
                    &tok_pool,
                    &req.arch,
                    &runtimes_json,
                    &req.public_key_b64,
                    &req.wg_public_key,
                    &req.wg_endpoint,
                    &capabilities_json,
                    &token_id,
                    &ts,
                ],
            )?;

            record_audit(
                tx,
                actor,
                "enroll",
                "host",
                &req.host,
                &format!(
                    "enrolled pending host {} ({}/{}/{}) via token {}",
                    req.host, tok_region, tok_zone, tok_pool, token_id
                ),
                ts,
            )?;

            pending_from_row(&row)
        })
    }

    pub fn list_pending_hosts(&self) -> Result<Vec<PendingHostRecord>> {
        self.enroll_tx(|tx, _| {
            let rows = tx.query(
                &format!(
                    "SELECT {PENDING_SELECT}
                     FROM cp_pending_hosts
                     ORDER BY CASE WHEN state = 'pending' THEN 0 ELSE 1 END,
                              requested_at DESC, host ASC
                     LIMIT 200"
                ),
                &[],
            )?;
            rows.iter().map(pending_from_row).collect()
        })
    }

    pub fn approve_host(
        &self,
        actor: &str,
        host: &str,
        opts: &ApproveHostRequest,
    ) -> Result<(PendingHostRecord, ApprovedHostRecord, bool)> {
        if !valid_label(actor, 64) || !valid_label(host, 64) {
            return Err(Error::Invalid);
        }
        let trust = opts.trust.as_deref().unwrap_or("private");
        if !valid_label(trust, 32) {
            return Err(Error::Invalid);
        }
        if let Some(fp) = opts.cert_fingerprint.as_deref()
            && !valid_fingerprint(fp)
        {
            return Err(Error::Invalid);
        }

        self.enroll_tx(|tx, ts| {
            let Some(pending_row) = tx.query_opt(
                &format!(
                    "SELECT {PENDING_SELECT}
                     FROM cp_pending_hosts
                     WHERE host = $1
                     FOR UPDATE"
                ),
                &[&host],
            )?
            else {
                return Err(Error::Unknown);
            };
            let pending = pending_from_row(&pending_row)?;
            if pending.state != "pending" {
                return Err(Error::Conflict);
            }

            let derived_fp = opts
                .cert_fingerprint
                .clone()
                .or_else(|| derive_key_fingerprint(&pending.public_key_b64));

            // Enforce zero re-keying of existing hosts: if the host already exists
            // in cp_hosts with a recorded fingerprint, reject any different fingerprint.
            if let Some(existing_host) = tx.query_opt(
                "SELECT cert_fingerprint FROM cp_hosts WHERE host = $1 FOR UPDATE",
                &[&host],
            )? {
                let existing_fp: Option<String> = existing_host.get(0);
                if let (Some(cur), Some(next)) = (&existing_fp, &derived_fp)
                    && cur != next
                {
                    return Err(Error::Conflict);
                }
            }

            let updated_pending_row = tx.query_one(
                &format!(
                    "UPDATE cp_pending_hosts
                     SET state = 'approved', decided_at = $2, decided_by = $3
                     WHERE host = $1 AND state = 'pending'
                     RETURNING {PENDING_SELECT}"
                ),
                &[&host, &ts, &actor],
            )?;
            let updated_pending = pending_from_row(&updated_pending_row)?;

            let approved_row = tx.query_one(
                "INSERT INTO cp_hosts
                    (host, region, zone, pool, arch, trust, cert_fingerprint,
                     enabled, approved_by, approved_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, $8, $9, $9)
                 ON CONFLICT (host) DO UPDATE SET
                    region = EXCLUDED.region,
                    zone = EXCLUDED.zone,
                    pool = EXCLUDED.pool,
                    arch = EXCLUDED.arch,
                    trust = EXCLUDED.trust,
                    cert_fingerprint = COALESCE(cp_hosts.cert_fingerprint, EXCLUDED.cert_fingerprint),
                    enabled = TRUE,
                    updated_at = EXCLUDED.updated_at
                 RETURNING host, region, zone, pool, arch, trust, cert_fingerprint,
                           enabled, approved_by, approved_at, updated_at",
                &[
                    &updated_pending.host,
                    &updated_pending.region,
                    &updated_pending.zone,
                    &updated_pending.pool,
                    &updated_pending.arch,
                    &trust,
                    &derived_fp,
                    &actor,
                    &ts,
                ],
            )?;
            let approved = approved_host_from_row(&approved_row)?;

            let wg_registered = maybe_register_wg_peer(tx, actor, &updated_pending, ts)?;

            record_audit(
                tx,
                actor,
                "approve",
                "host",
                host,
                &format!(
                    "approved host {host} in {}/{}/{} wg_registered={wg_registered}",
                    approved.region, approved.zone, approved.pool
                ),
                ts,
            )?;

            Ok((updated_pending, approved, wg_registered))
        })
    }

    pub fn reject_host(
        &self,
        actor: &str,
        host: &str,
        reason: Option<&str>,
    ) -> Result<PendingHostRecord> {
        if !valid_label(actor, 64) || !valid_label(host, 64) {
            return Err(Error::Invalid);
        }
        let note = reason.unwrap_or("").trim();
        if note.len() > 256 || note.bytes().any(|b| b.is_ascii_control()) {
            return Err(Error::Invalid);
        }

        self.enroll_tx(|tx, ts| {
            let Some(row) = tx.query_opt(
                "SELECT state FROM cp_pending_hosts WHERE host = $1 FOR UPDATE",
                &[&host],
            )?
            else {
                return Err(Error::Unknown);
            };
            let state: String = row.get(0);
            if state != "pending" {
                return Err(Error::Conflict);
            }
            let updated_row = tx.query_one(
                &format!(
                    "UPDATE cp_pending_hosts
                     SET state = 'rejected', decided_at = $2, decided_by = $3
                     WHERE host = $1 AND state = 'pending'
                     RETURNING {PENDING_SELECT}"
                ),
                &[&host, &ts, &actor],
            )?;
            let updated = pending_from_row(&updated_row)?;
            let summary = if note.is_empty() {
                format!("rejected host {host}")
            } else {
                format!("rejected host {host}: {note}")
            };
            record_audit(tx, actor, "reject", "host", host, &summary, ts)?;
            Ok(updated)
        })
    }

    pub fn list_approved_hosts(&self) -> Result<Vec<ApprovedHostRecord>> {
        self.enroll_tx(|tx, _| {
            let rows = tx.query(
                "SELECT host, region, zone, pool, arch, trust, cert_fingerprint,
                        enabled, approved_by, approved_at, updated_at
                 FROM cp_hosts
                 ORDER BY host ASC
                 LIMIT 500",
                &[],
            )?;
            rows.iter().map(approved_host_from_row).collect()
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn token_generation_hashing_and_validation_invariants() {
        let (id1, tok1, hash1) = generate_join_token().unwrap();
        let (id2, tok2, hash2) = generate_join_token().unwrap();
        assert_ne!(id1, id2);
        assert_ne!(tok1, tok2);
        assert_ne!(hash1, hash2);

        assert!(valid_token_id(&id1));
        assert!(valid_plaintext_token(&tok1));
        assert_eq!(hash_join_token(&tok1), hash1);
        assert_eq!(hash1.len(), 64);
        assert_ne!(hash1, tok1);

        assert!(!valid_plaintext_token(""));
        assert!(!valid_plaintext_token("cells_jt_v1.short"));
        assert!(!valid_plaintext_token(&format!(
            "cells_jt_v1.{}",
            "G".repeat(64)
        )));
        assert!(!valid_plaintext_token(&format!(
            "cells_jt_v2.{}",
            "a".repeat(64)
        )));
    }

    #[test]
    fn mint_and_enroll_validators_reject_invalid_inputs() {
        let valid_mint = MintTokenRequest {
            region: "homelab".into(),
            zone: "lan".into(),
            pool: "coders".into(),
            ttl_secs: Some(3600),
            max_uses: Some(4),
            server_url: Some("https://cells.bitop.dev:8443".into()),
        };
        assert!(validate_mint_request(&valid_mint).is_ok());

        for bad_ttl in [0, 60, 299, 86_401, u64::MAX] {
            let mut r = valid_mint.clone();
            r.ttl_secs = Some(bad_ttl);
            assert!(validate_mint_request(&r).is_err());
        }
        for bad_uses in [0, 33, 100] {
            let mut r = valid_mint.clone();
            r.max_uses = Some(bad_uses);
            assert!(validate_mint_request(&r).is_err());
        }
        for bad_url in [
            "http://cells.bitop.dev:8443",
            "https://cells.bitop.dev:8443;rm -rf /",
            "https://cells.bitop.dev:8443?x=1",
            "ftp://cells.bitop.dev",
        ] {
            let mut r = valid_mint.clone();
            r.server_url = Some(bad_url.into());
            assert!(validate_mint_request(&r).is_err());
        }

        let wg_key = B64_STD.encode([9u8; 32]);
        assert!(valid_wg_pubkey(&wg_key));
        assert!(!valid_wg_pubkey("invalid"));
        assert!(valid_wg_endpoint("203.0.113.10:51820"));
        assert!(valid_wg_endpoint("[2001:db8::1]:51820"));
        assert!(!valid_wg_endpoint("203.0.113.10:0"));
        assert!(!valid_wg_endpoint("203.0.113.10:51820\nPostUp=bad"));

        let pub_b64 = B64_STD.encode(b"test-ed25519-public-key-bytes");
        let fp = derive_key_fingerprint(&pub_b64).unwrap();
        assert!(valid_fingerprint(&fp));
        assert_eq!(derive_key_fingerprint(""), None);

        let (install_cmd, join_cmd) = build_install_commands(
            DEFAULT_INSTALLER_URL,
            "https://cells.bitop.dev:8443/",
            "cells_jt_v1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "homelab",
            "lan",
            "coders",
        );
        assert!(install_cmd.starts_with("curl -fsSL https://"));
        assert!(install_cmd.contains("| sudo sh -s -- --server https://cells.bitop.dev:8443"));
        assert!(join_cmd.starts_with("cells-ctl join --server https://cells.bitop.dev:8443"));
        assert!(join_cmd.ends_with("--enroll"));
    }

    pub(crate) fn test_host_enroll(writer: &Writer) {
        let minted = writer
            .mint_join_token(
                "operator",
                &MintTokenRequest {
                    region: "homelab".into(),
                    zone: "lan".into(),
                    pool: "coders".into(),
                    ttl_secs: Some(600),
                    max_uses: Some(2),
                    server_url: Some("https://cells.bitop.dev:8443".into()),
                },
            )
            .unwrap();
        assert!(valid_plaintext_token(&minted.token));
        assert!(minted.install_command.contains(&minted.token));
        assert!(minted.join_command.contains(&minted.token));

        // Plaintext token must never be stored in cp_join_tokens.
        let stored_hash: String = writer
            .0
            .lock()
            .unwrap()
            .query_one(
                "SELECT token_hash FROM cp_join_tokens WHERE id = $1",
                &[&minted.token_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(stored_hash, hash_join_token(&minted.token));
        assert_ne!(stored_hash, minted.token);

        let tokens = writer.list_join_tokens().unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].id, minted.token_id);
        assert!(tokens[0].active);
        assert_eq!(tokens[0].uses_count, 0);

        let wg_key = B64_STD.encode([11u8; 32]);
        let pub_b64 = B64_STD.encode(b"worker-host-spki-pubkey");
        let pending = writer
            .enroll_host(
                "operator",
                &EnrollHostRequest {
                    token: minted.token.clone(),
                    host: "worker-01".into(),
                    region: Some("homelab".into()),
                    zone: Some("lan".into()),
                    pool: Some("coders".into()),
                    arch: "amd64".into(),
                    runtimes: vec!["microvm".into(), "container".into()],
                    public_key_b64: pub_b64.clone(),
                    wg_public_key: Some(wg_key.clone()),
                    wg_endpoint: Some("10.10.10.21:51820".into()),
                    capabilities: Some(json!({"kvm": true, "cgroup_v2": true})),
                },
            )
            .unwrap();
        assert_eq!(pending.host, "worker-01");
        assert_eq!(pending.state, "pending");
        assert_eq!(pending.token_id, minted.token_id);

        // Approve worker-01 -> creates cp_hosts row and optional WG peer.
        let (decided, approved, _wg) = writer
            .approve_host("operator", "worker-01", &ApproveHostRequest::default())
            .unwrap();
        assert_eq!(decided.state, "approved");
        assert_eq!(approved.host, "worker-01");
        assert_eq!(approved.cert_fingerprint, derive_key_fingerprint(&pub_b64));

        // Re-enrolling an already approved host must be rejected (zero re-keying).
        let re_enroll = writer.enroll_host(
            "operator",
            &EnrollHostRequest {
                token: minted.token.clone(),
                host: "worker-01".into(),
                region: None,
                zone: None,
                pool: None,
                arch: "amd64".into(),
                runtimes: vec!["microvm".into()],
                public_key_b64: B64_STD.encode(b"different-key"),
                wg_public_key: None,
                wg_endpoint: None,
                capabilities: None,
            },
        );
        assert!(matches!(re_enroll, Err(Error::Conflict)));

        // Enroll a second host and reject it.
        let pending2 = writer
            .enroll_host(
                "operator",
                &EnrollHostRequest {
                    token: minted.token.clone(),
                    host: "worker-02".into(),
                    region: None,
                    zone: None,
                    pool: None,
                    arch: "arm64".into(),
                    runtimes: vec!["container".into()],
                    public_key_b64: String::new(),
                    wg_public_key: None,
                    wg_endpoint: None,
                    capabilities: None,
                },
            )
            .unwrap();
        assert_eq!(pending2.state, "pending");

        // Token max_uses=2 is now exhausted -> 3rd enrollment must fail.
        let exhausted = writer.enroll_host(
            "operator",
            &EnrollHostRequest {
                token: minted.token.clone(),
                host: "worker-03".into(),
                region: None,
                zone: None,
                pool: None,
                arch: "amd64".into(),
                runtimes: vec![],
                public_key_b64: String::new(),
                wg_public_key: None,
                wg_endpoint: None,
                capabilities: None,
            },
        );
        assert!(matches!(exhausted, Err(Error::Denied)));

        let rejected = writer
            .reject_host("operator", "worker-02", Some("unverified hardware"))
            .unwrap();
        assert_eq!(rejected.state, "rejected");

        // Revoking a token marks it inactive and blocks further enrollments.
        let minted2 = writer
            .mint_join_token(
                "operator",
                &MintTokenRequest {
                    region: "homelab".into(),
                    zone: "lan".into(),
                    pool: "coders".into(),
                    ttl_secs: Some(600),
                    max_uses: Some(4),
                    server_url: None,
                },
            )
            .unwrap();
        assert!(
            writer
                .revoke_join_token("operator", &minted2.token_id)
                .unwrap()
        );
        let revoked_enroll = writer.enroll_host(
            "operator",
            &EnrollHostRequest {
                token: minted2.token,
                host: "worker-04".into(),
                region: None,
                zone: None,
                pool: None,
                arch: "amd64".into(),
                runtimes: vec![],
                public_key_b64: String::new(),
                wg_public_key: None,
                wg_endpoint: None,
                capabilities: None,
            },
        );
        assert!(matches!(revoked_enroll, Err(Error::Denied)));
        assert_eq!(writer.list_approved_hosts().unwrap().len(), 1);
    }
}
