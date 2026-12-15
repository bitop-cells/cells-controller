//! Unified dynamic identity reconciliation and self-service AI agent X.509
//! credential bundle minting (RC86).
//!
//! Reconciles static Roster entries with PostgreSQL `cp_users`, `cp_agents`,
//! and `cp_policies` strictly fail-closed:
//! - Never elevates privileges above static `Operator` / `Manager`.
//! - Enforces `enabled == true` on both agent and owner user records.
//! - Enforces policy `allow_self_service_agents`, quota, network bounds, and
//!   pinned SHA-256 `cert_fingerprint` matching.
//! - Mints fresh Ed25519 PKCS#8 keys and CA-signed X.509v3 client certificates
//!   for principal `api-<agent_id>` when `CELLS_ISSUER_KEY` is configured,
//!   failing closed with HTTP 503 `"Issuer key not configured"` otherwise.

use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use cells_core::control_plane::{AgentRecord, PlatformPolicy, UserRecord, UserRole};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write as FmtWrite,
    fs::{self, OpenOptions},
    io::Write as IoWrite,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) const ISSUER_KEY_ENV: &str = "CELLS_ISSUER_KEY";
const CERT_VALIDITY_DAYS: &str = "90";
const MAX_CERT_DER_BYTES: usize = 4096;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn cert_sha256_hex(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg_attr(any(feature = "project-reader", feature = "handoff"), allow(dead_code))]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn valid_agent_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 48
        && id != "operator"
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn role_rank(role: &Role) -> u8 {
    match role {
        Role::Viewer => 1,
        Role::Member => 2,
        Role::Submitter => 2,
        Role::Runner => 2,
        Role::Manager => 3,
        Role::Operator => 4,
    }
}

fn db_role_to_api_role(role: UserRole) -> Role {
    match role {
        UserRole::Admin | UserRole::Operator => Role::Operator,
        UserRole::Manager => Role::Manager,
        UserRole::Member => Role::Member,
        UserRole::Viewer => Role::Viewer,
    }
}

/// Reconciles a static Roster user account with its optional PostgreSQL
/// `cp_users` record. Strictly fail-closed:
/// - Never grants access to identities absent from the static Roster.
/// - Never elevates privileges above the static `Role` (e.g., `Member` can
///   never become `Manager` or `Operator` via DB mutation).
/// - Denies non-operator users whose `cp_users.enabled` flag is `false`.
#[allow(dead_code)]
pub(super) fn reconcile_user_account(
    static_roster: &Roster,
    actor: &str,
    db_user: Option<&UserRecord>,
) -> Option<Account> {
    let static_acct = static_roster.get(actor)?.clone();
    if actor == "operator" {
        return (static_acct.role == Role::Operator
            && static_acct.kind == "user"
            && static_acct.grant.is_none())
        .then_some(static_acct);
    }
    let Some(user) = db_user else {
        return Some(static_acct);
    };
    if !user.valid() || user.id != actor || !user.enabled {
        return None;
    }
    let db_role = db_role_to_api_role(user.role);
    // Never elevate above static roster role; only allow narrowing.
    if role_rank(&db_role) < role_rank(&static_acct.role) && static_acct.kind == "user" {
        let mut narrowed = static_acct;
        narrowed.role = db_role;
        narrowed.quota = 0;
        narrowed.compute_owner = None;
        narrowed.compute_network = None;
        return narrowed.valid_for_roster().then_some(narrowed);
    }
    Some(static_acct)
}

/// Reconciles a dynamic PostgreSQL agent record (`cp_agents` + `cp_users` +
/// `cp_policies`) against the static Roster and the presented client leaf
/// certificate SHA-256 fingerprint.
///
/// Fail-closed invariants:
/// - Never shadows or elevates any identity present in `static_roster`.
/// - Requires `agent.enabled == true` and `owner.enabled == true`.
/// - Requires exact pinned `cert_fingerprint` match.
/// - Requires effective policy with `allow_self_service_agents == true`,
///   `agent.quota <= policy.max_cells_per_owner`, and `agent.allowed_network`
///   permitted by policy.
/// - Only ever produces a dedicated `Role::Runner` (`kind = "service"`).
#[cfg_attr(any(feature = "project-reader", feature = "handoff"), allow(dead_code))]
pub(super) fn reconcile_agent_account(
    static_roster: &Roster,
    agent: &AgentRecord,
    owner: &UserRecord,
    owner_policy: Option<&PlatformPolicy>,
    agent_policy: Option<&PlatformPolicy>,
    presented_cert_sha256: &str,
) -> Option<Account> {
    if !agent.valid()
        || !owner.valid()
        || !valid_agent_id(&agent.id)
        || agent.owner_user_id != owner.id
        || owner.id == "operator"
        || !cells_core::compute::label(&owner.id)
    {
        return None;
    }
    // Dynamic agents may never shadow or elevate a static roster account.
    if static_roster.contains_key(&agent.id) {
        return None;
    }
    if !agent.enabled || !owner.enabled {
        return None;
    }
    let pinned_fp = agent.cert_fingerprint.as_deref()?;
    if pinned_fp.len() != 64
        || presented_cert_sha256.len() != 64
        || !constant_time_eq(pinned_fp.as_bytes(), presented_cert_sha256.as_bytes())
    {
        return None;
    }

    // Fail closed if the owner has no valid platform policy.
    let op = owner_policy?;
    if !op.valid() || !op.allow_self_service_agents {
        return None;
    }
    if agent.quota == 0 || agent.quota > op.max_cells_per_owner {
        return None;
    }
    if !op
        .allowed_networks
        .iter()
        .any(|n| n == &agent.allowed_network)
    {
        return None;
    }

    // If an agent-specific policy is also bound, enforce its intersection too.
    if let Some(ap) = agent_policy
        && (!ap.valid()
            || !ap.allow_self_service_agents
            || agent.quota > ap.max_cells_per_owner
            || !ap
                .allowed_networks
                .iter()
                .any(|n| n == &agent.allowed_network))
    {
        return None;
    }

    let compute_network = match agent.allowed_network.as_str() {
        "none" => None,
        "internet" => Some(internet::NETWORK.to_string()),
        "project" => Some(project_launch::NETWORK.to_string()),
        _ => return None,
    };

    let account = Account {
        role: Role::Runner,
        kind: "service".into(),
        quota: agent.quota.min(8),
        compute_owner: Some(owner.id.clone()),
        compute_network,
        grant: None,
    };

    (account.valid_for_roster() && account.dedicated_runner()).then_some(account)
}

/// Authenticates a TLS client certificate against PostgreSQL dynamic agents
/// when no static Roster pin matched. Revocation/deletion takes effect
/// immediately because each HTTPS connection queries the live ledger.
#[cfg_attr(any(feature = "project-reader", feature = "handoff"), allow(dead_code))]
pub(super) fn authenticate_dynamic_agent(
    hub: &Hub,
    static_roster: &Roster,
    cert_der: &[u8],
) -> Option<(String, Account)> {
    let writer = hub.writer.as_ref()?;
    let fp = cert_sha256_hex(cert_der);
    let found = writer.find_agent_by_fingerprint(&fp).ok()??;
    let account = reconcile_agent_account(
        static_roster,
        &found.agent,
        &found.owner,
        found.owner_policy.as_ref(),
        found.agent_policy.as_ref(),
        &fp,
    )?;
    Some((found.agent.id, account))
}

#[derive(Debug)]
pub(super) struct MintedCert {
    pub key_der: Vec<u8>,
    pub cert_der: Vec<u8>,
    pub cert_fingerprint: String,
    pub principal: String,
    pub issued_at: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum MintError {
    IssuerNotConfigured,
    CaUnavailable(&'static str),
    SigningFailed(&'static str),
}

struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn create() -> io::Result<Self> {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "cells-agent-mint-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn openssl_binary() -> Option<&'static str> {
    [
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        "/usr/bin/openssl",
        "/bin/openssl",
    ]
    .into_iter()
    .find(|&p| Path::new(p).is_file())
}

fn read_regular_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, &'static str> {
    let meta = path
        .symlink_metadata()
        .map_err(|_| "credential file missing")?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("unsafe credential file path");
    }
    if meta.len() == 0 || meta.len() as usize > max_bytes {
        return Err("invalid credential file size");
    }
    fs::read(path).map_err(|_| "failed to read credential file")
}

fn resolve_issuer_key_path(raw: Option<std::ffi::OsString>) -> Result<PathBuf, MintError> {
    let Some(val) = raw else {
        return Err(MintError::IssuerNotConfigured);
    };
    if val.is_empty() {
        return Err(MintError::IssuerNotConfigured);
    }
    Ok(PathBuf::from(val))
}

/// Generates a fresh Ed25519 PKCS#8 private key and signs a real X.509v3
/// client certificate (`CN=api-<agent_id>`, `clientAuth` EKU, `CA:FALSE`)
/// using the controller CA certificate (`ca.der`) and issuer private key.
pub(super) fn mint_agent_certificate(
    ca_der_path: &Path,
    issuer_key_path: &Path,
    agent_id: &str,
) -> Result<MintedCert, MintError> {
    if !valid_agent_id(agent_id) {
        return Err(MintError::SigningFailed("invalid agent id"));
    }
    let _ca_bytes = read_regular_file(ca_der_path, 16 * 1024).map_err(MintError::CaUnavailable)?;
    let issuer_bytes =
        read_regular_file(issuer_key_path, 16 * 1024).map_err(MintError::CaUnavailable)?;
    let issuer_key_form = if issuer_bytes.starts_with(b"-----BEGIN ") {
        "PEM"
    } else {
        "DER"
    };

    let openssl = openssl_binary().ok_or(MintError::SigningFailed("openssl binary unavailable"))?;
    let work =
        TempWorkDir::create().map_err(|_| MintError::SigningFailed("temp workspace failed"))?;

    let key_path = work.path().join("key.der");
    let csr_path = work.path().join("client.csr");
    let ext_path = work.path().join("ext.cnf");
    let cert_path = work.path().join("cert.der");
    let serial_path = work.path().join("ca.srl");

    let principal = format!("api-{agent_id}");
    let subject = format!("/CN={principal}");

    // 1. Generate a fresh Ed25519 private key in PKCS#8 DER format.
    let keygen = Command::new(openssl)
        .args([
            "genpkey",
            "-algorithm",
            "ED25519",
            "-outform",
            "DER",
            "-out",
        ])
        .arg(&key_path)
        .output()
        .map_err(|_| MintError::SigningFailed("key generation failed"))?;
    if !keygen.status.success() {
        return Err(MintError::SigningFailed("key generation failed"));
    }
    let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));

    // 2. Create CSR for principal `CN=api-<agent_id>`.
    let req = Command::new(openssl)
        .args(["req", "-new", "-key"])
        .arg(&key_path)
        .args(["-keyform", "DER", "-subj", &subject, "-out"])
        .arg(&csr_path)
        .output()
        .map_err(|_| MintError::SigningFailed("CSR generation failed"))?;
    if !req.status.success() {
        return Err(MintError::SigningFailed("CSR generation failed"));
    }

    // 3. Write strict X.509v3 client authentication extensions.
    let mut ext_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&ext_path)
        .map_err(|_| MintError::SigningFailed("failed to stage certificate extensions"))?;
    ext_file
        .write_all(
            b"basicConstraints = critical,CA:FALSE\n\
              keyUsage = critical,digitalSignature\n\
              extendedKeyUsage = clientAuth\n",
        )
        .map_err(|_| MintError::SigningFailed("failed to write certificate extensions"))?;
    drop(ext_file);

    // 4. Sign the X.509v3 client certificate using controller CA + issuer key.
    let sign = Command::new(openssl)
        .args(["x509", "-req", "-in"])
        .arg(&csr_path)
        .arg("-CA")
        .arg(ca_der_path)
        .args(["-CAform", "DER", "-CAkey"])
        .arg(issuer_key_path)
        .args([
            "-CAkeyform",
            issuer_key_form,
            "-CAcreateserial",
            "-CAserial",
        ])
        .arg(&serial_path)
        .args(["-days", CERT_VALIDITY_DAYS, "-extfile"])
        .arg(&ext_path)
        .args(["-outform", "DER", "-out"])
        .arg(&cert_path)
        .output()
        .map_err(|_| MintError::SigningFailed("certificate signing failed"))?;
    if !sign.status.success() {
        return Err(MintError::SigningFailed("certificate signing failed"));
    }

    let key_der =
        fs::read(&key_path).map_err(|_| MintError::SigningFailed("failed to read minted key"))?;
    let cert_der = fs::read(&cert_path)
        .map_err(|_| MintError::SigningFailed("failed to read minted certificate"))?;
    if key_der.is_empty() || cert_der.is_empty() || cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(MintError::SigningFailed("minted certificate out of bounds"));
    }
    let cert_fingerprint = cert_sha256_hex(&cert_der);

    Ok(MintedCert {
        key_der,
        cert_der,
        cert_fingerprint,
        principal,
        issued_at: now_secs(),
    })
}

/// Constructs the downloadable `cells-mcp` credential bundle JSON payload.
pub(super) fn build_bundle_response(
    agent_id: &str,
    minted: &MintedCert,
    ca_der: &[u8],
    server_der: &[u8],
    api_address: &str,
) -> Value {
    let mut schedule: BTreeMap<&str, Vec<(u64, Vec<u8>)>> = BTreeMap::new();
    schedule.insert(
        "cert",
        vec![(minted.issued_at.saturating_sub(60), minted.cert_der.clone())],
    );
    if !server_der.is_empty() && server_der.len() <= MAX_CERT_DER_BYTES {
        schedule.insert("server", vec![(0, server_der.to_vec())]);
    }
    let rotation_json = serde_json::to_string(&schedule).unwrap_or_else(|_| "{}".into());

    json!({
        "agent_id": agent_id,
        "principal": minted.principal,
        "cert_fingerprint": minted.cert_fingerprint,
        "files": {
            "key_der_b64": B64.encode(&minted.key_der),
            "cert_der_b64": B64.encode(&minted.cert_der),
            "ca_der_b64": B64.encode(ca_der),
            "server_der_b64": B64.encode(server_der),
            "rotation_json": rotation_json,
        },
        "mcp_config": {
            "mcpServers": {
                "cells-compute": {
                    "command": "cells-mcp",
                    "env": {
                        "CELLS_RUNNER_DIR": format!("~/.config/bitop-cells/{agent_id}"),
                        "CELLS_RUNNER_PRINCIPAL": minted.principal,
                        "CELLS_API_ADDRESS": api_address,
                    }
                }
            }
        }
    })
}

fn load_server_cert_der(credentials_dir: &Path) -> Result<Vec<u8>, &'static str> {
    let server_path = credentials_dir.join("server.der");
    if server_path.exists() {
        return read_regular_file(&server_path, MAX_CERT_DER_BYTES);
    }
    read_regular_file(&credentials_dir.join("cert.der"), MAX_CERT_DER_BYTES)
}

fn map_bundle_pg_err(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Denied => denied(),
        pg::tasks::Error::Unknown => error(404, "agent not found"),
        pg::tasks::Error::Conflict | pg::tasks::Error::Full => error(
            409,
            "agent is disabled or violates your active platform policy",
        ),
        pg::tasks::Error::ServiceBusy | pg::tasks::Error::Unavailable => {
            error(503, "control plane unavailable")
        }
    }
}

/// Handles `POST /v1/workspace/agents/{id}/bundle` (`owner_scope = Some(actor)`)
/// and `POST /v1/admin/agents/{id}/bundle` (`owner_scope = None`).
pub(super) fn handle_bundle(
    hub: &Hub,
    writer: &pg::Writer,
    actor: &str,
    agent_id: &str,
    owner_scope: Option<&str>,
    bytes: &[u8],
) -> Answer {
    if !valid_agent_id(agent_id) {
        return bad();
    }
    if !bytes.is_empty() {
        let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
            return bad();
        };
        if !val.as_object().is_some_and(serde_json::Map::is_empty) {
            return bad();
        }
    }

    // 1. Verify agent exists, ownership scope, enabled == true, and policy ceiling.
    if let Err(err) = writer.check_agent_bundle_target(agent_id, owner_scope) {
        return map_bundle_pg_err(err);
    }

    // 2. Fail closed if CELLS_ISSUER_KEY is not configured.
    let issuer_key_path = match resolve_issuer_key_path(env::var_os(ISSUER_KEY_ENV)) {
        Ok(p) => p,
        Err(MintError::IssuerNotConfigured) => {
            return error(503, "Issuer key not configured");
        }
        Err(_) => return error(503, "Issuer key unavailable"),
    };

    // 3. Load CA cert and controller server cert.
    let ca_path = hub.credentials.join("ca.der");
    let ca_der = match read_regular_file(&ca_path, 16 * 1024) {
        Ok(b) => b,
        Err(_) => return error(503, "Issuer CA certificate not configured"),
    };
    let server_der = match load_server_cert_der(&hub.credentials) {
        Ok(b) => b,
        Err(_) => return error(503, "Controller server certificate not configured"),
    };

    // 4. Generate fresh Ed25519 keypair and sign X.509v3 client cert.
    let minted = match mint_agent_certificate(&ca_path, &issuer_key_path, agent_id) {
        Ok(m) => m,
        Err(MintError::IssuerNotConfigured) => return error(503, "Issuer key not configured"),
        Err(MintError::CaUnavailable(msg) | MintError::SigningFailed(msg)) => {
            return error(503, msg);
        }
    };

    // 5. Persist SHA-256 cert_fingerprint and immutable cp_audit_events row.
    if let Err(err) =
        writer.record_agent_cert_bundle(actor, agent_id, owner_scope, &minted.cert_fingerprint)
    {
        return map_bundle_pg_err(err);
    }

    let api_addr = env::var("CELLS_API").unwrap_or_else(|_| "127.0.0.1:7443".into());
    reply(
        200,
        build_bundle_response(agent_id, &minted, &ca_der, &server_der, &api_addr),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::isolated_hub;
    use rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, UnixTime},
        server::WebPkiClientVerifier,
    };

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
        r
    }

    fn sample_policy() -> PlatformPolicy {
        PlatformPolicy {
            id: "dev-std".into(),
            name: "Developer Standard".into(),
            description: "Standard bounds".into(),
            allowed_isolations: vec!["microvm".into(), "container".into()],
            allowed_networks: vec!["none".into(), "project".into()],
            egress_policy_id: None,
            allowed_image_ids: vec![],
            max_cells_per_owner: 4,
            max_vcpu_per_cell: 4,
            max_memory_mib_per_cell: 8192,
            max_disk_gib_per_cell: 64,
            max_lease_seconds: 3600,
            max_renewals: 4,
            idle_suspend_seconds: Some(900),
            allow_human_direct_launch: true,
            allow_self_service_agents: true,
            updated_at: 1_700_000_000,
        }
    }

    fn sample_owner() -> UserRecord {
        UserRecord {
            id: "alice".into(),
            email: "alice@example.test".into(),
            display_name: "Alice".into(),
            role: UserRole::Member,
            team_ids: vec!["eng".into()],
            policy_id: Some("dev-std".into()),
            max_agents: 4,
            enabled: true,
            created_at: 1,
            updated_at: 1,
        }
    }

    fn sample_agent(fp: &str) -> AgentRecord {
        AgentRecord {
            id: "coding-agent-1".into(),
            name: "coding-agent-1".into(),
            owner_user_id: "alice".into(),
            team_id: Some("eng".into()),
            policy_id: None,
            quota: 2,
            allowed_network: "project".into(),
            cert_fingerprint: Some(fp.into()),
            enabled: true,
            description: "Self-service coding agent".into(),
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn dynamic_identity_reconciliation_enforces_all_fail_closed_invariants() {
        let roster = sample_roster();
        let policy = sample_policy();
        let owner = sample_owner();
        let fp = "a".repeat(64);
        let agent = sample_agent(&fp);

        // Happy path: resolves to dedicated Runner with exact owner, quota, and network.
        let resolved =
            reconcile_agent_account(&roster, &agent, &owner, Some(&policy), None, &fp).unwrap();
        assert_eq!(resolved.role, Role::Runner);
        assert_eq!(resolved.kind, "service");
        assert_eq!(resolved.quota, 2);
        assert_eq!(resolved.compute_owner.as_deref(), Some("alice"));
        assert_eq!(resolved.compute_network.as_deref(), Some("project"));
        assert!(resolved.dedicated_runner());

        // Mismatched or missing fingerprint -> denied immediately.
        let wrong_fp = "b".repeat(64);
        assert!(
            reconcile_agent_account(&roster, &agent, &owner, Some(&policy), None, &wrong_fp)
                .is_none()
        );
        let mut unpinned = agent.clone();
        unpinned.cert_fingerprint = None;
        assert!(
            reconcile_agent_account(&roster, &unpinned, &owner, Some(&policy), None, &fp).is_none()
        );

        // Disabled agent or disabled owner -> denied immediately (revocation).
        let mut disabled_agent = agent.clone();
        disabled_agent.enabled = false;
        assert!(
            reconcile_agent_account(&roster, &disabled_agent, &owner, Some(&policy), None, &fp)
                .is_none()
        );
        let mut disabled_owner = owner.clone();
        disabled_owner.enabled = false;
        assert!(
            reconcile_agent_account(&roster, &agent, &disabled_owner, Some(&policy), None, &fp)
                .is_none()
        );

        // Policy allow_self_service_agents == false -> denied.
        let mut no_self_service = policy.clone();
        no_self_service.allow_self_service_agents = false;
        assert!(
            reconcile_agent_account(&roster, &agent, &owner, Some(&no_self_service), None, &fp)
                .is_none()
        );

        // Missing owner policy -> fail closed.
        assert!(reconcile_agent_account(&roster, &agent, &owner, None, None, &fp).is_none());

        // Quota exceeding policy ceiling -> denied.
        let mut over_quota = agent.clone();
        over_quota.quota = 5;
        assert!(
            reconcile_agent_account(&roster, &over_quota, &owner, Some(&policy), None, &fp)
                .is_none()
        );

        // Disallowed network -> denied.
        let mut bad_net = agent.clone();
        bad_net.allowed_network = "internet".into();
        assert!(
            reconcile_agent_account(&roster, &bad_net, &owner, Some(&policy), None, &fp).is_none()
        );

        // Static roster collision (attempt to shadow operator/admin-mgr/alice) -> denied.
        for static_name in ["operator", "admin-mgr", "alice"] {
            let mut shadow = agent.clone();
            shadow.id = static_name.into();
            assert!(
                reconcile_agent_account(&roster, &shadow, &owner, Some(&policy), None, &fp)
                    .is_none(),
                "must never shadow static identity {static_name}"
            );
        }
    }

    #[test]
    fn user_reconciliation_never_elevates_above_static_roster() {
        let roster = sample_roster();

        // DB claims alice is Admin/Operator, but static Roster says Member -> stays Member!
        let mut db_alice = sample_owner();
        db_alice.role = UserRole::Admin;
        let acct = reconcile_user_account(&roster, "alice", Some(&db_alice)).unwrap();
        assert_eq!(acct.role, Role::Member);

        // DB disables alice -> denied.
        db_alice.enabled = false;
        assert!(reconcile_user_account(&roster, "alice", Some(&db_alice)).is_none());

        // DB downgrades static Manager to Member -> narrowed to Member with quota 0.
        let db_mgr_down = UserRecord {
            id: "admin-mgr".into(),
            email: "mgr@example.test".into(),
            display_name: "Manager".into(),
            role: UserRole::Member,
            team_ids: vec![],
            policy_id: None,
            max_agents: 2,
            enabled: true,
            created_at: 1,
            updated_at: 1,
        };
        let narrowed = reconcile_user_account(&roster, "admin-mgr", Some(&db_mgr_down)).unwrap();
        assert_eq!(narrowed.role, Role::Member);
        assert_eq!(narrowed.quota, 0);

        // Unknown actor absent from static Roster -> denied even if DB record exists.
        assert!(reconcile_user_account(&roster, "ghost", Some(&db_mgr_down)).is_none());

        // Static operator always stays Operator.
        let op = reconcile_user_account(&roster, "operator", None).unwrap();
        assert_eq!(op.role, Role::Operator);
    }

    #[test]
    fn missing_issuer_key_fails_closed_cleanly() {
        assert_eq!(
            resolve_issuer_key_path(None).unwrap_err(),
            MintError::IssuerNotConfigured
        );
        assert_eq!(
            resolve_issuer_key_path(Some(std::ffi::OsString::new())).unwrap_err(),
            MintError::IssuerNotConfigured
        );
        let resp = error(503, "Issuer key not configured");
        assert_eq!(resp.status().as_u16(), 503);
    }

    #[cfg(not(target_os = "linux"))]
    fn openssl_supports_ed25519(openssl: &str) -> bool {
        Command::new(openssl)
            .args(["list", "-public-key-algorithms"])
            .output()
            .map(|o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout)
                        .to_ascii_uppercase()
                        .contains("ED25519")
            })
            .unwrap_or(false)
    }

    #[test]
    fn pem_issuer_key_also_mints_verifiable_client_certificate() {
        let openssl = openssl_binary().expect("openssl required for CA test");
        #[cfg(not(target_os = "linux"))]
        if !openssl_supports_ed25519(openssl) {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let ca_key_pem = tmp.path().join("ca.key.pem");
        let ca_cnf = tmp.path().join("ca.cnf");
        let ca_der = tmp.path().join("ca.der");

        assert!(
            Command::new(openssl)
                .args(["genpkey", "-algorithm", "ED25519", "-out"])
                .arg(&ca_key_pem)
                .status()
                .unwrap()
                .success()
        );
        fs::write(
            &ca_cnf,
            "[req]\ndistinguished_name = dn\nx509_extensions = v3_ca\nprompt = no\n\
             [dn]\nCN = Bitop Cells PEM Test CA\n\
             [v3_ca]\nbasicConstraints = critical,CA:TRUE,pathlen:0\n\
             keyUsage = critical,keyCertSign,cRLSign\n",
        )
        .unwrap();
        assert!(
            Command::new(openssl)
                .args(["req", "-new", "-x509", "-key"])
                .arg(&ca_key_pem)
                .args(["-config"])
                .arg(&ca_cnf)
                .args(["-days", "30", "-outform", "DER", "-out"])
                .arg(&ca_der)
                .status()
                .unwrap()
                .success()
        );

        let minted = mint_agent_certificate(&ca_der, &ca_key_pem, "pem-agent").unwrap();
        assert_eq!(minted.principal, "api-pem-agent");
        assert_eq!(minted.cert_fingerprint, cert_sha256_hex(&minted.cert_der));
    }

    #[test]
    fn real_temp_ca_mints_verifiable_x509_client_cert_and_mcp_bundle() {
        let openssl = openssl_binary().expect("openssl required for CA test");
        #[cfg(not(target_os = "linux"))]
        if !openssl_supports_ed25519(openssl) {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let ca_key_path = tmp.path().join("ca.key.der");
        let ca_cnf_path = tmp.path().join("ca.cnf");
        let ca_der_path = tmp.path().join("ca.der");

        // Generate a real Ed25519 test CA.
        assert!(
            Command::new(openssl)
                .args([
                    "genpkey",
                    "-algorithm",
                    "ED25519",
                    "-outform",
                    "DER",
                    "-out"
                ])
                .arg(&ca_key_path)
                .status()
                .unwrap()
                .success()
        );
        fs::write(
            &ca_cnf_path,
            "[req]\ndistinguished_name = dn\nx509_extensions = v3_ca\nprompt = no\n\
             [dn]\nCN = Bitop Cells Unit Test CA\n\
             [v3_ca]\nbasicConstraints = critical,CA:TRUE,pathlen:0\n\
             keyUsage = critical,keyCertSign,cRLSign\n",
        )
        .unwrap();
        assert!(
            Command::new(openssl)
                .args(["req", "-new", "-x509", "-key"])
                .arg(&ca_key_path)
                .args(["-keyform", "DER", "-config"])
                .arg(&ca_cnf_path)
                .args(["-days", "30", "-outform", "DER", "-out"])
                .arg(&ca_der_path)
                .status()
                .unwrap()
                .success()
        );

        let minted = mint_agent_certificate(&ca_der_path, &ca_key_path, "coding-agent-1").unwrap();
        assert_eq!(minted.principal, "api-coding-agent-1");
        assert_eq!(minted.cert_fingerprint, cert_sha256_hex(&minted.cert_der));
        assert_eq!(minted.cert_fingerprint.len(), 64);

        // Verify the minted cert chains to ca.der using rustls WebPkiClientVerifier.
        let ca_der = fs::read(&ca_der_path).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca_der.clone())).unwrap();
        let provider = Arc::new(aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), provider.clone())
                .build()
                .unwrap();
        let cert_der_obj = CertificateDer::from(minted.cert_der.clone());
        verifier
            .verify_client_cert(&cert_der_obj, &[], UnixTime::now())
            .expect("minted client certificate must verify against test CA");

        // Verify the minted private key + cert load cleanly into rustls ClientConfig.
        let _client_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![cert_der_obj],
                PrivatePkcs8KeyDer::from(minted.key_der.clone()).into(),
            )
            .expect("minted keypair must be accepted by rustls");

        // Verify bundle payload & rotation.json compatibility with cells_core::link::PinSet.
        let server_der = ca_der.clone(); // synthetic server DER for bundle format check
        let bundle = build_bundle_response(
            "coding-agent-1",
            &minted,
            &ca_der,
            &server_der,
            "127.0.0.1:7443",
        );
        assert_eq!(bundle["agent_id"], "coding-agent-1");
        assert_eq!(bundle["principal"], "api-coding-agent-1");
        assert_eq!(bundle["cert_fingerprint"], minted.cert_fingerprint);
        assert_eq!(
            B64.decode(bundle["files"]["cert_der_b64"].as_str().unwrap())
                .unwrap(),
            minted.cert_der
        );
        assert_eq!(
            B64.decode(bundle["files"]["key_der_b64"].as_str().unwrap())
                .unwrap(),
            minted.key_der
        );
        assert_eq!(
            bundle["mcp_config"]["mcpServers"]["cells-compute"]["env"]["CELLS_RUNNER_PRINCIPAL"],
            "api-coding-agent-1"
        );

        let bundle_dir = tempfile::tempdir().unwrap();
        fs::write(
            bundle_dir.path().join("rotation.json"),
            bundle["files"]["rotation_json"].as_str().unwrap(),
        )
        .unwrap();
        let pins = cells_core::link::PinSet::load(bundle_dir.path()).unwrap();
        assert!(pins.matches("cert", &minted.cert_der, &minted.cert_der));
        assert!(pins.matches("server", &server_der, &server_der));

        // Second mint generates a fresh keypair & distinct fingerprint (invalidating the prior cert).
        let minted2 = mint_agent_certificate(&ca_der_path, &ca_key_path, "coding-agent-1").unwrap();
        assert_ne!(minted.cert_fingerprint, minted2.cert_fingerprint);
        assert_ne!(minted.key_der, minted2.key_der);
    }

    #[test]
    fn bundle_routes_enforce_role_boundaries_and_fail_closed_without_pg() {
        let hub = isolated_hub();
        let mut roster = sample_roster();
        roster.insert(
            "ci-runner".into(),
            Account {
                role: Role::Runner,
                kind: "service".into(),
                quota: 2,
                compute_owner: Some("alice".into()),
                compute_network: None,
                grant: None,
            },
        );

        assert!(control_plane::route(
            "/v1/workspace/agents/coding-agent-1/bundle"
        ));
        assert!(control_plane::route(
            "/v1/admin/agents/coding-agent-1/bundle"
        ));

        // Non-human / unknown callers strictly denied with 403 on workspace bundle route.
        for actor in ["ghost", "ci-runner"] {
            assert_eq!(
                control_plane::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/workspace/agents/coding-agent-1/bundle",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                403,
                "workspace actor={actor}"
            );
        }

        // Non-admin callers strictly denied with 403 on admin bundle route.
        for actor in ["alice", "ci-runner", "ghost"] {
            assert_eq!(
                control_plane::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    "/v1/admin/agents/coding-agent-1/bundle",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                403,
                "admin actor={actor}"
            );
        }

        // Authorized human member and admin pass auth and fail closed (503) when PG is absent.
        assert_eq!(
            control_plane::serve(
                &hub,
                "alice",
                &roster,
                "POST",
                "/v1/workspace/agents/coding-agent-1/bundle",
                None,
                b""
            )
            .status()
            .as_u16(),
            503
        );
        for admin in ["operator", "admin-mgr"] {
            assert_eq!(
                control_plane::serve(
                    &hub,
                    admin,
                    &roster,
                    "POST",
                    "/v1/admin/agents/coding-agent-1/bundle",
                    None,
                    b""
                )
                .status()
                .as_u16(),
                503
            );
        }
    }
}
