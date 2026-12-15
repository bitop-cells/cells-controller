//! Durable unified networking policies, WireGuard peer registry, project mesh
//! summaries, alert rule configurations, and backup status records (RC65).
//! All mutations serialize under advisory lock `438496305003` and append to
//! `cp_net_audit`.
use super::{Writer, tasks::Error};
use cells_core::net_plane::{
    AlertRuleConfig, BackupState, BackupStatusRecord, BackupTarget, EgressMode, EgressPolicy, MAX,
    ProjectMeshRule, ProjectMeshSummary, WgPeer, WgPeerStatus, valid_net_id, valid_text,
};
use postgres::{IsolationLevel, Row, Transaction};
use std::collections::BTreeSet;

type Result<T> = std::result::Result<T, Error>;

pub(crate) const ADVISORY_LOCK_KEY: i64 = 438_496_305_003;

fn valid_actor(actor: &str) -> bool {
    valid_text(actor, 64)
}

fn u64_col(row: &Row, key: &str) -> Result<u64> {
    let raw: i64 = row.try_get(key)?;
    u64::try_from(raw)
        .ok()
        .filter(|&v| v <= MAX)
        .ok_or(Error::Unavailable)
}

fn opt_u64_col(row: &Row, key: &str) -> Result<Option<u64>> {
    match row.try_get::<_, Option<i64>>(key)? {
        None => Ok(None),
        Some(raw) => u64::try_from(raw)
            .ok()
            .filter(|&v| v <= MAX)
            .map(Some)
            .ok_or(Error::Unavailable),
    }
}

fn opt_u32_col(row: &Row, key: &str) -> Result<Option<u32>> {
    match row.try_get::<_, Option<i64>>(key)? {
        None => Ok(None),
        Some(raw) => u32::try_from(raw).map(Some).map_err(|_| Error::Unavailable),
    }
}

fn u8_col(row: &Row, key: &str) -> Result<u8> {
    let raw: i16 = row.try_get(key)?;
    u8::try_from(raw).map_err(|_| Error::Unavailable)
}

fn decode_egress_policy(row: &Row) -> Result<EgressPolicy> {
    let mode = EgressMode::parse(row.try_get("mode")?).ok_or(Error::Unavailable)?;
    let domains_raw: String = row.try_get("allowed_domains")?;
    let cidrs_raw: String = row.try_get("allowed_cidrs")?;
    let ports_raw: String = row.try_get("allowed_ports")?;
    let policy = EgressPolicy {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        mode,
        allowed_domains: serde_json::from_str(&domains_raw).map_err(|_| Error::Unavailable)?,
        allowed_cidrs: serde_json::from_str(&cidrs_raw).map_err(|_| Error::Unavailable)?,
        allowed_ports: serde_json::from_str(&ports_raw).map_err(|_| Error::Unavailable)?,
        block_private_cidrs: row.try_get("block_private_cidrs")?,
        proxy_profile: row.try_get("proxy_profile")?,
        team_id: row.try_get("team_id")?,
        updated_at: u64_col(row, "updated_at")?,
    };
    if !policy.valid() {
        return Err(Error::Unavailable);
    }
    Ok(policy)
}

fn decode_wg_peer(row: &Row) -> Result<WgPeer> {
    let status = WgPeerStatus::parse(row.try_get("status")?).ok_or(Error::Unavailable)?;
    let allowed_raw: String = row.try_get("allowed_ips")?;
    let peer = WgPeer {
        host: row.try_get("host")?,
        region: row.try_get("region")?,
        zone: row.try_get("zone")?,
        pool: row.try_get("pool")?,
        public_key: row.try_get("public_key")?,
        endpoint: row.try_get("endpoint")?,
        mesh_ip: row.try_get("mesh_ip")?,
        allowed_ips: serde_json::from_str(&allowed_raw).map_err(|_| Error::Unavailable)?,
        last_handshake_at: opt_u64_col(row, "last_handshake_at")?,
        rtt_ms: opt_u32_col(row, "rtt_ms")?,
        direct_routing_enabled: row.try_get("direct_routing_enabled")?,
        status,
        updated_at: u64_col(row, "updated_at")?,
    };
    if !peer.valid() {
        return Err(Error::Unavailable);
    }
    Ok(peer)
}

fn decode_project_mesh(row: &Row) -> Result<ProjectMeshSummary> {
    let cells_raw: String = row.try_get("member_cells")?;
    let rules_raw: String = row.try_get("rules")?;
    let rules: Vec<ProjectMeshRule> =
        serde_json::from_str(&rules_raw).map_err(|_| Error::Unavailable)?;
    let mesh = ProjectMeshSummary {
        project_id: row.try_get("project_id")?,
        name: row.try_get("name")?,
        owner: row.try_get("owner")?,
        team_id: row.try_get("team_id")?,
        member_cells: serde_json::from_str(&cells_raw).map_err(|_| Error::Unavailable)?,
        rules,
        total_streams: u64_col(row, "total_streams")?,
        updated_at: u64_col(row, "updated_at")?,
    };
    if !mesh.valid() {
        return Err(Error::Unavailable);
    }
    Ok(mesh)
}

fn decode_alert_rule(row: &Row) -> Result<AlertRuleConfig> {
    let rule = AlertRuleConfig {
        id: row.try_get("id")?,
        category: row.try_get("category")?,
        warn_percent: u8_col(row, "warn_percent")?,
        critical_percent: u8_col(row, "critical_percent")?,
        enabled: row.try_get("enabled")?,
        updated_at: u64_col(row, "updated_at")?,
    };
    if !rule.valid() {
        return Err(Error::Unavailable);
    }
    Ok(rule)
}

fn decode_backup_record(row: &Row) -> Result<BackupStatusRecord> {
    let target = BackupTarget::parse(row.try_get("target")?).ok_or(Error::Unavailable)?;
    let state = BackupState::parse(row.try_get("state")?).ok_or(Error::Unavailable)?;
    let record = BackupStatusRecord {
        backup_id: row.try_get("backup_id")?,
        target,
        state,
        size_bytes: u64_col(row, "size_bytes")?,
        operations_count: u64_col(row, "operations_count")?,
        completed_at: u64_col(row, "completed_at")?,
        verified_at: opt_u64_col(row, "verified_at")?,
        manifest_sha256: row.try_get("manifest_sha256")?,
    };
    if !record.valid() {
        return Err(Error::Unavailable);
    }
    Ok(record)
}

fn record_audit(
    tx: &mut Transaction<'_>,
    resource_kind: &str,
    resource_id: &str,
    action: &str,
    actor: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO cp_net_audit (resource_kind, resource_id, action, actor)
         VALUES ($1, $2, $3, $4)",
        &[&resource_kind, &resource_id, &action, &actor],
    )?;
    Ok(())
}

/// Pure member-scoping helper: returns only global policies (`team_id == None`)
/// and policies bound to teams the member explicitly belongs to.
pub(crate) fn filter_member_egress_policies(
    policies: Vec<EgressPolicy>,
    member_teams: &BTreeSet<String>,
) -> Vec<EgressPolicy> {
    policies
        .into_iter()
        .filter(|p| match p.team_id.as_deref() {
            None => true,
            Some(team) => member_teams.contains(team),
        })
        .collect()
}

const EGRESS_COLUMNS: &str = "
    id, name, description, mode, allowed_domains, allowed_cidrs, allowed_ports,
    block_private_cidrs, proxy_profile, team_id, updated_at
";

const WG_PEER_COLUMNS: &str = "
    host, region, zone, pool, public_key, endpoint, mesh_ip, allowed_ips,
    last_handshake_at, rtt_ms, direct_routing_enabled, status, updated_at
";

const MESH_COLUMNS: &str = "
    project_id, name, owner, team_id, member_cells, rules, total_streams, updated_at
";

const ALERT_RULE_COLUMNS: &str = "
    id, category, warn_percent, critical_percent, enabled, updated_at
";

const BACKUP_COLUMNS: &str = "
    backup_id, target, state, size_bytes, operations_count, completed_at,
    verified_at, manifest_sha256
";

impl Writer {
    pub fn upsert_egress_policy(&self, actor: &str, policy: &EgressPolicy) -> Result<EgressPolicy> {
        if !valid_actor(actor) || !policy.valid() {
            return Err(Error::Invalid);
        }
        let domains_json =
            serde_json::to_string(&policy.allowed_domains).map_err(|_| Error::Invalid)?;
        let cidrs_json =
            serde_json::to_string(&policy.allowed_cidrs).map_err(|_| Error::Invalid)?;
        let ports_json =
            serde_json::to_string(&policy.allowed_ports).map_err(|_| Error::Invalid)?;

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let row = tx.query_one(
            &format!(
                "INSERT INTO cp_egress_policies
                 (id, name, description, mode, allowed_domains, allowed_cidrs, allowed_ports,
                  block_private_cidrs, proxy_profile, team_id, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT (id) DO UPDATE SET
                    name = EXCLUDED.name,
                    description = EXCLUDED.description,
                    mode = EXCLUDED.mode,
                    allowed_domains = EXCLUDED.allowed_domains,
                    allowed_cidrs = EXCLUDED.allowed_cidrs,
                    allowed_ports = EXCLUDED.allowed_ports,
                    block_private_cidrs = EXCLUDED.block_private_cidrs,
                    proxy_profile = EXCLUDED.proxy_profile,
                    team_id = EXCLUDED.team_id,
                    updated_at = EXCLUDED.updated_at
                 RETURNING {EGRESS_COLUMNS}"
            ),
            &[
                &policy.id,
                &policy.name,
                &policy.description,
                &policy.mode.as_str(),
                &domains_json,
                &cidrs_json,
                &ports_json,
                &policy.block_private_cidrs,
                &policy.proxy_profile,
                &policy.team_id,
                &(policy.updated_at as i64),
            ],
        )?;
        let saved = decode_egress_policy(&row)?;
        record_audit(&mut tx, "egress_policy", &saved.id, "upsert", actor)?;
        tx.commit()?;
        Ok(saved)
    }

    pub fn list_egress_policies(&self) -> Result<Vec<EgressPolicy>> {
        self.1.snapshot(|tx| {
            let mut out = Vec::new();
            for row in tx.query(
                &format!("SELECT {EGRESS_COLUMNS} FROM cp_egress_policies ORDER BY id ASC"),
                &[],
            )? {
                out.push(decode_egress_policy(&row)?);
            }
            Ok(out)
        })
    }

    /// Consistent read-only snapshot of global (`team_id IS NULL`) egress policies
    /// plus policies scoped to teams that `actor` participates in via owned project meshes.
    pub fn list_member_egress_policies(&self, actor: &str) -> Result<Vec<EgressPolicy>> {
        if !valid_net_id(actor) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let mut teams = BTreeSet::new();
            for row in tx.query(
                "SELECT DISTINCT team_id FROM cp_project_meshes
                 WHERE owner = $1 AND team_id IS NOT NULL",
                &[&actor],
            )? {
                let team: String = row.try_get("team_id")?;
                teams.insert(team);
            }
            let mut all = Vec::new();
            for row in tx.query(
                &format!("SELECT {EGRESS_COLUMNS} FROM cp_egress_policies ORDER BY id ASC"),
                &[],
            )? {
                all.push(decode_egress_policy(&row)?);
            }
            Ok(filter_member_egress_policies(all, &teams))
        })
    }

    pub fn delete_egress_policy(&self, actor: &str, id: &str) -> Result<bool> {
        if !valid_actor(actor) || !valid_net_id(id) {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let deleted = tx.execute("DELETE FROM cp_egress_policies WHERE id = $1", &[&id])?;
        if deleted == 1 {
            record_audit(&mut tx, "egress_policy", id, "delete", actor)?;
        }
        tx.commit()?;
        Ok(deleted == 1)
    }

    pub fn upsert_wg_peer(&self, actor: &str, peer: &WgPeer) -> Result<WgPeer> {
        if !valid_actor(actor) || !peer.valid() {
            return Err(Error::Invalid);
        }
        let allowed_json = serde_json::to_string(&peer.allowed_ips).map_err(|_| Error::Invalid)?;
        let handshake = peer.last_handshake_at.map(|v| v as i64);
        let rtt = peer.rtt_ms.map(i64::from);

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let row = tx.query_one(
            &format!(
                "INSERT INTO cp_wg_peers
                 (host, region, zone, pool, public_key, endpoint, mesh_ip, allowed_ips,
                  last_handshake_at, rtt_ms, direct_routing_enabled, status, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                 ON CONFLICT (host) DO UPDATE SET
                    region = EXCLUDED.region,
                    zone = EXCLUDED.zone,
                    pool = EXCLUDED.pool,
                    public_key = EXCLUDED.public_key,
                    endpoint = EXCLUDED.endpoint,
                    mesh_ip = EXCLUDED.mesh_ip,
                    allowed_ips = EXCLUDED.allowed_ips,
                    last_handshake_at = EXCLUDED.last_handshake_at,
                    rtt_ms = EXCLUDED.rtt_ms,
                    direct_routing_enabled = EXCLUDED.direct_routing_enabled,
                    status = EXCLUDED.status,
                    updated_at = EXCLUDED.updated_at
                 RETURNING {WG_PEER_COLUMNS}"
            ),
            &[
                &peer.host,
                &peer.region,
                &peer.zone,
                &peer.pool,
                &peer.public_key,
                &peer.endpoint,
                &peer.mesh_ip,
                &allowed_json,
                &handshake,
                &rtt,
                &peer.direct_routing_enabled,
                &peer.status.as_str(),
                &(peer.updated_at as i64),
            ],
        )?;
        let saved = decode_wg_peer(&row)?;
        record_audit(&mut tx, "wg_peer", &saved.host, "upsert", actor)?;
        tx.commit()?;
        Ok(saved)
    }

    pub fn list_wg_peers(&self) -> Result<Vec<WgPeer>> {
        self.1.snapshot(|tx| {
            let mut out = Vec::new();
            for row in tx.query(
                &format!("SELECT {WG_PEER_COLUMNS} FROM cp_wg_peers ORDER BY host ASC"),
                &[],
            )? {
                out.push(decode_wg_peer(&row)?);
            }
            Ok(out)
        })
    }

    pub fn delete_wg_peer(&self, actor: &str, host: &str) -> Result<bool> {
        if !valid_actor(actor) || !valid_net_id(host) {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let deleted = tx.execute("DELETE FROM cp_wg_peers WHERE host = $1", &[&host])?;
        if deleted == 1 {
            record_audit(&mut tx, "wg_peer", host, "delete", actor)?;
        }
        tx.commit()?;
        Ok(deleted == 1)
    }

    pub fn upsert_project_mesh(
        &self,
        actor: &str,
        mesh: &ProjectMeshSummary,
    ) -> Result<ProjectMeshSummary> {
        if !valid_actor(actor) || !mesh.valid() {
            return Err(Error::Invalid);
        }
        let cells_json = serde_json::to_string(&mesh.member_cells).map_err(|_| Error::Invalid)?;
        let rules_json = serde_json::to_string(&mesh.rules).map_err(|_| Error::Invalid)?;

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let row = tx.query_one(
            &format!(
                "INSERT INTO cp_project_meshes
                 (project_id, name, owner, team_id, member_cells, rules, total_streams, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (project_id) DO UPDATE SET
                    name = EXCLUDED.name,
                    owner = EXCLUDED.owner,
                    team_id = EXCLUDED.team_id,
                    member_cells = EXCLUDED.member_cells,
                    rules = EXCLUDED.rules,
                    total_streams = EXCLUDED.total_streams,
                    updated_at = EXCLUDED.updated_at
                 RETURNING {MESH_COLUMNS}"
            ),
            &[
                &mesh.project_id,
                &mesh.name,
                &mesh.owner,
                &mesh.team_id,
                &cells_json,
                &rules_json,
                &(mesh.total_streams as i64),
                &(mesh.updated_at as i64),
            ],
        )?;
        let saved = decode_project_mesh(&row)?;
        record_audit(&mut tx, "project_mesh", &saved.project_id, "upsert", actor)?;
        tx.commit()?;
        Ok(saved)
    }

    pub fn list_project_meshes(
        &self,
        owner_filter: Option<&str>,
    ) -> Result<Vec<ProjectMeshSummary>> {
        if let Some(owner) = owner_filter
            && !valid_net_id(owner)
        {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let rows = match owner_filter {
                Some(owner) => tx.query(
                    &format!(
                        "SELECT {MESH_COLUMNS} FROM cp_project_meshes
                         WHERE owner = $1 ORDER BY project_id ASC"
                    ),
                    &[&owner],
                )?,
                None => tx.query(
                    &format!(
                        "SELECT {MESH_COLUMNS} FROM cp_project_meshes ORDER BY project_id ASC"
                    ),
                    &[],
                )?,
            };
            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                out.push(decode_project_mesh(row)?);
            }
            Ok(out)
        })
    }

    pub fn delete_project_mesh(&self, actor: &str, project_id: &str) -> Result<bool> {
        if !valid_actor(actor) || !valid_net_id(project_id) {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let deleted = tx.execute(
            "DELETE FROM cp_project_meshes WHERE project_id = $1",
            &[&project_id],
        )?;
        if deleted == 1 {
            record_audit(&mut tx, "project_mesh", project_id, "delete", actor)?;
        }
        tx.commit()?;
        Ok(deleted == 1)
    }

    pub fn upsert_alert_rule(
        &self,
        actor: &str,
        rule: &AlertRuleConfig,
    ) -> Result<AlertRuleConfig> {
        if !valid_actor(actor) || !rule.valid() {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let row = tx.query_one(
            &format!(
                "INSERT INTO cp_alert_rules
                 (id, category, warn_percent, critical_percent, enabled, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (id) DO UPDATE SET
                    category = EXCLUDED.category,
                    warn_percent = EXCLUDED.warn_percent,
                    critical_percent = EXCLUDED.critical_percent,
                    enabled = EXCLUDED.enabled,
                    updated_at = EXCLUDED.updated_at
                 RETURNING {ALERT_RULE_COLUMNS}"
            ),
            &[
                &rule.id,
                &rule.category,
                &i16::from(rule.warn_percent),
                &i16::from(rule.critical_percent),
                &rule.enabled,
                &(rule.updated_at as i64),
            ],
        )?;
        let saved = decode_alert_rule(&row)?;
        record_audit(&mut tx, "alert_rule", &saved.id, "upsert", actor)?;
        tx.commit()?;
        Ok(saved)
    }

    pub fn list_alert_rules(&self) -> Result<Vec<AlertRuleConfig>> {
        self.1.snapshot(|tx| {
            let mut out = Vec::new();
            for row in tx.query(
                &format!("SELECT {ALERT_RULE_COLUMNS} FROM cp_alert_rules ORDER BY id ASC"),
                &[],
            )? {
                out.push(decode_alert_rule(&row)?);
            }
            Ok(out)
        })
    }

    pub fn record_backup_status(
        &self,
        actor: &str,
        record: &BackupStatusRecord,
    ) -> Result<BackupStatusRecord> {
        if !valid_actor(actor) || !record.valid() {
            return Err(Error::Invalid);
        }
        let verified_at = record.verified_at.map(|v| v as i64);

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let row = tx.query_one(
            &format!(
                "INSERT INTO cp_backup_records
                 (backup_id, target, state, size_bytes, operations_count,
                  completed_at, verified_at, manifest_sha256)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (backup_id) DO UPDATE SET
                    target = EXCLUDED.target,
                    state = EXCLUDED.state,
                    size_bytes = EXCLUDED.size_bytes,
                    operations_count = EXCLUDED.operations_count,
                    completed_at = EXCLUDED.completed_at,
                    verified_at = EXCLUDED.verified_at,
                    manifest_sha256 = EXCLUDED.manifest_sha256
                 RETURNING {BACKUP_COLUMNS}"
            ),
            &[
                &record.backup_id,
                &record.target.as_str(),
                &record.state.as_str(),
                &(record.size_bytes as i64),
                &(record.operations_count as i64),
                &(record.completed_at as i64),
                &verified_at,
                &record.manifest_sha256,
            ],
        )?;
        let saved = decode_backup_record(&row)?;
        record_audit(&mut tx, "backup_record", &saved.backup_id, "record", actor)?;
        tx.commit()?;
        Ok(saved)
    }

    pub fn list_backup_records(&self) -> Result<Vec<BackupStatusRecord>> {
        self.1.snapshot(|tx| {
            let mut out = Vec::new();
            for row in tx.query(
                &format!(
                    "SELECT {BACKUP_COLUMNS} FROM cp_backup_records
                     ORDER BY completed_at DESC, backup_id ASC LIMIT 200"
                ),
                &[],
            )? {
                out.push(decode_backup_record(&row)?);
            }
            Ok(out)
        })
    }
}

#[cfg(test)]
pub(super) fn test_net_plane(writer: &Writer) {
    use cells_core::net_plane::MeshTransport;

    // 1. Egress policy CRUD + member scoping.
    let global_policy = EgressPolicy {
        id: "egress-global".into(),
        name: "Global Default".into(),
        description: "Baseline global allowlist".into(),
        mode: EgressMode::Allowlist,
        allowed_domains: vec!["github.com".into()],
        allowed_cidrs: vec!["198.51.100.0/24".into()],
        allowed_ports: vec![443],
        block_private_cidrs: true,
        proxy_profile: None,
        team_id: None,
        updated_at: 1_700_000_000,
    };
    let team_a_policy = EgressPolicy {
        id: "egress-team-a".into(),
        name: "Team Alpha".into(),
        description: "Alpha package mirrors".into(),
        mode: EgressMode::Allowlist,
        allowed_domains: vec!["*.npmjs.org".into()],
        allowed_cidrs: vec![],
        allowed_ports: vec![443],
        block_private_cidrs: true,
        proxy_profile: None,
        team_id: Some("team-alpha".into()),
        updated_at: 1_700_000_001,
    };
    let team_b_policy = EgressPolicy {
        id: "egress-team-b".into(),
        name: "Team Beta".into(),
        description: "Beta proxy".into(),
        mode: EgressMode::ProxyOnly,
        allowed_domains: vec![],
        allowed_cidrs: vec![],
        allowed_ports: vec![443],
        block_private_cidrs: true,
        proxy_profile: Some("corp-proxy".into()),
        team_id: Some("team-beta".into()),
        updated_at: 1_700_000_002,
    };
    assert_eq!(
        writer
            .upsert_egress_policy("operator", &global_policy)
            .unwrap(),
        global_policy
    );
    writer
        .upsert_egress_policy("operator", &team_a_policy)
        .unwrap();
    writer
        .upsert_egress_policy("operator", &team_b_policy)
        .unwrap();
    assert_eq!(writer.list_egress_policies().unwrap().len(), 3);

    // 2. WireGuard peer CRUD.
    let peer = WgPeer {
        host: "coder-01".into(),
        region: "us-east".into(),
        zone: "us-east-1a".into(),
        pool: "general".into(),
        public_key: format!("{}=", "A".repeat(43)),
        endpoint: Some("203.0.113.10:51820".into()),
        mesh_ip: "10.100.0.1".into(),
        allowed_ips: vec!["10.100.0.1/32".into()],
        last_handshake_at: Some(1_700_000_010),
        rtt_ms: Some(9),
        direct_routing_enabled: true,
        status: WgPeerStatus::Healthy,
        updated_at: 1_700_000_010,
    };
    assert_eq!(writer.upsert_wg_peer("operator", &peer).unwrap(), peer);
    assert_eq!(writer.list_wg_peers().unwrap(), vec![peer.clone()]);

    // 3. Project meshes + strict owner filtering + member egress visibility.
    let alice_mesh = ProjectMeshSummary {
        project_id: "proj-alice".into(),
        name: "Alice App".into(),
        owner: "alice".into(),
        team_id: Some("team-alpha".into()),
        member_cells: vec!["cell-a1".into(), "cell-a2".into()],
        rules: vec![ProjectMeshRule {
            from_cell: "cell-a1".into(),
            to_cell: "cell-a2".into(),
            port: 8080,
            protocol: "tcp".into(),
            active_streams: 2,
            transport: MeshTransport::Wireguard,
        }],
        total_streams: 2,
        updated_at: 1_700_000_020,
    };
    let bob_mesh = ProjectMeshSummary {
        project_id: "proj-bob".into(),
        name: "Bob App".into(),
        owner: "bob".into(),
        team_id: Some("team-beta".into()),
        member_cells: vec!["cell-b1".into()],
        rules: vec![],
        total_streams: 0,
        updated_at: 1_700_000_021,
    };
    writer.upsert_project_mesh("operator", &alice_mesh).unwrap();
    writer.upsert_project_mesh("operator", &bob_mesh).unwrap();
    assert_eq!(writer.list_project_meshes(None).unwrap().len(), 2);
    assert_eq!(
        writer.list_project_meshes(Some("alice")).unwrap(),
        vec![alice_mesh.clone()]
    );
    assert_eq!(
        writer.list_project_meshes(Some("bob")).unwrap(),
        vec![bob_mesh.clone()]
    );

    let alice_policies = writer.list_member_egress_policies("alice").unwrap();
    let alice_ids: Vec<&str> = alice_policies.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(alice_ids, vec!["egress-global", "egress-team-a"]);

    let bob_policies = writer.list_member_egress_policies("bob").unwrap();
    let bob_ids: Vec<&str> = bob_policies.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(bob_ids, vec!["egress-global", "egress-team-b"]);

    // 4. Alert rules.
    let rule = AlertRuleConfig {
        id: "rule-cpu".into(),
        category: "capacity_pressure".into(),
        warn_percent: 80,
        critical_percent: 95,
        enabled: true,
        updated_at: 1_700_000_030,
    };
    assert_eq!(writer.upsert_alert_rule("operator", &rule).unwrap(), rule);
    assert_eq!(writer.list_alert_rules().unwrap(), vec![rule]);

    // 5. Backup status records.
    let backup = BackupStatusRecord {
        backup_id: "bkp-001".into(),
        target: BackupTarget::OffsiteS3,
        state: BackupState::Verified,
        size_bytes: 2048,
        operations_count: 15,
        completed_at: 1_700_000_040,
        verified_at: Some(1_700_000_045),
        manifest_sha256: "b".repeat(64),
    };
    assert_eq!(
        writer.record_backup_status("operator", &backup).unwrap(),
        backup
    );
    assert_eq!(writer.list_backup_records().unwrap(), vec![backup]);

    // 6. Deletions return true once and false thereafter.
    assert!(
        writer
            .delete_egress_policy("operator", "egress-team-b")
            .unwrap()
    );
    assert!(
        !writer
            .delete_egress_policy("operator", "egress-team-b")
            .unwrap()
    );
    assert!(writer.delete_wg_peer("operator", "coder-01").unwrap());
    assert!(!writer.delete_wg_peer("operator", "coder-01").unwrap());
    assert!(writer.delete_project_mesh("operator", "proj-bob").unwrap());
    assert!(!writer.delete_project_mesh("operator", "proj-bob").unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_contains_all_tables_and_strict_checks() {
        let sql = include_str!("net_plane.sql");
        for table in [
            "cp_egress_policies",
            "cp_wg_peers",
            "cp_project_meshes",
            "cp_alert_rules",
            "cp_backup_records",
            "cp_net_audit",
        ] {
            assert!(sql.contains(table), "missing table {table}");
        }
        assert!(sql.contains("CHECK (warn_percent < critical_percent)"));
        assert!(sql.contains("CHECK ((state = 'verified') = (verified_at IS NOT NULL))"));
        assert!(sql.contains("'offsite-s3'"));
        assert!(sql.contains("'offsite-fs'"));
        assert_eq!(ADVISORY_LOCK_KEY, 438_496_305_003);
    }

    #[test]
    fn member_egress_policy_filter_isolates_teams() {
        let mk = |id: &str, team: Option<&str>| EgressPolicy {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            mode: EgressMode::DenyAll,
            allowed_domains: vec![],
            allowed_cidrs: vec![],
            allowed_ports: vec![443],
            block_private_cidrs: true,
            proxy_profile: None,
            team_id: team.map(str::to_owned),
            updated_at: 100,
        };
        let policies = vec![
            mk("global-1", None),
            mk("team-a-1", Some("team-a")),
            mk("team-b-1", Some("team-b")),
        ];
        let alice_teams = BTreeSet::from(["team-a".to_owned()]);
        let visible = filter_member_egress_policies(policies.clone(), &alice_teams);
        let ids: Vec<&str> = visible.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["global-1", "team-a-1"]);

        let empty_teams = BTreeSet::new();
        let visible_none = filter_member_egress_policies(policies, &empty_teams);
        let ids_none: Vec<&str> = visible_none.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids_none, vec!["global-1"]);
    }
}
