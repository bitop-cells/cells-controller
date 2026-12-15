//! PostgreSQL-backed dynamic control plane for policies, teams, users,
//! agents, compute pools, and immutable audit events (RC62).

use super::{Writer, tasks::Error};
use cells_core::control_plane::{
    AgentRecord, AuditEvent, PlatformPolicy, PoolSpec, SeedSnapshot, TeamRecord, UserRecord,
    UserRole, check_agent_ceiling,
};
use postgres::Transaction;
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Error>;

/// Resolved PostgreSQL dynamic agent identity with its owner and policy records.
pub struct DynamicAgentIdentity {
    pub agent: AgentRecord,
    pub owner: UserRecord,
    pub owner_policy: Option<PlatformPolicy>,
    pub agent_policy: Option<PlatformPolicy>,
}

const ADVISORY_LOCK_KEY: i64 = 438_496_305_003;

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

fn as_u32(v: i32) -> Result<u32> {
    u32::try_from(v).map_err(|_| Error::Unavailable)
}

fn as_u16(v: i16) -> Result<u16> {
    u16::try_from(v).map_err(|_| Error::Unavailable)
}

fn parse_str_vec(raw: &str) -> Result<Vec<String>> {
    serde_json::from_str(raw).map_err(|_| Error::Unavailable)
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
    tx.execute(
        "INSERT INTO cp_audit_events (actor, action, resource_kind, resource_id, summary, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
        &[&actor, &action, &kind, &id, &summary, &ts],
    )?;
    Ok(())
}

fn policy_from_row(row: &postgres::Row) -> Result<PlatformPolicy> {
    let idle: Option<i64> = row.try_get("idle_suspend_seconds")?;
    Ok(PlatformPolicy {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        allowed_isolations: parse_str_vec(row.try_get("allowed_isolations")?)?,
        allowed_networks: parse_str_vec(row.try_get("allowed_networks")?)?,
        egress_policy_id: row.try_get("egress_policy_id")?,
        allowed_image_ids: parse_str_vec(row.try_get("allowed_image_ids")?)?,
        max_cells_per_owner: as_u16(row.try_get("max_cells_per_owner")?)?,
        max_vcpu_per_cell: as_u32(row.try_get("max_vcpu_per_cell")?)?,
        max_memory_mib_per_cell: as_u32(row.try_get("max_memory_mib_per_cell")?)?,
        max_disk_gib_per_cell: as_u32(row.try_get("max_disk_gib_per_cell")?)?,
        max_lease_seconds: as_u64(row.try_get("max_lease_seconds")?)?,
        max_renewals: as_u16(row.try_get("max_renewals")?)?,
        idle_suspend_seconds: idle.map(as_u64).transpose()?,
        allow_human_direct_launch: row.try_get("allow_human_direct_launch")?,
        allow_self_service_agents: row.try_get("allow_self_service_agents")?,
        updated_at: as_u64(row.try_get("updated_at")?)?,
    })
}

fn team_from_row(row: &postgres::Row) -> Result<TeamRecord> {
    Ok(TeamRecord {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        max_cells: as_u16(row.try_get("max_cells")?)?,
        max_vcpu: as_u32(row.try_get("max_vcpu")?)?,
        max_memory_mib: as_u32(row.try_get("max_memory_mib")?)?,
        max_storage_gib: as_u32(row.try_get("max_storage_gib")?)?,
        default_policy_id: row.try_get("default_policy_id")?,
        created_at: as_u64(row.try_get("created_at")?)?,
        updated_at: as_u64(row.try_get("updated_at")?)?,
    })
}

fn user_from_row(row: &postgres::Row) -> Result<UserRecord> {
    let role_str: String = row.try_get("role")?;
    let role = UserRole::parse_str(&role_str).ok_or(Error::Unavailable)?;
    Ok(UserRecord {
        id: row.try_get("id")?,
        email: row.try_get("email")?,
        display_name: row.try_get("display_name")?,
        role,
        team_ids: parse_str_vec(row.try_get("team_ids")?)?,
        policy_id: row.try_get("policy_id")?,
        max_agents: as_u16(row.try_get("max_agents")?)?,
        enabled: row.try_get("enabled")?,
        created_at: as_u64(row.try_get("created_at")?)?,
        updated_at: as_u64(row.try_get("updated_at")?)?,
    })
}

fn agent_from_row(row: &postgres::Row) -> Result<AgentRecord> {
    Ok(AgentRecord {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        owner_user_id: row.try_get("owner_user_id")?,
        team_id: row.try_get("team_id")?,
        policy_id: row.try_get("policy_id")?,
        quota: as_u16(row.try_get("quota")?)?,
        allowed_network: row.try_get("allowed_network")?,
        cert_fingerprint: row.try_get("cert_fingerprint")?,
        enabled: row.try_get("enabled")?,
        description: row.try_get("description")?,
        created_at: as_u64(row.try_get("created_at")?)?,
        updated_at: as_u64(row.try_get("updated_at")?)?,
    })
}

fn pool_from_row(row: &postgres::Row) -> Result<PoolSpec> {
    Ok(PoolSpec {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        region: row.try_get("region")?,
        zone: row.try_get("zone")?,
        isolations: parse_str_vec(row.try_get("isolations")?)?,
        gpu_enabled: row.try_get("gpu_enabled")?,
        cpu_overcommit_bps: as_u32(row.try_get("cpu_overcommit_bps")?)?,
        memory_overcommit_bps: as_u32(row.try_get("memory_overcommit_bps")?)?,
        protected_vcpu: as_u32(row.try_get("protected_vcpu")?)?,
        protected_memory_mib: as_u32(row.try_get("protected_memory_mib")?)?,
        protected_disk_gib: as_u32(row.try_get("protected_disk_gib")?)?,
        accepting: row.try_get("accepting")?,
        updated_at: as_u64(row.try_get("updated_at")?)?,
    })
}

fn upsert_policy_tx(
    tx: &mut Transaction<'_>,
    actor: &str,
    action: &str,
    policy: &PlatformPolicy,
    ts: i64,
) -> Result<PlatformPolicy> {
    if !policy.valid() {
        return Err(Error::Invalid);
    }
    let isolations =
        serde_json::to_string(&policy.allowed_isolations).map_err(|_| Error::Invalid)?;
    let networks = serde_json::to_string(&policy.allowed_networks).map_err(|_| Error::Invalid)?;
    let images = serde_json::to_string(&policy.allowed_image_ids).map_err(|_| Error::Invalid)?;
    let max_cells = i16::try_from(policy.max_cells_per_owner).map_err(|_| Error::Invalid)?;
    let max_vcpu = i32::try_from(policy.max_vcpu_per_cell).map_err(|_| Error::Invalid)?;
    let max_mem = i32::try_from(policy.max_memory_mib_per_cell).map_err(|_| Error::Invalid)?;
    let max_disk = i32::try_from(policy.max_disk_gib_per_cell).map_err(|_| Error::Invalid)?;
    let max_lease = i64::try_from(policy.max_lease_seconds).map_err(|_| Error::Invalid)?;
    let max_renewals = i16::try_from(policy.max_renewals).map_err(|_| Error::Invalid)?;
    let idle: Option<i64> = policy
        .idle_suspend_seconds
        .map(i64::try_from)
        .transpose()
        .map_err(|_| Error::Invalid)?;

    let row = tx.query_one(
        "INSERT INTO cp_policies (
            id, name, description, allowed_isolations, allowed_networks,
            egress_policy_id, allowed_image_ids, max_cells_per_owner,
            max_vcpu_per_cell, max_memory_mib_per_cell, max_disk_gib_per_cell,
            max_lease_seconds, max_renewals, idle_suspend_seconds,
            allow_human_direct_launch, allow_self_service_agents, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
        ON CONFLICT (id) DO UPDATE SET
            name = EXCLUDED.name,
            description = EXCLUDED.description,
            allowed_isolations = EXCLUDED.allowed_isolations,
            allowed_networks = EXCLUDED.allowed_networks,
            egress_policy_id = EXCLUDED.egress_policy_id,
            allowed_image_ids = EXCLUDED.allowed_image_ids,
            max_cells_per_owner = EXCLUDED.max_cells_per_owner,
            max_vcpu_per_cell = EXCLUDED.max_vcpu_per_cell,
            max_memory_mib_per_cell = EXCLUDED.max_memory_mib_per_cell,
            max_disk_gib_per_cell = EXCLUDED.max_disk_gib_per_cell,
            max_lease_seconds = EXCLUDED.max_lease_seconds,
            max_renewals = EXCLUDED.max_renewals,
            idle_suspend_seconds = EXCLUDED.idle_suspend_seconds,
            allow_human_direct_launch = EXCLUDED.allow_human_direct_launch,
            allow_self_service_agents = EXCLUDED.allow_self_service_agents,
            updated_at = EXCLUDED.updated_at
        RETURNING *",
        &[
            &policy.id,
            &policy.name,
            &policy.description,
            &isolations,
            &networks,
            &policy.egress_policy_id,
            &images,
            &max_cells,
            &max_vcpu,
            &max_mem,
            &max_disk,
            &max_lease,
            &max_renewals,
            &idle,
            &policy.allow_human_direct_launch,
            &policy.allow_self_service_agents,
            &ts,
        ],
    )?;
    record_audit(
        tx,
        actor,
        action,
        "policy",
        &policy.id,
        &format!("policy {} ({})", policy.id, policy.name),
        ts,
    )?;
    policy_from_row(&row)
}

fn upsert_team_tx(
    tx: &mut Transaction<'_>,
    actor: &str,
    action: &str,
    team: &TeamRecord,
    ts: i64,
) -> Result<TeamRecord> {
    if !team.valid() {
        return Err(Error::Invalid);
    }
    let max_cells = i16::try_from(team.max_cells).map_err(|_| Error::Invalid)?;
    let max_vcpu = i32::try_from(team.max_vcpu).map_err(|_| Error::Invalid)?;
    let max_mem = i32::try_from(team.max_memory_mib).map_err(|_| Error::Invalid)?;
    let max_storage = i32::try_from(team.max_storage_gib).map_err(|_| Error::Invalid)?;
    let row = tx.query_one(
        "INSERT INTO cp_teams (
            id, name, description, max_cells, max_vcpu, max_memory_mib,
            max_storage_gib, default_policy_id, created_at, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)
        ON CONFLICT (id) DO UPDATE SET
            name = EXCLUDED.name,
            description = EXCLUDED.description,
            max_cells = EXCLUDED.max_cells,
            max_vcpu = EXCLUDED.max_vcpu,
            max_memory_mib = EXCLUDED.max_memory_mib,
            max_storage_gib = EXCLUDED.max_storage_gib,
            default_policy_id = EXCLUDED.default_policy_id,
            updated_at = EXCLUDED.updated_at
        RETURNING *",
        &[
            &team.id,
            &team.name,
            &team.description,
            &max_cells,
            &max_vcpu,
            &max_mem,
            &max_storage,
            &team.default_policy_id,
            &ts,
        ],
    )?;
    record_audit(
        tx,
        actor,
        action,
        "team",
        &team.id,
        &format!("team {} ({})", team.id, team.name),
        ts,
    )?;
    team_from_row(&row)
}

fn upsert_user_tx(
    tx: &mut Transaction<'_>,
    actor: &str,
    action: &str,
    user: &UserRecord,
    ts: i64,
) -> Result<UserRecord> {
    if !user.valid() {
        return Err(Error::Invalid);
    }
    let team_ids = serde_json::to_string(&user.team_ids).map_err(|_| Error::Invalid)?;
    let role = user.role.as_str();
    let max_agents = i16::try_from(user.max_agents).map_err(|_| Error::Invalid)?;
    let row = tx.query_one(
        "INSERT INTO cp_users (
            id, email, display_name, role, team_ids, policy_id,
            max_agents, enabled, created_at, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)
        ON CONFLICT (id) DO UPDATE SET
            email = EXCLUDED.email,
            display_name = EXCLUDED.display_name,
            role = EXCLUDED.role,
            team_ids = EXCLUDED.team_ids,
            policy_id = EXCLUDED.policy_id,
            max_agents = EXCLUDED.max_agents,
            enabled = EXCLUDED.enabled,
            updated_at = EXCLUDED.updated_at
        RETURNING *",
        &[
            &user.id,
            &user.email,
            &user.display_name,
            &role,
            &team_ids,
            &user.policy_id,
            &max_agents,
            &user.enabled,
            &ts,
        ],
    )?;
    record_audit(
        tx,
        actor,
        action,
        "user",
        &user.id,
        &format!("user {} role={}", user.id, role),
        ts,
    )?;
    user_from_row(&row)
}

fn upsert_agent_tx(
    tx: &mut Transaction<'_>,
    actor: &str,
    action: &str,
    agent: &AgentRecord,
    ts: i64,
) -> Result<AgentRecord> {
    if !agent.valid() {
        return Err(Error::Invalid);
    }
    let quota = i16::try_from(agent.quota).map_err(|_| Error::Invalid)?;
    let row = tx.query_one(
        "INSERT INTO cp_agents (
            id, name, owner_user_id, team_id, policy_id, quota,
            allowed_network, cert_fingerprint, enabled, description, created_at, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)
        ON CONFLICT (id) DO UPDATE SET
            name = EXCLUDED.name,
            owner_user_id = EXCLUDED.owner_user_id,
            team_id = EXCLUDED.team_id,
            policy_id = EXCLUDED.policy_id,
            quota = EXCLUDED.quota,
            allowed_network = EXCLUDED.allowed_network,
            cert_fingerprint = EXCLUDED.cert_fingerprint,
            enabled = EXCLUDED.enabled,
            description = EXCLUDED.description,
            updated_at = EXCLUDED.updated_at
        RETURNING *",
        &[
            &agent.id,
            &agent.name,
            &agent.owner_user_id,
            &agent.team_id,
            &agent.policy_id,
            &quota,
            &agent.allowed_network,
            &agent.cert_fingerprint,
            &agent.enabled,
            &agent.description,
            &ts,
        ],
    )?;
    record_audit(
        tx,
        actor,
        action,
        "agent",
        &agent.id,
        &format!(
            "agent {} owner={} quota={} net={}",
            agent.id, agent.owner_user_id, agent.quota, agent.allowed_network
        ),
        ts,
    )?;
    agent_from_row(&row)
}

fn upsert_pool_tx(
    tx: &mut Transaction<'_>,
    actor: &str,
    action: &str,
    pool: &PoolSpec,
    ts: i64,
) -> Result<PoolSpec> {
    if !pool.valid() {
        return Err(Error::Invalid);
    }
    let isolations = serde_json::to_string(&pool.isolations).map_err(|_| Error::Invalid)?;
    let cpu_bps = i32::try_from(pool.cpu_overcommit_bps).map_err(|_| Error::Invalid)?;
    let mem_bps = i32::try_from(pool.memory_overcommit_bps).map_err(|_| Error::Invalid)?;
    let p_vcpu = i32::try_from(pool.protected_vcpu).map_err(|_| Error::Invalid)?;
    let p_mem = i32::try_from(pool.protected_memory_mib).map_err(|_| Error::Invalid)?;
    let p_disk = i32::try_from(pool.protected_disk_gib).map_err(|_| Error::Invalid)?;
    let row = tx.query_one(
        "INSERT INTO cp_pools (
            id, name, region, zone, isolations, gpu_enabled,
            cpu_overcommit_bps, memory_overcommit_bps,
            protected_vcpu, protected_memory_mib, protected_disk_gib,
            accepting, updated_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
        ON CONFLICT (id) DO UPDATE SET
            name = EXCLUDED.name,
            region = EXCLUDED.region,
            zone = EXCLUDED.zone,
            isolations = EXCLUDED.isolations,
            gpu_enabled = EXCLUDED.gpu_enabled,
            cpu_overcommit_bps = EXCLUDED.cpu_overcommit_bps,
            memory_overcommit_bps = EXCLUDED.memory_overcommit_bps,
            protected_vcpu = EXCLUDED.protected_vcpu,
            protected_memory_mib = EXCLUDED.protected_memory_mib,
            protected_disk_gib = EXCLUDED.protected_disk_gib,
            accepting = EXCLUDED.accepting,
            updated_at = EXCLUDED.updated_at
        RETURNING *",
        &[
            &pool.id,
            &pool.name,
            &pool.region,
            &pool.zone,
            &isolations,
            &pool.gpu_enabled,
            &cpu_bps,
            &mem_bps,
            &p_vcpu,
            &p_mem,
            &p_disk,
            &pool.accepting,
            &ts,
        ],
    )?;
    record_audit(
        tx,
        actor,
        action,
        "pool",
        &pool.id,
        &format!("pool {} {}/{}", pool.id, pool.region, pool.zone),
        ts,
    )?;
    pool_from_row(&row)
}

fn verify_bundle_target_tx(
    tx: &mut Transaction<'_>,
    agent_id: &str,
    owner_scope: Option<&str>,
) -> Result<AgentRecord> {
    let Some(agent_row) = tx.query_opt("SELECT * FROM cp_agents WHERE id = $1", &[&agent_id])?
    else {
        return Err(Error::Unknown);
    };
    let agent = agent_from_row(&agent_row)?;
    if let Some(owner) = owner_scope
        && agent.owner_user_id != owner
    {
        return Err(Error::Denied);
    }
    if !agent.enabled {
        return Err(Error::Conflict);
    }
    let Some(user_row) = tx.query_opt(
        "SELECT * FROM cp_users WHERE id = $1",
        &[&agent.owner_user_id],
    )?
    else {
        return Err(Error::Conflict);
    };
    let user = user_from_row(&user_row)?;
    if !user.enabled {
        return Err(Error::Conflict);
    }
    if owner_scope.is_some() {
        let policy_id = user.policy_id.as_deref().ok_or(Error::Conflict)?;
        let policy_row = tx
            .query_opt("SELECT * FROM cp_policies WHERE id = $1", &[&policy_id])?
            .ok_or(Error::Conflict)?;
        let policy = policy_from_row(&policy_row)?;
        if check_agent_ceiling(&policy, &agent).is_err() {
            return Err(Error::Conflict);
        }
    }
    Ok(agent)
}

impl Writer {
    fn cp_tx<T>(&self, f: impl FnOnce(&mut Transaction<'_>, i64) -> Result<T>) -> Result<T> {
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let mut tx = db.transaction()?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        let ts = now_secs()?;
        let out = f(&mut tx, ts)?;
        tx.commit()?;
        Ok(out)
    }

    pub fn upsert_policy(&self, actor: &str, policy: &PlatformPolicy) -> Result<PlatformPolicy> {
        self.cp_tx(|tx, ts| upsert_policy_tx(tx, actor, "upsert", policy, ts))
    }

    pub fn list_policies(&self) -> Result<Vec<PlatformPolicy>> {
        self.cp_tx(|tx, _| {
            let rows = tx.query("SELECT * FROM cp_policies ORDER BY id", &[])?;
            rows.iter().map(policy_from_row).collect()
        })
    }

    pub fn get_policy(&self, id: &str) -> Result<Option<PlatformPolicy>> {
        self.cp_tx(|tx, _| {
            let row = tx.query_opt("SELECT * FROM cp_policies WHERE id = $1", &[&id])?;
            row.as_ref().map(policy_from_row).transpose()
        })
    }

    pub fn delete_policy(&self, actor: &str, id: &str) -> Result<bool> {
        self.cp_tx(|tx, ts| {
            let refs: i64 = tx
                .query_one(
                    "SELECT
                        (SELECT count(*) FROM cp_teams WHERE default_policy_id = $1) +
                        (SELECT count(*) FROM cp_users WHERE policy_id = $1) +
                        (SELECT count(*) FROM cp_agents WHERE policy_id = $1)",
                    &[&id],
                )?
                .get(0);
            if refs > 0 {
                return Err(Error::Conflict);
            }
            let n = tx.execute("DELETE FROM cp_policies WHERE id = $1", &[&id])?;
            if n > 0 {
                record_audit(tx, actor, "delete", "policy", id, "deleted policy", ts)?;
            }
            Ok(n > 0)
        })
    }

    pub fn upsert_team(&self, actor: &str, team: &TeamRecord) -> Result<TeamRecord> {
        self.cp_tx(|tx, ts| upsert_team_tx(tx, actor, "upsert", team, ts))
    }

    pub fn list_teams(&self) -> Result<Vec<TeamRecord>> {
        self.cp_tx(|tx, _| {
            let rows = tx.query("SELECT * FROM cp_teams ORDER BY id", &[])?;
            rows.iter().map(team_from_row).collect()
        })
    }

    pub fn delete_team(&self, actor: &str, id: &str) -> Result<bool> {
        self.cp_tx(|tx, ts| {
            let n = tx.execute("DELETE FROM cp_teams WHERE id = $1", &[&id])?;
            if n > 0 {
                record_audit(tx, actor, "delete", "team", id, "deleted team", ts)?;
            }
            Ok(n > 0)
        })
    }

    pub fn upsert_user(&self, actor: &str, user: &UserRecord) -> Result<UserRecord> {
        self.cp_tx(|tx, ts| upsert_user_tx(tx, actor, "upsert", user, ts))
    }

    pub fn list_users(&self) -> Result<Vec<UserRecord>> {
        self.cp_tx(|tx, _| {
            let rows = tx.query("SELECT * FROM cp_users ORDER BY id", &[])?;
            rows.iter().map(user_from_row).collect()
        })
    }

    pub fn delete_user(&self, actor: &str, id: &str) -> Result<bool> {
        self.cp_tx(|tx, ts| {
            let n = tx.execute("DELETE FROM cp_users WHERE id = $1", &[&id])?;
            if n > 0 {
                record_audit(tx, actor, "delete", "user", id, "deleted user", ts)?;
            }
            Ok(n > 0)
        })
    }

    pub fn upsert_agent_admin(&self, actor: &str, agent: &AgentRecord) -> Result<AgentRecord> {
        self.cp_tx(|tx, ts| upsert_agent_tx(tx, actor, "upsert", agent, ts))
    }

    /// Member self-service agent upsert: enforces owner ownership, max_agents,
    /// and the owner's effective policy ceiling so members cannot escalate.
    pub fn upsert_agent_member(&self, owner: &str, agent: &AgentRecord) -> Result<AgentRecord> {
        if !agent.valid() || agent.owner_user_id != owner {
            return Err(Error::Invalid);
        }
        self.cp_tx(|tx, ts| {
            if let Some(existing) = tx.query_opt(
                "SELECT owner_user_id FROM cp_agents WHERE id = $1",
                &[&agent.id],
            )? {
                let current_owner: String = existing.get(0);
                if current_owner != owner {
                    return Err(Error::Conflict);
                }
            }
            let user_row = tx
                .query_opt("SELECT * FROM cp_users WHERE id = $1", &[&owner])?
                .ok_or(Error::Invalid)?;
            let user = user_from_row(&user_row)?;
            if !user.enabled {
                return Err(Error::Conflict);
            }
            let count: i64 = tx
                .query_one(
                    "SELECT count(*) FROM cp_agents WHERE owner_user_id = $1 AND id <> $2",
                    &[&owner, &agent.id],
                )?
                .get(0);
            if count >= i64::from(user.max_agents) {
                return Err(Error::Conflict);
            }
            let policy_id = user.policy_id.as_deref().ok_or(Error::Conflict)?;
            let policy_row = tx
                .query_opt("SELECT * FROM cp_policies WHERE id = $1", &[&policy_id])?
                .ok_or(Error::Conflict)?;
            let policy = policy_from_row(&policy_row)?;
            if check_agent_ceiling(&policy, agent).is_err() {
                return Err(Error::Conflict);
            }
            upsert_agent_tx(tx, owner, "upsert", agent, ts)
        })
    }

    pub fn list_agents(&self, owner_filter: Option<&str>) -> Result<Vec<AgentRecord>> {
        self.cp_tx(|tx, _| {
            let rows = match owner_filter {
                Some(owner) => tx.query(
                    "SELECT * FROM cp_agents WHERE owner_user_id = $1 ORDER BY id",
                    &[&owner],
                )?,
                None => tx.query("SELECT * FROM cp_agents ORDER BY id", &[])?,
            };
            rows.iter().map(agent_from_row).collect()
        })
    }

    pub fn delete_agent(&self, actor: &str, id: &str, owner_scope: Option<&str>) -> Result<bool> {
        self.cp_tx(|tx, ts| {
            let n = match owner_scope {
                Some(owner) => tx.execute(
                    "DELETE FROM cp_agents WHERE id = $1 AND owner_user_id = $2",
                    &[&id, &owner],
                )?,
                None => tx.execute("DELETE FROM cp_agents WHERE id = $1", &[&id])?,
            };
            if n > 0 {
                record_audit(tx, actor, "delete", "agent", id, "deleted agent", ts)?;
            }
            Ok(n > 0)
        })
    }

    /// Resolves a dynamic agent by pinned SHA-256 certificate fingerprint
    /// together with its owner user and effective policy records in one
    /// consistent transaction (RC86).
    pub fn find_agent_by_fingerprint(
        &self,
        cert_fingerprint: &str,
    ) -> Result<Option<DynamicAgentIdentity>> {
        if cert_fingerprint.len() != 64
            || !cert_fingerprint
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::Invalid);
        }
        self.cp_tx(|tx, _| {
            let Some(agent_row) = tx.query_opt(
                "SELECT * FROM cp_agents WHERE cert_fingerprint = $1",
                &[&cert_fingerprint],
            )?
            else {
                return Ok(None);
            };
            let agent = agent_from_row(&agent_row)?;
            let Some(user_row) = tx.query_opt(
                "SELECT * FROM cp_users WHERE id = $1",
                &[&agent.owner_user_id],
            )?
            else {
                return Ok(None);
            };
            let owner = user_from_row(&user_row)?;
            let owner_policy = match owner.policy_id.as_deref() {
                Some(pid) => tx
                    .query_opt("SELECT * FROM cp_policies WHERE id = $1", &[&pid])?
                    .as_ref()
                    .map(policy_from_row)
                    .transpose()?,
                None => None,
            };
            let agent_policy = match agent.policy_id.as_deref() {
                Some(pid) => tx
                    .query_opt("SELECT * FROM cp_policies WHERE id = $1", &[&pid])?
                    .as_ref()
                    .map(policy_from_row)
                    .transpose()?,
                None => None,
            };
            Ok(Some(DynamicAgentIdentity {
                agent,
                owner,
                owner_policy,
                agent_policy,
            }))
        })
    }

    /// Preflights whether `agent_id` is eligible to mint a fresh credential
    /// bundle under optional member `owner_scope` (RC86).
    pub fn check_agent_bundle_target(
        &self,
        agent_id: &str,
        owner_scope: Option<&str>,
    ) -> Result<AgentRecord> {
        self.cp_tx(|tx, _| verify_bundle_target_tx(tx, agent_id, owner_scope))
    }

    /// Persists a freshly minted SHA-256 `cert_fingerprint` onto `cp_agents`
    /// and appends an immutable `cp_audit_events` record atomically (RC86).
    pub fn record_agent_cert_bundle(
        &self,
        actor: &str,
        agent_id: &str,
        owner_scope: Option<&str>,
        cert_fingerprint: &str,
    ) -> Result<AgentRecord> {
        if cert_fingerprint.len() != 64
            || !cert_fingerprint
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(Error::Invalid);
        }
        self.cp_tx(|tx, ts| {
            let _ = verify_bundle_target_tx(tx, agent_id, owner_scope)?;
            let row = tx.query_one(
                "UPDATE cp_agents
                 SET cert_fingerprint = $1, updated_at = $2
                 WHERE id = $3
                 RETURNING *",
                &[&cert_fingerprint, &ts, &agent_id],
            )?;
            let updated = agent_from_row(&row)?;
            record_audit(
                tx,
                actor,
                "upsert",
                "agent",
                agent_id,
                &format!("minted credential bundle principal=api-{agent_id} fp={cert_fingerprint}"),
                ts,
            )?;
            Ok(updated)
        })
    }

    pub fn effective_policy_for_user(&self, user_id: &str) -> Result<Option<PlatformPolicy>> {
        self.cp_tx(|tx, _| {
            let row = tx.query_opt(
                "SELECT p.* FROM cp_policies p
                 JOIN cp_users u ON u.policy_id = p.id
                 WHERE u.id = $1 AND u.enabled = TRUE",
                &[&user_id],
            )?;
            row.as_ref().map(policy_from_row).transpose()
        })
    }

    pub fn active_cells_for_actors(&self, actors: &[&str]) -> Result<u16> {
        if actors.is_empty() {
            return Ok(0);
        }
        self.cp_tx(|tx, _| {
            let count: i64 = tx
                .query_one(
                    "SELECT count(*) FROM ownership
                     WHERE actor = ANY($1::text[]) AND released_at IS NULL",
                    &[&actors],
                )?
                .get(0);
            Ok(u16::try_from(count.max(0)).unwrap_or(u16::MAX))
        })
    }

    pub fn upsert_pool(&self, actor: &str, pool: &PoolSpec) -> Result<PoolSpec> {
        self.cp_tx(|tx, ts| upsert_pool_tx(tx, actor, "upsert", pool, ts))
    }

    pub fn list_pools(&self) -> Result<Vec<PoolSpec>> {
        self.cp_tx(|tx, _| {
            let rows = tx.query("SELECT * FROM cp_pools ORDER BY region, zone, id", &[])?;
            rows.iter().map(pool_from_row).collect()
        })
    }

    pub fn delete_pool(&self, actor: &str, id: &str) -> Result<bool> {
        self.cp_tx(|tx, ts| {
            let n = tx.execute("DELETE FROM cp_pools WHERE id = $1", &[&id])?;
            if n > 0 {
                record_audit(tx, actor, "delete", "pool", id, "deleted pool", ts)?;
            }
            Ok(n > 0)
        })
    }

    pub fn list_cp_audit(
        &self,
        limit: i64,
        resource_kind: Option<&str>,
    ) -> Result<Vec<AuditEvent>> {
        let capped = limit.clamp(1, 500);
        self.cp_tx(|tx, _| {
            let rows = match resource_kind {
                Some(kind) => tx.query(
                    "SELECT * FROM cp_audit_events WHERE resource_kind = $1
                     ORDER BY seq DESC LIMIT $2",
                    &[&kind, &capped],
                )?,
                None => tx.query(
                    "SELECT * FROM cp_audit_events ORDER BY seq DESC LIMIT $1",
                    &[&capped],
                )?,
            };
            rows.iter()
                .map(|row| {
                    Ok(AuditEvent {
                        seq: row.try_get("seq")?,
                        actor: row.try_get("actor")?,
                        action: row.try_get("action")?,
                        resource_kind: row.try_get("resource_kind")?,
                        resource_id: row.try_get("resource_id")?,
                        summary: row.try_get("summary")?,
                        created_at: as_u64(row.try_get("created_at")?)?,
                    })
                })
                .collect()
        })
    }

    /// Idempotently seeds control-plane tables when empty without overwriting
    /// existing operator-managed rows.
    pub fn seed_control_plane_if_empty(
        &self,
        actor: &str,
        snapshot: &SeedSnapshot,
    ) -> Result<bool> {
        if !snapshot.valid() {
            return Err(Error::Invalid);
        }
        self.cp_tx(|tx, ts| {
            let existing: i64 = tx
                .query_one(
                    "SELECT
                        (SELECT count(*) FROM cp_policies) +
                        (SELECT count(*) FROM cp_teams) +
                        (SELECT count(*) FROM cp_users) +
                        (SELECT count(*) FROM cp_pools)",
                    &[],
                )?
                .get(0);
            if existing > 0 {
                return Ok(false);
            }
            for p in &snapshot.policies {
                upsert_policy_tx(tx, actor, "seed", p, ts)?;
            }
            for t in &snapshot.teams {
                upsert_team_tx(tx, actor, "seed", t, ts)?;
            }
            for u in &snapshot.users {
                upsert_user_tx(tx, actor, "seed", u, ts)?;
            }
            for a in &snapshot.agents {
                upsert_agent_tx(tx, actor, "seed", a, ts)?;
            }
            for pool in &snapshot.pools {
                upsert_pool_tx(tx, actor, "seed", pool, ts)?;
            }
            Ok(true)
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn test_control_plane(writer: &Writer) {
        let policy = PlatformPolicy {
            id: "dev-standard".into(),
            name: "Developer Standard".into(),
            description: "Baseline policy for human & agent compute".into(),
            allowed_isolations: vec!["microvm".into(), "container".into()],
            allowed_networks: vec!["none".into(), "project".into()],
            egress_policy_id: None,
            allowed_image_ids: vec![],
            max_cells_per_owner: 3,
            max_vcpu_per_cell: 4,
            max_memory_mib_per_cell: 8192,
            max_disk_gib_per_cell: 48,
            max_lease_seconds: 3600,
            max_renewals: 4,
            idle_suspend_seconds: Some(900),
            allow_human_direct_launch: true,
            allow_self_service_agents: true,
            updated_at: 0,
        };
        let team = TeamRecord {
            id: "engineering".into(),
            name: "Engineering".into(),
            description: "Core product team".into(),
            max_cells: 16,
            max_vcpu: 64,
            max_memory_mib: 131_072,
            max_storage_gib: 1024,
            default_policy_id: Some("dev-standard".into()),
            created_at: 0,
            updated_at: 0,
        };
        let alice = UserRecord {
            id: "alice".into(),
            email: "alice@bitop.dev".into(),
            display_name: "Alice".into(),
            role: UserRole::Member,
            team_ids: vec!["engineering".into()],
            policy_id: Some("dev-standard".into()),
            max_agents: 2,
            enabled: true,
            created_at: 0,
            updated_at: 0,
        };
        let pool = PoolSpec {
            id: "homelab-coders".into(),
            name: "Homelab Coders".into(),
            region: "homelab".into(),
            zone: "lan".into(),
            isolations: vec!["microvm".into(), "container".into()],
            gpu_enabled: false,
            cpu_overcommit_bps: 12_500,
            memory_overcommit_bps: 10_000,
            protected_vcpu: 2,
            protected_memory_mib: 2048,
            protected_disk_gib: 16,
            accepting: true,
            updated_at: 0,
        };

        // Seed once; second seed is a no-op so operator edits are preserved.
        let seeded = writer
            .seed_control_plane_if_empty(
                "operator",
                &SeedSnapshot {
                    policies: vec![policy.clone()],
                    teams: vec![team.clone()],
                    users: vec![alice.clone()],
                    agents: vec![],
                    pools: vec![pool.clone()],
                },
            )
            .unwrap();
        assert!(seeded);
        assert!(
            !writer
                .seed_control_plane_if_empty(
                    "operator",
                    &SeedSnapshot {
                        policies: vec![],
                        teams: vec![],
                        users: vec![],
                        agents: vec![],
                        pools: vec![],
                    }
                )
                .unwrap()
        );

        // Referenced policy cannot be deleted while team/user references it.
        assert!(matches!(
            writer.delete_policy("operator", "dev-standard"),
            Err(Error::Conflict)
        ));

        // Member self-service agent within policy ceiling succeeds.
        let agent = AgentRecord {
            id: "alice-ci".into(),
            name: "alice-ci".into(),
            owner_user_id: "alice".into(),
            team_id: Some("engineering".into()),
            policy_id: Some("dev-standard".into()),
            quota: 2,
            allowed_network: "project".into(),
            cert_fingerprint: Some("b".repeat(64)),
            enabled: true,
            description: "CI helper".into(),
            created_at: 0,
            updated_at: 0,
        };
        writer.upsert_agent_member("alice", &agent).unwrap();
        assert_eq!(writer.list_agents(Some("alice")).unwrap().len(), 1);

        // Member cannot escalate quota or network above owner policy.
        let mut escalated = agent.clone();
        escalated.id = "alice-bad".into();
        escalated.quota = 8;
        assert!(matches!(
            writer.upsert_agent_member("alice", &escalated),
            Err(Error::Conflict)
        ));
        escalated.quota = 1;
        escalated.allowed_network = "internet".into();
        assert!(matches!(
            writer.upsert_agent_member("alice", &escalated),
            Err(Error::Conflict)
        ));

        // Bundle target verification, fingerprint pinning, lookup, and revocation (RC86).
        let fp = "c".repeat(64);
        assert!(matches!(
            writer.check_agent_bundle_target("alice-ci", Some("bob")),
            Err(Error::Denied)
        ));
        writer
            .check_agent_bundle_target("alice-ci", Some("alice"))
            .unwrap();
        let minted = writer
            .record_agent_cert_bundle("alice", "alice-ci", Some("alice"), &fp)
            .unwrap();
        assert_eq!(minted.cert_fingerprint.as_deref(), Some(fp.as_str()));
        let found = writer
            .find_agent_by_fingerprint(&fp)
            .unwrap()
            .expect("agent lookup by pinned fingerprint");
        assert_eq!(found.agent.id, "alice-ci");
        assert_eq!(found.owner.id, "alice");
        assert_eq!(found.owner_policy.unwrap().id, "dev-standard");

        // Member cannot delete another user's agent; deleting immediately revokes fingerprint lookup.
        assert!(!writer.delete_agent("bob", "alice-ci", Some("bob")).unwrap());
        assert!(
            writer
                .delete_agent("alice", "alice-ci", Some("alice"))
                .unwrap()
        );
        assert!(writer.find_agent_by_fingerprint(&fp).unwrap().is_none());

        // Effective policy lookup works for enabled users.
        assert_eq!(
            writer
                .effective_policy_for_user("alice")
                .unwrap()
                .unwrap()
                .id,
            "dev-standard"
        );

        // Audit table is populated and append-only trigger blocks mutation.
        let events = writer.list_cp_audit(50, None).unwrap();
        assert!(events.len() >= 5);
        let mut db = writer.0.lock().unwrap();
        assert!(db.execute("DELETE FROM cp_audit_events", &[]).is_err());
        drop(db);

        // Cleanup pools, user, team, policy in reverse reference order.
        assert!(writer.delete_pool("operator", "homelab-coders").unwrap());
        assert!(writer.delete_user("operator", "alice").unwrap());
        assert!(writer.delete_team("operator", "engineering").unwrap());
        assert!(writer.delete_policy("operator", "dev-standard").unwrap());
    }
}
