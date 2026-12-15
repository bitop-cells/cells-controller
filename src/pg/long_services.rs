//! Durable long-running service definitions and ingress route bindings (RC78 & RC80).
//!
//! All mutations serialize under PostgreSQL transaction advisory lock `438496305003`
//! and enforce strict tenant ownership, foreign-key deletion protection, and
//! global `(hostname, path_prefix)` anti-hijacking guarantees.

use super::{Writer, tasks::Error};
use cells_core::{
    compute::label,
    long_services::{
        HealthProbe, IngressAuthMode, IngressRoute, IngressTlsMode, LongRunningService, MAX,
        MAX_BACKOFF_SECONDS, RestartPolicy, ServiceHealth, SharedMount, cell_id, valid_resource_id,
    },
};
use postgres::{IsolationLevel, Row, Transaction};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Error>;

const ADVISORY_LOCK_KEY: i64 = 438496305003;

const SERVICE_COLUMNS: &str = "
    id, name, project_id, owner, team_id, runtime, image_id,
    vcpu, memory_mib, disk_gib, restart_policy, desired_running,
    auto_recover_on_reboot, health_probe::text AS health_probe,
    shared_mounts::text AS shared_mounts, egress_gateway_cell,
    current_cell_id, host, health, restart_count, backoff_seconds, updated_at
";

const INGRESS_COLUMNS: &str = "
    id, hostname, path_prefix, project_id, owner, target_service_id,
    target_port, websocket, tls_mode, auth_mode,
    allowed_teams::text AS allowed_teams, enabled, updated_at
";

/// Pure tenant ownership check used before any scoped read or mutation.
pub(crate) fn check_owner_scope(owner_scope: Option<&str>, resource_owner: &str) -> Result<()> {
    match owner_scope {
        None => Ok(()),
        Some(scope) if !label(scope) => Err(Error::Invalid),
        Some(scope) if scope == resource_owner => Ok(()),
        Some(_) => Err(Error::Denied),
    }
}

/// Pure anti-hijacking check for an existing `(hostname, path_prefix)` holder.
pub(crate) fn check_binding_holder(
    existing: Option<(&str, &str)>,
    incoming_id: &str,
    incoming_owner: &str,
) -> Result<()> {
    match existing {
        None => Ok(()),
        Some((existing_id, existing_owner)) => {
            if existing_id != incoming_id || existing_owner != incoming_owner {
                Err(Error::Conflict)
            } else {
                Ok(())
            }
        }
    }
}

/// Pure validation of a controller health report before touching PostgreSQL.
pub(crate) fn validate_health_report(
    id: &str,
    backoff_seconds: u32,
    current_cell_id: Option<&str>,
    host: Option<&str>,
    egress_gateway_cell: Option<&str>,
) -> Result<()> {
    if !valid_resource_id(id)
        || backoff_seconds > MAX_BACKOFF_SECONDS
        || !current_cell_id.is_none_or(cell_id)
        || !host.is_none_or(label)
    {
        return Err(Error::Invalid);
    }
    if let (Some(gw), Some(cur)) = (egress_gateway_cell, current_cell_id)
        && gw == cur
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn now() -> Result<u64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    if (1..=MAX).contains(&secs) {
        Ok(secs)
    } else {
        Err(Error::Unavailable)
    }
}

fn non_neg_u32(row: &Row, col: &str) -> Result<u32> {
    let raw: i32 = row.try_get(col)?;
    u32::try_from(raw).map_err(|_| Error::Unavailable)
}

fn port_u16(row: &Row, col: &str) -> Result<u16> {
    let raw: i32 = row.try_get(col)?;
    u16::try_from(raw)
        .ok()
        .filter(|&p| p >= 1)
        .ok_or(Error::Unavailable)
}

fn timestamp(row: &Row, col: &str) -> Result<u64> {
    let raw: i64 = row.try_get(col)?;
    u64::try_from(raw)
        .ok()
        .filter(|&v| (1..=MAX).contains(&v))
        .ok_or(Error::Unavailable)
}

fn decode_service(row: &Row) -> Result<LongRunningService> {
    let restart_policy =
        RestartPolicy::parse(row.try_get("restart_policy")?).ok_or(Error::Unavailable)?;
    let health = ServiceHealth::parse(row.try_get("health")?).ok_or(Error::Unavailable)?;
    let health_probe: Option<HealthProbe> =
        match row.try_get::<_, Option<String>>("health_probe")? {
            None => None,
            Some(raw) => Some(serde_json::from_str(&raw).map_err(|_| Error::Unavailable)?),
        };
    let shared_mounts_raw: String = row.try_get("shared_mounts")?;
    let shared_mounts: Vec<SharedMount> =
        serde_json::from_str(&shared_mounts_raw).map_err(|_| Error::Unavailable)?;

    let service = LongRunningService {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        project_id: row.try_get("project_id")?,
        owner: row.try_get("owner")?,
        team_id: row.try_get("team_id")?,
        runtime: row.try_get("runtime")?,
        image_id: row.try_get("image_id")?,
        vcpu: non_neg_u32(row, "vcpu")?,
        memory_mib: non_neg_u32(row, "memory_mib")?,
        disk_gib: non_neg_u32(row, "disk_gib")?,
        restart_policy,
        desired_running: row.try_get("desired_running")?,
        auto_recover_on_reboot: row.try_get("auto_recover_on_reboot")?,
        health_probe,
        shared_mounts,
        egress_gateway_cell: row.try_get("egress_gateway_cell")?,
        current_cell_id: row.try_get("current_cell_id")?,
        host: row.try_get("host")?,
        health,
        restart_count: non_neg_u32(row, "restart_count")?,
        backoff_seconds: non_neg_u32(row, "backoff_seconds")?,
        updated_at: timestamp(row, "updated_at")?,
    };
    if !service.valid() {
        return Err(Error::Unavailable);
    }
    Ok(service)
}

fn decode_ingress(row: &Row) -> Result<IngressRoute> {
    let tls_mode = IngressTlsMode::parse(row.try_get("tls_mode")?).ok_or(Error::Unavailable)?;
    let auth_mode = IngressAuthMode::parse(row.try_get("auth_mode")?).ok_or(Error::Unavailable)?;
    let teams_raw: String = row.try_get("allowed_teams")?;
    let allowed_teams: Vec<String> =
        serde_json::from_str(&teams_raw).map_err(|_| Error::Unavailable)?;

    let route = IngressRoute {
        id: row.try_get("id")?,
        hostname: row.try_get("hostname")?,
        path_prefix: row.try_get("path_prefix")?,
        project_id: row.try_get("project_id")?,
        owner: row.try_get("owner")?,
        target_service_id: row.try_get("target_service_id")?,
        target_port: port_u16(row, "target_port")?,
        websocket: row.try_get("websocket")?,
        tls_mode,
        auth_mode,
        allowed_teams,
        enabled: row.try_get("enabled")?,
        updated_at: timestamp(row, "updated_at")?,
    };
    if !route.valid() {
        return Err(Error::Unavailable);
    }
    Ok(route)
}

fn append_audit(
    tx: &mut Transaction<'_>,
    entity_kind: &str,
    entity_id: &str,
    action: &str,
    actor: &str,
    owner: &str,
    detail: &str,
) -> Result<()> {
    tx.execute(
        "INSERT INTO cp_service_audit (entity_kind, entity_id, action, actor, owner, detail)
         VALUES ($1, $2, $3, $4, $5, $6)",
        &[&entity_kind, &entity_id, &action, &actor, &owner, &detail],
    )?;
    Ok(())
}

impl Writer {
    /// Insert or update a long-running service definition.
    /// When `owner_scope` is `Some(owner)`, enforces that the caller only creates
    /// or modifies services owned by `owner`.
    pub fn upsert_service(
        &self,
        actor: &str,
        owner_scope: Option<&str>,
        service: &LongRunningService,
    ) -> Result<LongRunningService> {
        if !label(actor) || !service.valid() {
            return Err(Error::Invalid);
        }
        check_owner_scope(owner_scope, &service.owner)?;

        let probe_json = service
            .health_probe
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| Error::Invalid)?;
        let mounts_json =
            serde_json::to_string(&service.shared_mounts).map_err(|_| Error::Invalid)?;
        let vcpu = i32::try_from(service.vcpu).map_err(|_| Error::Invalid)?;
        let memory_mib = i32::try_from(service.memory_mib).map_err(|_| Error::Invalid)?;
        let disk_gib = i32::try_from(service.disk_gib).map_err(|_| Error::Invalid)?;
        let restart_count = i32::try_from(service.restart_count).map_err(|_| Error::Invalid)?;
        let backoff_seconds = i32::try_from(service.backoff_seconds).map_err(|_| Error::Invalid)?;
        let updated_at = i64::try_from(service.updated_at).map_err(|_| Error::Invalid)?;

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        if let Some(existing) = tx.query_opt(
            "SELECT owner, project_id FROM cp_services WHERE id = $1",
            &[&service.id],
        )? {
            let existing_owner: String = existing.try_get("owner")?;
            let existing_project: String = existing.try_get("project_id")?;
            check_owner_scope(owner_scope, &existing_owner)?;
            if existing_owner != service.owner || existing_project != service.project_id {
                let has_routes: bool = tx
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM cp_ingress_routes WHERE target_service_id = $1)",
                        &[&service.id],
                    )?
                    .try_get(0)?;
                if has_routes {
                    return Err(Error::Conflict);
                }
            }
        }

        let query = format!(
            "INSERT INTO cp_services (
                id, name, project_id, owner, team_id, runtime, image_id,
                vcpu, memory_mib, disk_gib, restart_policy, desired_running,
                auto_recover_on_reboot, health_probe, shared_mounts,
                egress_gateway_cell, current_cell_id, host, health,
                restart_count, backoff_seconds, updated_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11, $12,
                $13, $14::text::jsonb, $15::text::jsonb,
                $16, $17, $18, $19,
                $20, $21, $22
             )
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                project_id = EXCLUDED.project_id,
                owner = EXCLUDED.owner,
                team_id = EXCLUDED.team_id,
                runtime = EXCLUDED.runtime,
                image_id = EXCLUDED.image_id,
                vcpu = EXCLUDED.vcpu,
                memory_mib = EXCLUDED.memory_mib,
                disk_gib = EXCLUDED.disk_gib,
                restart_policy = EXCLUDED.restart_policy,
                desired_running = EXCLUDED.desired_running,
                auto_recover_on_reboot = EXCLUDED.auto_recover_on_reboot,
                health_probe = EXCLUDED.health_probe,
                shared_mounts = EXCLUDED.shared_mounts,
                egress_gateway_cell = EXCLUDED.egress_gateway_cell,
                current_cell_id = EXCLUDED.current_cell_id,
                host = EXCLUDED.host,
                health = EXCLUDED.health,
                restart_count = EXCLUDED.restart_count,
                backoff_seconds = EXCLUDED.backoff_seconds,
                updated_at = EXCLUDED.updated_at
             RETURNING {SERVICE_COLUMNS}"
        );
        let row = tx.query_one(
            &query,
            &[
                &service.id,
                &service.name,
                &service.project_id,
                &service.owner,
                &service.team_id,
                &service.runtime,
                &service.image_id,
                &vcpu,
                &memory_mib,
                &disk_gib,
                &service.restart_policy.as_str(),
                &service.desired_running,
                &service.auto_recover_on_reboot,
                &probe_json,
                &mounts_json,
                &service.egress_gateway_cell,
                &service.current_cell_id,
                &service.host,
                &service.health.as_str(),
                &restart_count,
                &backoff_seconds,
                &updated_at,
            ],
        )?;
        let saved = decode_service(&row)?;
        let detail = format!(
            "runtime={} desired={} policy={}",
            saved.runtime,
            saved.desired_running,
            saved.restart_policy.as_str()
        );
        append_audit(
            &mut tx,
            "service",
            &saved.id,
            "service_upserted",
            actor,
            &saved.owner,
            &detail,
        )?;
        tx.commit()?;
        Ok(saved)
    }

    /// List services from a consistent read-only snapshot, optionally filtered by owner.
    pub fn list_services(&self, owner_filter: Option<&str>) -> Result<Vec<LongRunningService>> {
        if !owner_filter.is_none_or(label) {
            return Err(Error::Invalid);
        }
        let query = format!(
            "SELECT {SERVICE_COLUMNS} FROM cp_services
             WHERE ($1::text IS NULL OR owner = $1)
             ORDER BY id ASC
             LIMIT 500"
        );
        self.1.snapshot(|tx| {
            let mut out = Vec::new();
            for row in tx.query(&query, &[&owner_filter])? {
                out.push(decode_service(&row)?);
            }
            Ok(out)
        })
    }

    /// Fetch a single service by ID, enforcing optional tenant owner scope.
    pub fn get_service(&self, id: &str, owner_scope: Option<&str>) -> Result<LongRunningService> {
        if !valid_resource_id(id) || !owner_scope.is_none_or(label) {
            return Err(Error::Invalid);
        }
        let query = format!("SELECT {SERVICE_COLUMNS} FROM cp_services WHERE id = $1");
        let service = self.1.snapshot(|tx| {
            let Some(row) = tx.query_opt(&query, &[&id])? else {
                return Err(Error::Unknown);
            };
            decode_service(&row)
        })?;
        check_owner_scope(owner_scope, &service.owner)?;
        Ok(service)
    }

    /// Update a service's desired running state under the advisory lock.
    pub fn set_service_desired(
        &self,
        actor: &str,
        id: &str,
        owner_scope: Option<&str>,
        desired_running: bool,
    ) -> Result<LongRunningService> {
        if !label(actor) || !valid_resource_id(id) || !owner_scope.is_none_or(label) {
            return Err(Error::Invalid);
        }
        let ts = now()?;
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let Some(existing) = tx.query_opt(
            "SELECT owner, updated_at FROM cp_services WHERE id = $1",
            &[&id],
        )?
        else {
            return Err(Error::Unknown);
        };
        let owner: String = existing.try_get("owner")?;
        let prev_updated = timestamp(&existing, "updated_at")?;
        check_owner_scope(owner_scope, &owner)?;

        let next_updated = i64::try_from(ts.max(prev_updated)).map_err(|_| Error::Invalid)?;
        let query = format!(
            "UPDATE cp_services
             SET desired_running = $2, updated_at = $3
             WHERE id = $1
             RETURNING {SERVICE_COLUMNS}"
        );
        let row = tx.query_one(&query, &[&id, &desired_running, &next_updated])?;
        let updated = decode_service(&row)?;
        let detail = format!("desired_running={desired_running}");
        append_audit(
            &mut tx,
            "service",
            &updated.id,
            "service_desired_changed",
            actor,
            &updated.owner,
            &detail,
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Record observed runtime health, restart counters, backoff, and placement
    /// for a long-running service.
    pub fn record_service_health(
        &self,
        id: &str,
        health: ServiceHealth,
        restart_count: u32,
        backoff_seconds: u32,
        current_cell_id: Option<&str>,
        host: Option<&str>,
    ) -> Result<LongRunningService> {
        validate_health_report(id, backoff_seconds, current_cell_id, host, None)?;
        let restart_count_i32 = i32::try_from(restart_count).map_err(|_| Error::Invalid)?;
        let backoff_i32 = i32::try_from(backoff_seconds).map_err(|_| Error::Invalid)?;
        let ts = now()?;

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let Some(existing) = tx.query_opt(
            "SELECT owner, egress_gateway_cell, updated_at FROM cp_services WHERE id = $1",
            &[&id],
        )?
        else {
            return Err(Error::Unknown);
        };
        let egress_gw: Option<String> = existing.try_get("egress_gateway_cell")?;
        validate_health_report(
            id,
            backoff_seconds,
            current_cell_id,
            host,
            egress_gw.as_deref(),
        )?;
        let prev_updated = timestamp(&existing, "updated_at")?;
        let next_updated = i64::try_from(ts.max(prev_updated)).map_err(|_| Error::Invalid)?;

        let query = format!(
            "UPDATE cp_services
             SET health = $2,
                 restart_count = $3,
                 backoff_seconds = $4,
                 current_cell_id = $5,
                 host = $6,
                 updated_at = $7
             WHERE id = $1
             RETURNING {SERVICE_COLUMNS}"
        );
        let row = tx.query_one(
            &query,
            &[
                &id,
                &health.as_str(),
                &restart_count_i32,
                &backoff_i32,
                &current_cell_id,
                &host,
                &next_updated,
            ],
        )?;
        let updated = decode_service(&row)?;
        let detail = format!(
            "health={} restarts={} backoff={}",
            updated.health.as_str(),
            updated.restart_count,
            updated.backoff_seconds
        );
        append_audit(
            &mut tx,
            "service",
            &updated.id,
            "service_health_recorded",
            "controller",
            &updated.owner,
            &detail,
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Delete a service definition. Refuses with `Error::Conflict` if any
    /// ingress route still references the service.
    pub fn delete_service(&self, actor: &str, id: &str, owner_scope: Option<&str>) -> Result<()> {
        if !label(actor) || !valid_resource_id(id) || !owner_scope.is_none_or(label) {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let Some(existing) = tx.query_opt("SELECT owner FROM cp_services WHERE id = $1", &[&id])?
        else {
            return Err(Error::Unknown);
        };
        let owner: String = existing.try_get("owner")?;
        check_owner_scope(owner_scope, &owner)?;

        let referenced: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM cp_ingress_routes WHERE target_service_id = $1)",
                &[&id],
            )?
            .try_get(0)?;
        if referenced {
            return Err(Error::Conflict);
        }

        let deleted = tx.execute("DELETE FROM cp_services WHERE id = $1", &[&id])?;
        if deleted != 1 {
            return Err(Error::Unknown);
        }
        append_audit(
            &mut tx,
            "service",
            id,
            "service_deleted",
            actor,
            &owner,
            "deleted",
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Insert or update an ingress route.
    /// Prevents cross-tenant service targeting and returns `Error::Conflict` if
    /// another route or owner already holds `(hostname, path_prefix)`.
    pub fn upsert_ingress_route(
        &self,
        actor: &str,
        owner_scope: Option<&str>,
        route: &IngressRoute,
    ) -> Result<IngressRoute> {
        if !label(actor) || !route.valid() {
            return Err(Error::Invalid);
        }
        check_owner_scope(owner_scope, &route.owner)?;

        let teams_json = serde_json::to_string(&route.allowed_teams).map_err(|_| Error::Invalid)?;
        let target_port = i32::from(route.target_port);
        let updated_at = i64::try_from(route.updated_at).map_err(|_| Error::Invalid)?;

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let Some(svc) = tx.query_opt(
            "SELECT owner, project_id FROM cp_services WHERE id = $1",
            &[&route.target_service_id],
        )?
        else {
            return Err(Error::Unknown);
        };
        let svc_owner: String = svc.try_get("owner")?;
        let svc_project: String = svc.try_get("project_id")?;
        if svc_owner != route.owner {
            return Err(Error::Denied);
        }
        if svc_project != route.project_id {
            return Err(Error::Invalid);
        }

        if let Some(existing) = tx.query_opt(
            "SELECT owner FROM cp_ingress_routes WHERE id = $1",
            &[&route.id],
        )? {
            let existing_owner: String = existing.try_get("owner")?;
            check_owner_scope(owner_scope, &existing_owner)?;
            if existing_owner != route.owner {
                return Err(Error::Conflict);
            }
        }

        let holder = tx
            .query_opt(
                "SELECT id, owner FROM cp_ingress_routes
                 WHERE hostname = $1 AND path_prefix = $2",
                &[&route.hostname, &route.path_prefix],
            )?
            .map(|r| -> Result<(String, String)> { Ok((r.try_get("id")?, r.try_get("owner")?)) })
            .transpose()?;
        check_binding_holder(
            holder.as_ref().map(|(i, o)| (i.as_str(), o.as_str())),
            &route.id,
            &route.owner,
        )?;

        let query = format!(
            "INSERT INTO cp_ingress_routes (
                id, hostname, path_prefix, project_id, owner, target_service_id,
                target_port, websocket, tls_mode, auth_mode, allowed_teams,
                enabled, updated_at
             ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10, $11::text::jsonb,
                $12, $13
             )
             ON CONFLICT (id) DO UPDATE SET
                hostname = EXCLUDED.hostname,
                path_prefix = EXCLUDED.path_prefix,
                project_id = EXCLUDED.project_id,
                owner = EXCLUDED.owner,
                target_service_id = EXCLUDED.target_service_id,
                target_port = EXCLUDED.target_port,
                websocket = EXCLUDED.websocket,
                tls_mode = EXCLUDED.tls_mode,
                auth_mode = EXCLUDED.auth_mode,
                allowed_teams = EXCLUDED.allowed_teams,
                enabled = EXCLUDED.enabled,
                updated_at = EXCLUDED.updated_at
             RETURNING {INGRESS_COLUMNS}"
        );
        let row = tx.query_one(
            &query,
            &[
                &route.id,
                &route.hostname,
                &route.path_prefix,
                &route.project_id,
                &route.owner,
                &route.target_service_id,
                &target_port,
                &route.websocket,
                &route.tls_mode.as_str(),
                &route.auth_mode.as_str(),
                &teams_json,
                &route.enabled,
                &updated_at,
            ],
        )?;
        let saved = decode_ingress(&row)?;
        let detail = format!(
            "target={} port={} tls={} auth={} enabled={}",
            saved.target_service_id,
            saved.target_port,
            saved.tls_mode.as_str(),
            saved.auth_mode.as_str(),
            saved.enabled
        );
        append_audit(
            &mut tx,
            "ingress_route",
            &saved.id,
            "ingress_upserted",
            actor,
            &saved.owner,
            &detail,
        )?;
        tx.commit()?;
        Ok(saved)
    }

    /// List ingress routes from a consistent read-only snapshot, optionally filtered by owner.
    pub fn list_ingress_routes(&self, owner_filter: Option<&str>) -> Result<Vec<IngressRoute>> {
        if !owner_filter.is_none_or(label) {
            return Err(Error::Invalid);
        }
        let query = format!(
            "SELECT {INGRESS_COLUMNS} FROM cp_ingress_routes
             WHERE ($1::text IS NULL OR owner = $1)
             ORDER BY hostname ASC, path_prefix ASC, id ASC
             LIMIT 500"
        );
        self.1.snapshot(|tx| {
            let mut out = Vec::new();
            for row in tx.query(&query, &[&owner_filter])? {
                out.push(decode_ingress(&row)?);
            }
            Ok(out)
        })
    }

    /// Fetch a single ingress route by ID, enforcing optional tenant owner scope.
    pub fn get_ingress_route(&self, id: &str, owner_scope: Option<&str>) -> Result<IngressRoute> {
        if !valid_resource_id(id) || !owner_scope.is_none_or(label) {
            return Err(Error::Invalid);
        }
        let query = format!("SELECT {INGRESS_COLUMNS} FROM cp_ingress_routes WHERE id = $1");
        let route = self.1.snapshot(|tx| {
            let Some(row) = tx.query_opt(&query, &[&id])? else {
                return Err(Error::Unknown);
            };
            decode_ingress(&row)
        })?;
        check_owner_scope(owner_scope, &route.owner)?;
        Ok(route)
    }

    /// Delete an ingress route, enforcing optional tenant owner scope.
    pub fn delete_ingress_route(
        &self,
        actor: &str,
        id: &str,
        owner_scope: Option<&str>,
    ) -> Result<()> {
        if !label(actor) || !valid_resource_id(id) || !owner_scope.is_none_or(label) {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let Some(existing) =
            tx.query_opt("SELECT owner FROM cp_ingress_routes WHERE id = $1", &[&id])?
        else {
            return Err(Error::Unknown);
        };
        let owner: String = existing.try_get("owner")?;
        check_owner_scope(owner_scope, &owner)?;

        let deleted = tx.execute("DELETE FROM cp_ingress_routes WHERE id = $1", &[&id])?;
        if deleted != 1 {
            return Err(Error::Unknown);
        }
        append_audit(
            &mut tx,
            "ingress_route",
            id,
            "ingress_deleted",
            actor,
            &owner,
            "deleted",
        )?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
pub(super) fn test_long_services(writer: &Writer) {
    let cell_a = format!("c-{}", "a".repeat(32));
    let cell_b = format!("c-{}", "b".repeat(32));

    let alice_svc = LongRunningService {
        id: "svc-alice-api".into(),
        name: "alice-api".into(),
        project_id: "proj-alice".into(),
        owner: "alice".into(),
        team_id: Some("platform".into()),
        runtime: "microvm".into(),
        image_id: "ubuntu:24.04".into(),
        vcpu: 2,
        memory_mib: 2048,
        disk_gib: 16,
        restart_policy: RestartPolicy::Always,
        desired_running: true,
        auto_recover_on_reboot: true,
        health_probe: Some(HealthProbe {
            protocol: "http".into(),
            port: 8080,
            path: Some("/healthz".into()),
            interval_seconds: 15,
            timeout_seconds: 5,
            failure_threshold: 3,
        }),
        shared_mounts: vec![SharedMount {
            volume_id: "vol-alice-01".into(),
            mount_path: "/var/lib/app".into(),
            read_only: false,
            rwx_shared: true,
        }],
        egress_gateway_cell: Some(cell_a.clone()),
        current_cell_id: None,
        host: None,
        health: ServiceHealth::Starting,
        restart_count: 0,
        backoff_seconds: 0,
        updated_at: 1_700_000_000,
    };

    let bob_svc = LongRunningService {
        id: "svc-bob-web".into(),
        name: "bob-web".into(),
        project_id: "proj-bob".into(),
        owner: "bob".into(),
        team_id: None,
        runtime: "container".into(),
        image_id: "ghcr.io/bitop-cells/web:v1".into(),
        vcpu: 1,
        memory_mib: 512,
        disk_gib: 4,
        restart_policy: RestartPolicy::OnFailure,
        desired_running: true,
        auto_recover_on_reboot: false,
        health_probe: Some(HealthProbe {
            protocol: "tcp".into(),
            port: 3000,
            path: None,
            interval_seconds: 10,
            timeout_seconds: 3,
            failure_threshold: 3,
        }),
        shared_mounts: vec![],
        egress_gateway_cell: None,
        current_cell_id: None,
        host: None,
        health: ServiceHealth::Starting,
        restart_count: 0,
        backoff_seconds: 0,
        updated_at: 1_700_000_000,
    };

    // Member cannot create a service owned by someone else.
    assert_eq!(
        writer.upsert_service("bob", Some("bob"), &alice_svc),
        Err(Error::Denied)
    );
    let saved_alice = writer
        .upsert_service("alice", Some("alice"), &alice_svc)
        .unwrap();
    assert_eq!(saved_alice, alice_svc);
    let saved_bob = writer.upsert_service("bob", Some("bob"), &bob_svc).unwrap();
    assert_eq!(saved_bob, bob_svc);

    // Owner-scoped listing isolates tenants.
    assert_eq!(writer.list_services(None).unwrap().len(), 2);
    assert_eq!(writer.list_services(Some("alice")).unwrap().len(), 1);
    assert_eq!(writer.list_services(Some("bob")).unwrap().len(), 1);
    assert_eq!(
        writer.get_service("svc-alice-api", Some("bob")),
        Err(Error::Denied)
    );

    // Record health & placement update; reject self-referential egress gateway.
    assert_eq!(
        writer.record_service_health(
            "svc-alice-api",
            ServiceHealth::Healthy,
            0,
            0,
            Some(&cell_a),
            Some("coder-01")
        ),
        Err(Error::Invalid)
    );
    let healthy = writer
        .record_service_health(
            "svc-alice-api",
            ServiceHealth::Healthy,
            1,
            10,
            Some(&cell_b),
            Some("coder-01"),
        )
        .unwrap();
    assert_eq!(healthy.health, ServiceHealth::Healthy);
    assert_eq!(healthy.current_cell_id.as_deref(), Some(cell_b.as_str()));
    assert_eq!(healthy.restart_count, 1);
    assert_eq!(healthy.backoff_seconds, 10);

    // Desired state mutation enforces owner scope.
    assert_eq!(
        writer.set_service_desired("bob", "svc-alice-api", Some("bob"), false),
        Err(Error::Denied)
    );
    let stopped = writer
        .set_service_desired("alice", "svc-alice-api", Some("alice"), false)
        .unwrap();
    assert!(!stopped.desired_running);

    // Ingress routes: Alice binds app.cells.bitop.dev/v1.
    let alice_route = IngressRoute {
        id: "rt-alice-api".into(),
        hostname: "app.cells.bitop.dev".into(),
        path_prefix: "/v1".into(),
        project_id: "proj-alice".into(),
        owner: "alice".into(),
        target_service_id: "svc-alice-api".into(),
        target_port: 8080,
        websocket: true,
        tls_mode: IngressTlsMode::AutoAcme,
        auth_mode: IngressAuthMode::TeamOnly,
        allowed_teams: vec!["platform".into()],
        enabled: true,
        updated_at: 1_700_000_001,
    };
    assert_eq!(
        writer
            .upsert_ingress_route("alice", Some("alice"), &alice_route)
            .unwrap(),
        alice_route
    );

    // Cross-tenant hostname+path hijacking fails with Conflict!
    let hijack_route = IngressRoute {
        id: "rt-bob-hijack".into(),
        hostname: "app.cells.bitop.dev".into(),
        path_prefix: "/v1".into(),
        project_id: "proj-bob".into(),
        owner: "bob".into(),
        target_service_id: "svc-bob-web".into(),
        target_port: 3000,
        websocket: false,
        tls_mode: IngressTlsMode::AutoAcme,
        auth_mode: IngressAuthMode::PortalOidc,
        allowed_teams: vec![],
        enabled: true,
        updated_at: 1_700_000_002,
    };
    assert_eq!(
        writer.upsert_ingress_route("bob", Some("bob"), &hijack_route),
        Err(Error::Conflict)
    );

    // Cross-tenant service targeting fails with Denied!
    let cross_target = IngressRoute {
        hostname: "bob.cells.bitop.dev".into(),
        target_service_id: "svc-alice-api".into(),
        ..hijack_route.clone()
    };
    assert_eq!(
        writer.upsert_ingress_route("bob", Some("bob"), &cross_target),
        Err(Error::Denied)
    );

    // Deleting a service with an active ingress route fails with Conflict (FK restrict).
    assert_eq!(
        writer.delete_service("alice", "svc-alice-api", Some("alice")),
        Err(Error::Conflict)
    );
    // Bob cannot delete Alice's ingress route.
    assert_eq!(
        writer.delete_ingress_route("bob", "rt-alice-api", Some("bob")),
        Err(Error::Denied)
    );

    // Deleting ingress route first allows deleting service cleanly.
    writer
        .delete_ingress_route("alice", "rt-alice-api", Some("alice"))
        .unwrap();
    writer
        .delete_service("alice", "svc-alice-api", Some("alice"))
        .unwrap();
    writer
        .delete_service("operator", "svc-bob-web", None)
        .unwrap();
    assert!(writer.list_services(None).unwrap().is_empty());
    assert!(writer.list_ingress_routes(None).unwrap().is_empty());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_owner_scope_and_anti_hijack_guards() {
        assert_eq!(check_owner_scope(None, "alice"), Ok(()));
        assert_eq!(check_owner_scope(Some("alice"), "alice"), Ok(()));
        assert_eq!(check_owner_scope(Some("bob"), "alice"), Err(Error::Denied));
        assert_eq!(
            check_owner_scope(Some("INVALID"), "alice"),
            Err(Error::Invalid)
        );

        // Unbound (hostname, path_prefix) is free.
        assert_eq!(check_binding_holder(None, "rt-1", "alice"), Ok(()));
        // Updating the same route owned by the same owner is allowed.
        assert_eq!(
            check_binding_holder(Some(("rt-1", "alice")), "rt-1", "alice"),
            Ok(())
        );
        // Different route ID or different owner holding (hostname, path_prefix) -> Conflict.
        assert_eq!(
            check_binding_holder(Some(("rt-1", "alice")), "rt-2", "bob"),
            Err(Error::Conflict)
        );
        assert_eq!(
            check_binding_holder(Some(("rt-1", "alice")), "rt-2", "alice"),
            Err(Error::Conflict)
        );
        assert_eq!(
            check_binding_holder(Some(("rt-1", "alice")), "rt-1", "bob"),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn pure_health_report_validation() {
        let c1 = format!("c-{}", "1".repeat(32));
        let c2 = format!("c-{}", "2".repeat(32));
        assert_eq!(
            validate_health_report("svc-01", 80, Some(&c1), Some("coder-01"), Some(&c2)),
            Ok(())
        );
        assert_eq!(
            validate_health_report("svc-01", 301, Some(&c1), Some("coder-01"), None),
            Err(Error::Invalid)
        );
        assert_eq!(
            validate_health_report("svc-01", 0, Some(&c1), Some("coder-01"), Some(&c1)),
            Err(Error::Invalid)
        );
        assert_eq!(
            validate_health_report("BAD", 0, None, None, None),
            Err(Error::Invalid)
        );
        assert_eq!(
            validate_health_report("svc-01", 0, Some("not-a-cell"), None, None),
            Err(Error::Invalid)
        );
        assert_eq!(
            validate_health_report("svc-01", 0, None, Some("BAD_HOST"), None),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn schema_sql_enforces_unique_hostname_path_and_fk_restrict() {
        let sql = include_str!("long_services.sql");
        assert!(sql.contains("CREATE TABLE IF NOT EXISTS cp_services"));
        assert!(sql.contains("CREATE TABLE IF NOT EXISTS cp_ingress_routes"));
        assert!(sql.contains("CREATE TABLE IF NOT EXISTS cp_service_audit"));
        assert!(sql.contains("UNIQUE (hostname, path_prefix)"));
        assert!(sql.contains("REFERENCES cp_services(id) ON DELETE RESTRICT"));
    }
}
