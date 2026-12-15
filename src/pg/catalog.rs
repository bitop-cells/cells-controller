//! Durable images and launch templates catalog storage (RC64).
//!
//! All mutating operations are serialized under advisory lock `438496305003`
//! and append an immutable audit row to `cp_catalog_audit`.

use super::{Writer, tasks::Error};
use cells_core::catalog::{
    CatalogError, CatalogImage, ImageArch, ImageKind, ImageRuntime, ImageVisibility,
    LaunchTemplate, MAX, NetworkProfile, PolicyLimits, PoolCapabilities, ResolveTemplateRequest,
    ResolvedLaunchSpec, TemplateResolutionInput, TemplateScope, UpsertImage, UpsertTemplate,
    key as valid_key, resolve_template_launch, valid_catalog_id,
};
use cells_core::compute::label;
use postgres::{IsolationLevel, Row, Transaction};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Error>;

const ADVISORY_LOCK_KEY: i64 = 438_496_305_003;

const IMAGE_COLUMNS: &str = "
    id, name, runtime, kind, arch, reference, digest,
    size_mib, default_vcpu, default_memory_mib, default_disk_gib,
    visibility, team_id, enabled, description,
    floor(extract(epoch FROM created_at))::bigint AS created_at,
    floor(extract(epoch FROM updated_at))::bigint AS updated_at
";

const TEMPLATE_COLUMNS: &str = "
    id, name, description, scope, owner, team_id, image_id,
    runtime, arch, vcpu, memory_mib, disk_gib, network_profile,
    volume_ids, lease_seconds, max_renewals, idle_suspend_seconds, env_keys,
    floor(extract(epoch FROM created_at))::bigint AS created_at,
    floor(extract(epoch FROM updated_at))::bigint AS updated_at
";

/// Pure visibility check for member read access to a catalog image.
pub(crate) fn image_visible_to_member(image: &CatalogImage, team_id: Option<&str>) -> bool {
    if !image.enabled {
        return false;
    }
    match image.visibility {
        ImageVisibility::Global => true,
        ImageVisibility::Team => team_id.is_some() && image.team_id.as_deref() == team_id,
    }
}

/// Pure visibility check for member read access to a launch template.
pub(crate) fn template_visible_to_member(
    template: &LaunchTemplate,
    actor: &str,
    team_id: Option<&str>,
) -> bool {
    match template.scope {
        TemplateScope::Global => true,
        TemplateScope::Team => team_id.is_some() && template.team_id.as_deref() == team_id,
        TemplateScope::User => template.owner == actor,
    }
}

/// Pure ownership check for member mutation of an existing template.
pub(crate) fn member_owns_template(template: &LaunchTemplate, actor: &str) -> bool {
    template.scope == TemplateScope::User && template.owner == actor && template.team_id.is_none()
}

/// Pure check that an image's visibility permits a template with the given scope and team.
pub(crate) fn image_permits_template(
    image: &CatalogImage,
    scope: TemplateScope,
    template_team_id: Option<&str>,
    caller_team_id: Option<&str>,
) -> bool {
    match image.visibility {
        ImageVisibility::Global => true,
        ImageVisibility::Team => match scope {
            TemplateScope::Global => false,
            TemplateScope::Team => image.team_id.as_deref() == template_team_id,
            TemplateScope::User => {
                caller_team_id.is_some() && image.team_id.as_deref() == caller_team_id
            }
        },
    }
}

fn now() -> Result<u64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    (1..=MAX)
        .contains(&secs)
        .then_some(secs)
        .ok_or(Error::Unavailable)
}

fn to_u32(row: &Row, col: &str) -> Result<u32> {
    let raw: i32 = row.try_get(col)?;
    u32::try_from(raw).map_err(|_| Error::Unavailable)
}

fn to_u64(row: &Row, col: &str) -> Result<u64> {
    let raw: i64 = row.try_get(col)?;
    u64::try_from(raw)
        .ok()
        .filter(|&v| v <= MAX)
        .ok_or(Error::Unavailable)
}

fn to_opt_u64(row: &Row, col: &str) -> Result<Option<u64>> {
    match row.try_get::<_, Option<i64>>(col)? {
        None => Ok(None),
        Some(raw) => u64::try_from(raw)
            .ok()
            .filter(|&v| v <= MAX)
            .map(Some)
            .ok_or(Error::Unavailable),
    }
}

fn decode_image(row: &Row) -> Result<CatalogImage> {
    let image = CatalogImage {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        runtime: ImageRuntime::parse(row.try_get("runtime")?).ok_or(Error::Unavailable)?,
        kind: ImageKind::parse(row.try_get("kind")?).ok_or(Error::Unavailable)?,
        arch: ImageArch::parse(row.try_get("arch")?).ok_or(Error::Unavailable)?,
        reference: row.try_get("reference")?,
        digest: row.try_get("digest")?,
        size_mib: to_u32(row, "size_mib")?,
        default_vcpu: to_u32(row, "default_vcpu")?,
        default_memory_mib: to_u32(row, "default_memory_mib")?,
        default_disk_gib: to_u32(row, "default_disk_gib")?,
        visibility: ImageVisibility::parse(row.try_get("visibility")?).ok_or(Error::Unavailable)?,
        team_id: row.try_get("team_id")?,
        enabled: row.try_get("enabled")?,
        description: row.try_get("description")?,
        created_at: to_u64(row, "created_at")?,
        updated_at: to_u64(row, "updated_at")?,
    };
    if !image.valid() {
        return Err(Error::Unavailable);
    }
    Ok(image)
}

fn decode_template(row: &Row) -> Result<LaunchTemplate> {
    let template = LaunchTemplate {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        scope: TemplateScope::parse(row.try_get("scope")?).ok_or(Error::Unavailable)?,
        owner: row.try_get("owner")?,
        team_id: row.try_get("team_id")?,
        image_id: row.try_get("image_id")?,
        runtime: ImageRuntime::parse(row.try_get("runtime")?).ok_or(Error::Unavailable)?,
        arch: ImageArch::parse(row.try_get("arch")?).ok_or(Error::Unavailable)?,
        vcpu: to_u32(row, "vcpu")?,
        memory_mib: to_u32(row, "memory_mib")?,
        disk_gib: to_u32(row, "disk_gib")?,
        network_profile: NetworkProfile::parse(row.try_get("network_profile")?)
            .ok_or(Error::Unavailable)?,
        volume_ids: row.try_get("volume_ids")?,
        lease_seconds: to_u64(row, "lease_seconds")?,
        max_renewals: to_u32(row, "max_renewals")?,
        idle_suspend_seconds: to_opt_u64(row, "idle_suspend_seconds")?,
        env_keys: row.try_get("env_keys")?,
        created_at: to_u64(row, "created_at")?,
        updated_at: to_u64(row, "updated_at")?,
    };
    if !template.valid() {
        return Err(Error::Unavailable);
    }
    Ok(template)
}

struct AuditEntry<'a> {
    entity_kind: &'a str,
    entity_id: &'a str,
    action: &'a str,
    actor: &'a str,
    request_id: &'a str,
    summary: &'a str,
    recorded_at: u64,
}

fn append_audit(tx: &mut Transaction<'_>, entry: &AuditEntry<'_>) -> Result<()> {
    let inserted = tx.execute(
        "INSERT INTO cp_catalog_audit
         (entity_kind, entity_id, action, actor, request_id, summary, recorded_at)
         VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7::bigint))
         ON CONFLICT (request_id) DO NOTHING",
        &[
            &entry.entity_kind,
            &entry.entity_id,
            &entry.action,
            &entry.actor,
            &entry.request_id,
            &entry.summary,
            &(entry.recorded_at as i64),
        ],
    )?;
    if inserted != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn check_request_id_unused(tx: &mut Transaction<'_>, request_id: &str) -> Result<()> {
    if tx
        .query_opt(
            "SELECT 1 FROM cp_catalog_audit WHERE request_id = $1",
            &[&request_id],
        )?
        .is_some()
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn fetch_image(tx: &mut Transaction<'_>, id: &str) -> Result<Option<CatalogImage>> {
    let query = format!("SELECT {IMAGE_COLUMNS} FROM cp_images WHERE id = $1");
    tx.query_opt(&query, &[&id])?
        .map(|r| decode_image(&r))
        .transpose()
}

fn fetch_template(tx: &mut Transaction<'_>, id: &str) -> Result<Option<LaunchTemplate>> {
    let query = format!("SELECT {TEMPLATE_COLUMNS} FROM cp_templates WHERE id = $1");
    tx.query_opt(&query, &[&id])?
        .map(|r| decode_template(&r))
        .transpose()
}

fn persist_template(
    tx: &mut Transaction<'_>,
    req: &UpsertTemplate,
    now_secs: u64,
) -> Result<LaunchTemplate> {
    let idle: Option<i64> = req.idle_suspend_seconds.map(|v| v as i64);
    let query = format!(
        "INSERT INTO cp_templates (
            id, name, description, scope, owner, team_id, image_id,
            runtime, arch, vcpu, memory_mib, disk_gib, network_profile,
            volume_ids, lease_seconds, max_renewals, idle_suspend_seconds, env_keys,
            created_at, updated_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            $8, $9, $10, $11, $12, $13,
            $14, $15, $16, $17, $18,
            to_timestamp($19::bigint), to_timestamp($19::bigint)
        )
        ON CONFLICT (id) DO UPDATE SET
            name = EXCLUDED.name,
            description = EXCLUDED.description,
            scope = EXCLUDED.scope,
            owner = EXCLUDED.owner,
            team_id = EXCLUDED.team_id,
            image_id = EXCLUDED.image_id,
            runtime = EXCLUDED.runtime,
            arch = EXCLUDED.arch,
            vcpu = EXCLUDED.vcpu,
            memory_mib = EXCLUDED.memory_mib,
            disk_gib = EXCLUDED.disk_gib,
            network_profile = EXCLUDED.network_profile,
            volume_ids = EXCLUDED.volume_ids,
            lease_seconds = EXCLUDED.lease_seconds,
            max_renewals = EXCLUDED.max_renewals,
            idle_suspend_seconds = EXCLUDED.idle_suspend_seconds,
            env_keys = EXCLUDED.env_keys,
            updated_at = GREATEST(cp_templates.created_at, to_timestamp($19::bigint))
        RETURNING {TEMPLATE_COLUMNS}"
    );
    let row = tx.query_one(
        &query,
        &[
            &req.id,
            &req.name,
            &req.description,
            &req.scope.as_str(),
            &req.owner,
            &req.team_id,
            &req.image_id,
            &req.runtime.as_str(),
            &req.arch.as_str(),
            &(req.vcpu as i32),
            &(req.memory_mib as i32),
            &(req.disk_gib as i32),
            &req.network_profile.as_str(),
            &req.volume_ids,
            &(req.lease_seconds as i64),
            &(req.max_renewals as i32),
            &idle,
            &req.env_keys,
            &(now_secs as i64),
        ],
    )?;
    decode_template(&row)
}

impl Writer {
    /// Insert or update a catalog image under advisory lock `438496305003`.
    /// Refuses updates that would change runtime/arch/visibility incompatibly
    /// with active templates referencing this image.
    pub fn upsert_image(
        &self,
        actor: &str,
        request_id: &str,
        req: &UpsertImage,
    ) -> Result<CatalogImage> {
        if !label(actor) || !valid_key(request_id) || !req.valid() {
            return Err(Error::Invalid);
        }
        let ts = now()?;
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        check_request_id_unused(&mut tx, request_id)?;

        // Prevent mutating runtime or arch out from under existing templates.
        if tx
            .query_opt(
                "SELECT 1 FROM cp_templates
                 WHERE image_id = $1 AND (runtime <> $2 OR arch <> $3)
                 LIMIT 1",
                &[&req.id, &req.runtime.as_str(), &req.arch.as_str()],
            )?
            .is_some()
        {
            return Err(Error::Conflict);
        }
        // Prevent narrowing an image to team visibility if global or foreign-team templates depend on it.
        if req.visibility == ImageVisibility::Team
            && tx
                .query_opt(
                    "SELECT 1 FROM cp_templates
                     WHERE image_id = $1
                       AND (scope = 'global' OR (scope = 'team' AND team_id IS DISTINCT FROM $2))
                     LIMIT 1",
                    &[&req.id, &req.team_id],
                )?
                .is_some()
        {
            return Err(Error::Conflict);
        }

        let query = format!(
            "INSERT INTO cp_images (
                id, name, runtime, kind, arch, reference, digest,
                size_mib, default_vcpu, default_memory_mib, default_disk_gib,
                visibility, team_id, enabled, description, created_at, updated_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11,
                $12, $13, $14, $15,
                to_timestamp($16::bigint), to_timestamp($16::bigint)
            )
            ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                runtime = EXCLUDED.runtime,
                kind = EXCLUDED.kind,
                arch = EXCLUDED.arch,
                reference = EXCLUDED.reference,
                digest = EXCLUDED.digest,
                size_mib = EXCLUDED.size_mib,
                default_vcpu = EXCLUDED.default_vcpu,
                default_memory_mib = EXCLUDED.default_memory_mib,
                default_disk_gib = EXCLUDED.default_disk_gib,
                visibility = EXCLUDED.visibility,
                team_id = EXCLUDED.team_id,
                enabled = EXCLUDED.enabled,
                description = EXCLUDED.description,
                updated_at = GREATEST(cp_images.created_at, to_timestamp($16::bigint))
            RETURNING {IMAGE_COLUMNS}"
        );
        let row = tx.query_one(
            &query,
            &[
                &req.id,
                &req.name,
                &req.runtime.as_str(),
                &req.kind.as_str(),
                &req.arch.as_str(),
                &req.reference,
                &req.digest,
                &(req.size_mib as i32),
                &(req.default_vcpu as i32),
                &(req.default_memory_mib as i32),
                &(req.default_disk_gib as i32),
                &req.visibility.as_str(),
                &req.team_id,
                &req.enabled,
                &req.description,
                &(ts as i64),
            ],
        )?;
        let image = decode_image(&row)?;
        let summary = format!(
            "upsert image {} ({}/{}, enabled={})",
            image.id,
            image.runtime.as_str(),
            image.arch.as_str(),
            image.enabled
        );
        append_audit(
            &mut tx,
            &AuditEntry {
                entity_kind: "image",
                entity_id: &image.id,
                action: "upsert",
                actor,
                request_id,
                summary: &summary,
                recorded_at: ts,
            },
        )?;
        tx.commit()?;
        Ok(image)
    }

    /// Read a single catalog image by ID from a consistent read-only snapshot.
    pub fn get_image(&self, id: &str) -> Result<Option<CatalogImage>> {
        if !valid_catalog_id(id) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| fetch_image(tx, id))
    }

    /// List catalog images from a consistent read-only snapshot.
    ///
    /// - `include_disabled == false` (member view): enabled images that are
    ///   `global`, plus `team` images matching `visible_to_team`.
    /// - `include_disabled == true` with `visible_to_team == None` (admin view):
    ///   all images regardless of visibility or enabled status.
    /// - `include_disabled == true` with `visible_to_team == Some(team)`:
    ///   all global images plus that team's images, including disabled ones.
    pub fn list_images(
        &self,
        visible_to_team: Option<&str>,
        include_disabled: bool,
    ) -> Result<Vec<CatalogImage>> {
        if visible_to_team.is_some_and(|t| !label(t)) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let rows = match (visible_to_team, include_disabled) {
                (None, true) => {
                    let query =
                        format!("SELECT {IMAGE_COLUMNS} FROM cp_images ORDER BY id ASC LIMIT 200");
                    tx.query(&query, &[])?
                }
                (Some(team), true) => {
                    let query = format!(
                        "SELECT {IMAGE_COLUMNS} FROM cp_images
                         WHERE visibility = 'global'
                            OR (visibility = 'team' AND team_id = $1)
                         ORDER BY id ASC LIMIT 200"
                    );
                    tx.query(&query, &[&team])?
                }
                (team, false) => {
                    let query = format!(
                        "SELECT {IMAGE_COLUMNS} FROM cp_images
                         WHERE enabled = true
                           AND (visibility = 'global'
                                OR ($1::text IS NOT NULL AND visibility = 'team' AND team_id = $1))
                         ORDER BY id ASC LIMIT 200"
                    );
                    tx.query(&query, &[&team])?
                }
            };
            rows.iter().map(decode_image).collect()
        })
    }

    /// Delete a catalog image under advisory lock `438496305003`.
    /// Refuses with `Error::Conflict` if any active template references it.
    pub fn delete_image(&self, actor: &str, request_id: &str, id: &str) -> Result<()> {
        if !label(actor) || !valid_key(request_id) || !valid_catalog_id(id) {
            return Err(Error::Invalid);
        }
        let ts = now()?;
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        check_request_id_unused(&mut tx, request_id)?;

        if tx
            .query_opt("SELECT 1 FROM cp_images WHERE id = $1", &[&id])?
            .is_none()
        {
            return Err(Error::Unknown);
        }
        if tx
            .query_opt(
                "SELECT 1 FROM cp_templates WHERE image_id = $1 LIMIT 1",
                &[&id],
            )?
            .is_some()
        {
            return Err(Error::Conflict);
        }

        let deleted = tx.execute("DELETE FROM cp_images WHERE id = $1", &[&id])?;
        if deleted != 1 {
            return Err(Error::Unknown);
        }
        let summary = format!("delete image {id}");
        append_audit(
            &mut tx,
            &AuditEntry {
                entity_kind: "image",
                entity_id: id,
                action: "delete",
                actor,
                request_id,
                summary: &summary,
                recorded_at: ts,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Insert or update any launch template (admin/operator path) under advisory
    /// lock `438496305003`. Enforces image existence, runtime/arch match, and
    /// image visibility compatibility.
    pub fn upsert_template(
        &self,
        actor: &str,
        request_id: &str,
        req: &UpsertTemplate,
    ) -> Result<LaunchTemplate> {
        if !label(actor) || !valid_key(request_id) || !req.valid() {
            return Err(Error::Invalid);
        }
        let ts = now()?;
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        check_request_id_unused(&mut tx, request_id)?;

        let Some(image) = fetch_image(&mut tx, &req.image_id)? else {
            return Err(Error::Unknown);
        };
        if image.runtime != req.runtime || image.arch != req.arch {
            return Err(Error::Invalid);
        }
        if !image_permits_template(
            &image,
            req.scope,
            req.team_id.as_deref(),
            req.team_id.as_deref(),
        ) {
            return Err(Error::Denied);
        }

        let template = persist_template(&mut tx, req, ts)?;
        let summary = format!(
            "upsert template {} (scope={}, owner={})",
            template.id,
            template.scope.as_str(),
            template.owner
        );
        append_audit(
            &mut tx,
            &AuditEntry {
                entity_kind: "template",
                entity_id: &template.id,
                action: "upsert",
                actor,
                request_id,
                summary: &summary,
                recorded_at: ts,
            },
        )?;
        tx.commit()?;
        Ok(template)
    }

    /// Insert or update a member's own `User`-scoped template under advisory
    /// lock `438496305003`. Atomically refuses to overwrite any global, team,
    /// or other user's template, and requires an enabled image visible to the member.
    pub fn upsert_user_template(
        &self,
        actor: &str,
        request_id: &str,
        caller_team_id: Option<&str>,
        req: &UpsertTemplate,
    ) -> Result<LaunchTemplate> {
        if !label(actor)
            || !valid_key(request_id)
            || caller_team_id.is_some_and(|t| !label(t))
            || !req.valid()
        {
            return Err(Error::Invalid);
        }
        if req.scope != TemplateScope::User || req.owner != actor || req.team_id.is_some() {
            return Err(Error::Denied);
        }
        let ts = now()?;
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        check_request_id_unused(&mut tx, request_id)?;

        if let Some(existing) = fetch_template(&mut tx, &req.id)?
            && !member_owns_template(&existing, actor)
        {
            return Err(Error::Denied);
        }

        let Some(image) = fetch_image(&mut tx, &req.image_id)? else {
            return Err(Error::Unknown);
        };
        if !image_visible_to_member(&image, caller_team_id) {
            return Err(Error::Denied);
        }
        if image.runtime != req.runtime || image.arch != req.arch {
            return Err(Error::Invalid);
        }

        let template = persist_template(&mut tx, req, ts)?;
        let summary = format!("upsert user template {} (owner={actor})", template.id);
        append_audit(
            &mut tx,
            &AuditEntry {
                entity_kind: "template",
                entity_id: &template.id,
                action: "upsert",
                actor,
                request_id,
                summary: &summary,
                recorded_at: ts,
            },
        )?;
        tx.commit()?;
        Ok(template)
    }

    /// Read a single launch template by ID from a consistent read-only snapshot.
    pub fn get_template(&self, id: &str) -> Result<Option<LaunchTemplate>> {
        if !valid_catalog_id(id) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| fetch_template(tx, id))
    }

    /// List launch templates from a consistent read-only snapshot.
    ///
    /// - `(None, None)`: admin view — all templates across all scopes.
    /// - `(Some(owner), team_id)`: member view — `global` templates, matching
    ///   `team` templates (when `team_id` is `Some`), and `user` templates owned
    ///   by `owner`.
    /// - `(None, Some(team))`: `global` and matching `team` templates.
    pub fn list_templates(
        &self,
        owner: Option<&str>,
        team_id: Option<&str>,
    ) -> Result<Vec<LaunchTemplate>> {
        if owner.is_some_and(|o| !label(o)) || team_id.is_some_and(|t| !label(t)) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let rows = match (owner, team_id) {
                (None, None) => {
                    let query = format!(
                        "SELECT {TEMPLATE_COLUMNS} FROM cp_templates ORDER BY id ASC LIMIT 200"
                    );
                    tx.query(&query, &[])?
                }
                (Some(owner_name), team) => {
                    let query = format!(
                        "SELECT {TEMPLATE_COLUMNS} FROM cp_templates
                         WHERE scope = 'global'
                            OR (scope = 'user' AND owner = $1)
                            OR ($2::text IS NOT NULL AND scope = 'team' AND team_id = $2)
                         ORDER BY id ASC LIMIT 200"
                    );
                    tx.query(&query, &[&owner_name, &team])?
                }
                (None, Some(team)) => {
                    let query = format!(
                        "SELECT {TEMPLATE_COLUMNS} FROM cp_templates
                         WHERE scope = 'global'
                            OR (scope = 'team' AND team_id = $1)
                         ORDER BY id ASC LIMIT 200"
                    );
                    tx.query(&query, &[&team])?
                }
            };
            rows.iter().map(decode_template).collect()
        })
    }

    /// Delete any launch template (admin/operator path) under advisory lock `438496305003`.
    pub fn delete_template(&self, actor: &str, request_id: &str, id: &str) -> Result<()> {
        if !label(actor) || !valid_key(request_id) || !valid_catalog_id(id) {
            return Err(Error::Invalid);
        }
        let ts = now()?;
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        check_request_id_unused(&mut tx, request_id)?;

        let deleted = tx.execute("DELETE FROM cp_templates WHERE id = $1", &[&id])?;
        if deleted != 1 {
            return Err(Error::Unknown);
        }
        let summary = format!("delete template {id}");
        append_audit(
            &mut tx,
            &AuditEntry {
                entity_kind: "template",
                entity_id: id,
                action: "delete",
                actor,
                request_id,
                summary: &summary,
                recorded_at: ts,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Delete a member's own `User`-scoped template under advisory lock `438496305003`.
    /// Atomically refuses to delete global, team, or other users' templates with `Error::Denied`.
    pub fn delete_user_template(&self, actor: &str, request_id: &str, id: &str) -> Result<()> {
        if !label(actor) || !valid_key(request_id) || !valid_catalog_id(id) {
            return Err(Error::Invalid);
        }
        let ts = now()?;
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        check_request_id_unused(&mut tx, request_id)?;

        let Some(existing) = fetch_template(&mut tx, id)? else {
            return Err(Error::Unknown);
        };
        if !member_owns_template(&existing, actor) {
            return Err(Error::Denied);
        }
        let deleted = tx.execute("DELETE FROM cp_templates WHERE id = $1", &[&id])?;
        if deleted != 1 {
            return Err(Error::Unknown);
        }
        let summary = format!("delete user template {id}");
        append_audit(
            &mut tx,
            &AuditEntry {
                entity_kind: "template",
                entity_id: id,
                action: "delete",
                actor,
                request_id,
                summary: &summary,
                recorded_at: ts,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Validate and deterministically resolve a launch template against its
    /// pinned image, caller overrides, pool capabilities, and policy limits in
    /// one consistent read-only snapshot.
    ///
    /// When `caller_owner` is `Some(actor)`, template visibility is enforced
    /// (returning `Err(Error::Denied)` if the caller cannot access the template).
    pub fn resolve_template(
        &self,
        template_id: &str,
        caller_owner: Option<&str>,
        caller_team_id: Option<&str>,
        overrides: &ResolveTemplateRequest,
        pool: &PoolCapabilities,
        policy: &PolicyLimits,
    ) -> Result<std::result::Result<ResolvedLaunchSpec, CatalogError>> {
        if !valid_catalog_id(template_id)
            || caller_owner.is_some_and(|o| !label(o))
            || caller_team_id.is_some_and(|t| !label(t))
        {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let Some(template) = fetch_template(tx, template_id)? else {
                return Err(Error::Unknown);
            };
            if let Some(actor) = caller_owner
                && !template_visible_to_member(&template, actor, caller_team_id)
            {
                return Err(Error::Denied);
            }
            let image = fetch_image(tx, &template.image_id)?;
            let input = TemplateResolutionInput {
                template,
                image,
                overrides: overrides.clone(),
                pool: pool.clone(),
                policy: policy.clone(),
                caller_team_id: caller_team_id.map(str::to_owned),
            };
            Ok(resolve_template_launch(&input))
        })
    }
}

#[cfg(test)]
pub(super) fn test_catalog(writer: &Writer) {
    let digest_a = format!("sha256:{}", "a".repeat(64));
    let digest_b = format!("sha256:{}", "b".repeat(64));
    let digest_c = format!("sha256:{}", "c".repeat(64));

    let global_img = UpsertImage {
        id: "ubuntu-24-dev-amd64".into(),
        name: "Ubuntu 24.04 Dev".into(),
        runtime: ImageRuntime::Microvm,
        kind: ImageKind::Dev,
        arch: ImageArch::Amd64,
        reference: format!("ghcr.io/bitop-cells/ubuntu-dev@{digest_a}"),
        digest: digest_a.clone(),
        size_mib: 2048,
        default_vcpu: 2,
        default_memory_mib: 2048,
        default_disk_gib: 20,
        visibility: ImageVisibility::Global,
        team_id: None,
        enabled: true,
        description: "Global microVM dev image".into(),
    };
    let team_img = UpsertImage {
        id: "alpha-container-arm64".into(),
        name: "Alpha Team Container".into(),
        runtime: ImageRuntime::Container,
        kind: ImageKind::Base,
        arch: ImageArch::Arm64,
        reference: format!("ghcr.io/bitop-cells/alpha-base@{digest_b}"),
        digest: digest_b,
        size_mib: 512,
        default_vcpu: 1,
        default_memory_mib: 512,
        default_disk_gib: 8,
        visibility: ImageVisibility::Team,
        team_id: Some("alpha".into()),
        enabled: true,
        description: "Team alpha container image".into(),
    };
    let disabled_img = UpsertImage {
        id: "disabled-microvm".into(),
        name: "Disabled Image".into(),
        runtime: ImageRuntime::Microvm,
        kind: ImageKind::Base,
        arch: ImageArch::Amd64,
        reference: format!("ghcr.io/bitop-cells/disabled@{digest_c}"),
        digest: digest_c,
        size_mib: 1024,
        default_vcpu: 1,
        default_memory_mib: 1024,
        default_disk_gib: 10,
        visibility: ImageVisibility::Global,
        team_id: None,
        enabled: false,
        description: "Disabled global image".into(),
    };

    // Upsert images and enforce idempotency key uniqueness.
    let key1 = "1".repeat(32);
    let stored = writer.upsert_image("operator", &key1, &global_img).unwrap();
    assert_eq!(stored.id, global_img.id);
    assert_eq!(stored.digest, digest_a);
    assert_eq!(
        writer.upsert_image("operator", &key1, &global_img),
        Err(Error::Conflict)
    );
    writer
        .upsert_image("operator", &"2".repeat(32), &team_img)
        .unwrap();
    writer
        .upsert_image("operator", &"3".repeat(32), &disabled_img)
        .unwrap();

    // Image visibility & disabled filtering.
    assert_eq!(writer.list_images(None, true).unwrap().len(), 3);
    assert_eq!(writer.list_images(None, false).unwrap().len(), 1);
    assert_eq!(writer.list_images(Some("alpha"), false).unwrap().len(), 2);
    assert_eq!(writer.list_images(Some("beta"), false).unwrap().len(), 1);
    assert_eq!(writer.list_images(Some("alpha"), true).unwrap().len(), 3);
    assert_eq!(
        writer.get_image("ubuntu-24-dev-amd64").unwrap().unwrap().id,
        "ubuntu-24-dev-amd64"
    );

    // Global template referencing global image.
    let global_tpl = UpsertTemplate {
        id: "global-dev-default".into(),
        name: "Global Dev".into(),
        description: "Default global dev template".into(),
        scope: TemplateScope::Global,
        owner: "operator".into(),
        team_id: None,
        image_id: "ubuntu-24-dev-amd64".into(),
        runtime: ImageRuntime::Microvm,
        arch: ImageArch::Amd64,
        vcpu: 4,
        memory_mib: 4096,
        disk_gib: 32,
        network_profile: NetworkProfile::None,
        volume_ids: vec!["vol-cache-01".into()],
        lease_seconds: 3600,
        max_renewals: 4,
        idle_suspend_seconds: Some(900),
        env_keys: vec!["RUST_LOG".into()],
    };
    writer
        .upsert_template("operator", &"4".repeat(32), &global_tpl)
        .unwrap();

    // Deleting an image referenced by an active template MUST be refused.
    assert_eq!(
        writer.delete_image("operator", &"5".repeat(32), "ubuntu-24-dev-amd64"),
        Err(Error::Conflict)
    );

    // Mutating runtime/arch of a referenced image incompatibly MUST be refused.
    let mut bad_update = global_img.clone();
    bad_update.runtime = ImageRuntime::Container;
    assert_eq!(
        writer.upsert_image("operator", &"6".repeat(32), &bad_update),
        Err(Error::Conflict)
    );

    // Cross-runtime template creation rejected.
    let mut bad_tpl = global_tpl.clone();
    bad_tpl.id = "bad-runtime-tpl".into();
    bad_tpl.runtime = ImageRuntime::Container;
    assert_eq!(
        writer.upsert_template("operator", &"7".repeat(32), &bad_tpl),
        Err(Error::Invalid)
    );

    // Team template and member user template.
    let team_tpl = UpsertTemplate {
        id: "alpha-base-tpl".into(),
        name: "Alpha Base".into(),
        description: "Alpha team template".into(),
        scope: TemplateScope::Team,
        owner: "admin-one".into(),
        team_id: Some("alpha".into()),
        image_id: "alpha-container-arm64".into(),
        runtime: ImageRuntime::Container,
        arch: ImageArch::Arm64,
        vcpu: 2,
        memory_mib: 1024,
        disk_gib: 16,
        network_profile: NetworkProfile::None,
        volume_ids: vec![],
        lease_seconds: 1800,
        max_renewals: 2,
        idle_suspend_seconds: None,
        env_keys: vec![],
    };
    writer
        .upsert_template("admin-one", &"8".repeat(32), &team_tpl)
        .unwrap();

    let alice_tpl = UpsertTemplate {
        id: "alice-dev-tpl".into(),
        name: "Alice Dev".into(),
        description: "Personal template".into(),
        scope: TemplateScope::User,
        owner: "alice".into(),
        team_id: None,
        image_id: "ubuntu-24-dev-amd64".into(),
        runtime: ImageRuntime::Microvm,
        arch: ImageArch::Amd64,
        vcpu: 2,
        memory_mib: 2048,
        disk_gib: 20,
        network_profile: NetworkProfile::None,
        volume_ids: vec![],
        lease_seconds: 3600,
        max_renewals: 1,
        idle_suspend_seconds: Some(600),
        env_keys: vec!["CARGO_TERM_COLOR".into()],
    };
    writer
        .upsert_user_template("alice", &"9".repeat(32), None, &alice_tpl)
        .unwrap();

    // Member cannot overwrite global template or another user's template, nor delete them.
    let mut hijack_global = alice_tpl.clone();
    hijack_global.id = "global-dev-default".into();
    assert_eq!(
        writer.upsert_user_template("alice", &"a".repeat(32), None, &hijack_global),
        Err(Error::Denied)
    );
    let mut hijack_alice = alice_tpl.clone();
    hijack_alice.owner = "bob".into();
    assert_eq!(
        writer.upsert_user_template("bob", &"b".repeat(32), None, &hijack_alice),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.delete_user_template("bob", &"c".repeat(32), "alice-dev-tpl"),
        Err(Error::Denied)
    );
    assert_eq!(
        writer.delete_user_template("alice", &"d".repeat(32), "global-dev-default"),
        Err(Error::Denied)
    );

    // Member cannot reference a disabled image in a user template.
    let mut disabled_ref_tpl = alice_tpl.clone();
    disabled_ref_tpl.id = "alice-disabled-img".into();
    disabled_ref_tpl.image_id = "disabled-microvm".into();
    assert_eq!(
        writer.upsert_user_template("alice", &"e".repeat(32), None, &disabled_ref_tpl),
        Err(Error::Denied)
    );

    // Template listing visibility per role/team.
    assert_eq!(writer.list_templates(None, None).unwrap().len(), 3);
    assert_eq!(writer.list_templates(Some("alice"), None).unwrap().len(), 2);
    assert_eq!(
        writer
            .list_templates(Some("alice"), Some("alpha"))
            .unwrap()
            .len(),
        3
    );
    assert_eq!(writer.list_templates(Some("bob"), None).unwrap().len(), 1);

    // Resolve template: success, policy cap rejection, and cross-user denial.
    let resolved = writer
        .resolve_template(
            "alice-dev-tpl",
            Some("alice"),
            None,
            &ResolveTemplateRequest::default(),
            &PoolCapabilities::default(),
            &PolicyLimits::default(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(resolved.image_digest, digest_a);
    assert_eq!(resolved.vcpu, 2);

    let tight_policy = PolicyLimits {
        max_vcpu: 1,
        ..Default::default()
    };
    assert_eq!(
        writer
            .resolve_template(
                "alice-dev-tpl",
                Some("alice"),
                None,
                &ResolveTemplateRequest::default(),
                &PoolCapabilities::default(),
                &tight_policy,
            )
            .unwrap(),
        Err(CatalogError::PolicyCpuExceeded)
    );

    assert_eq!(
        writer.resolve_template(
            "alice-dev-tpl",
            Some("bob"),
            None,
            &ResolveTemplateRequest::default(),
            &PoolCapabilities::default(),
            &PolicyLimits::default(),
        ),
        Err(Error::Denied)
    );

    // Member deletes own template; admin deletes global template; image can now be deleted.
    writer
        .delete_user_template("alice", &"f".repeat(32), "alice-dev-tpl")
        .unwrap();
    writer
        .delete_template("operator", &"0".repeat(32), "global-dev-default")
        .unwrap();
    writer
        .delete_image(
            "operator",
            &format!("{}1", "0".repeat(31)),
            "ubuntu-24-dev-amd64",
        )
        .unwrap();
    assert!(writer.get_image("ubuntu-24-dev-amd64").unwrap().is_none());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_image(
        visibility: ImageVisibility,
        team_id: Option<&str>,
        enabled: bool,
    ) -> CatalogImage {
        CatalogImage {
            id: "img-test-01".into(),
            name: "Test Image".into(),
            runtime: ImageRuntime::Microvm,
            kind: ImageKind::Dev,
            arch: ImageArch::Amd64,
            reference: "ghcr.io/bitop-cells/dev:24.04".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
            size_mib: 1024,
            default_vcpu: 2,
            default_memory_mib: 2048,
            default_disk_gib: 16,
            visibility,
            team_id: team_id.map(str::to_owned),
            enabled,
            description: String::new(),
            created_at: 1000,
            updated_at: 1000,
        }
    }

    fn sample_template(scope: TemplateScope, owner: &str, team_id: Option<&str>) -> LaunchTemplate {
        LaunchTemplate {
            id: "tpl-test-01".into(),
            name: "Test Template".into(),
            description: String::new(),
            scope,
            owner: owner.into(),
            team_id: team_id.map(str::to_owned),
            image_id: "img-test-01".into(),
            runtime: ImageRuntime::Microvm,
            arch: ImageArch::Amd64,
            vcpu: 2,
            memory_mib: 2048,
            disk_gib: 16,
            network_profile: NetworkProfile::None,
            volume_ids: vec![],
            lease_seconds: 3600,
            max_renewals: 2,
            idle_suspend_seconds: None,
            env_keys: vec![],
            created_at: 1000,
            updated_at: 1000,
        }
    }

    #[test]
    fn pure_visibility_and_ownership_guards_enforce_isolation() {
        let global_enabled = sample_image(ImageVisibility::Global, None, true);
        let global_disabled = sample_image(ImageVisibility::Global, None, false);
        let alpha_img = sample_image(ImageVisibility::Team, Some("alpha"), true);

        assert!(image_visible_to_member(&global_enabled, None));
        assert!(!image_visible_to_member(&global_disabled, None));
        assert!(!image_visible_to_member(&alpha_img, None));
        assert!(!image_visible_to_member(&alpha_img, Some("beta")));
        assert!(image_visible_to_member(&alpha_img, Some("alpha")));

        let global_tpl = sample_template(TemplateScope::Global, "operator", None);
        let team_tpl = sample_template(TemplateScope::Team, "admin-one", Some("alpha"));
        let alice_tpl = sample_template(TemplateScope::User, "alice", None);

        assert!(template_visible_to_member(&global_tpl, "bob", None));
        assert!(!template_visible_to_member(&team_tpl, "bob", None));
        assert!(!template_visible_to_member(&team_tpl, "bob", Some("beta")));
        assert!(template_visible_to_member(&team_tpl, "bob", Some("alpha")));
        assert!(template_visible_to_member(&alice_tpl, "alice", None));
        assert!(!template_visible_to_member(&alice_tpl, "bob", None));

        assert!(member_owns_template(&alice_tpl, "alice"));
        assert!(!member_owns_template(&alice_tpl, "bob"));
        assert!(!member_owns_template(&global_tpl, "operator"));
        assert!(!member_owns_template(&team_tpl, "admin-one"));

        assert!(!image_permits_template(
            &alpha_img,
            TemplateScope::Global,
            None,
            None
        ));
        assert!(!image_permits_template(
            &alpha_img,
            TemplateScope::Team,
            Some("beta"),
            Some("beta")
        ));
        assert!(image_permits_template(
            &alpha_img,
            TemplateScope::Team,
            Some("alpha"),
            Some("alpha")
        ));
        assert!(image_permits_template(
            &alpha_img,
            TemplateScope::User,
            None,
            Some("alpha")
        ));
        assert!(!image_permits_template(
            &alpha_img,
            TemplateScope::User,
            None,
            None
        ));
    }
}
