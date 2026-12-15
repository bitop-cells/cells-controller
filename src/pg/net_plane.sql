-- Unified networking policies, WireGuard peer registry, project mesh summaries,
-- alert rule thresholds, backup status records, and immutable audit log (RC65).
-- Stores control-plane metadata only: never guest traffic, payloads, or secrets.

CREATE TABLE IF NOT EXISTS cp_egress_policies (
    id text PRIMARY KEY CHECK (id ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    name text NOT NULL CHECK (char_length(btrim(name)) > 0 AND char_length(name) <= 128),
    description text NOT NULL CHECK (char_length(description) <= 512),
    mode text NOT NULL CHECK (mode IN ('deny_all', 'allowlist', 'proxy_only')),
    allowed_domains text NOT NULL CHECK (jsonb_typeof(allowed_domains::jsonb) = 'array'),
    allowed_cidrs text NOT NULL CHECK (jsonb_typeof(allowed_cidrs::jsonb) = 'array'),
    allowed_ports text NOT NULL CHECK (jsonb_typeof(allowed_ports::jsonb) = 'array'),
    block_private_cidrs boolean NOT NULL DEFAULT true,
    proxy_profile text CHECK (
        proxy_profile IS NULL OR proxy_profile ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'
    ),
    team_id text CHECK (
        team_id IS NULL OR team_id ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'
    ),
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 0 AND 9007199254740991)
);

CREATE TABLE IF NOT EXISTS cp_wg_peers (
    host text PRIMARY KEY CHECK (host ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    region text NOT NULL CHECK (region ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    zone text NOT NULL CHECK (zone ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    pool text NOT NULL CHECK (pool ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    public_key text NOT NULL CHECK (public_key ~ '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$'),
    endpoint text CHECK (endpoint IS NULL OR char_length(endpoint) BETWEEN 3 AND 260),
    mesh_ip text NOT NULL CHECK (char_length(mesh_ip) BETWEEN 2 AND 45),
    allowed_ips text NOT NULL CHECK (jsonb_typeof(allowed_ips::jsonb) = 'array'),
    last_handshake_at bigint CHECK (
        last_handshake_at IS NULL OR last_handshake_at BETWEEN 0 AND 9007199254740991
    ),
    rtt_ms bigint CHECK (rtt_ms IS NULL OR rtt_ms BETWEEN 0 AND 4294967295),
    direct_routing_enabled boolean NOT NULL DEFAULT false,
    status text NOT NULL CHECK (status IN ('healthy', 'degraded', 'pending', 'offline')),
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 0 AND 9007199254740991)
);

CREATE TABLE IF NOT EXISTS cp_project_meshes (
    project_id text PRIMARY KEY CHECK (project_id ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    name text NOT NULL CHECK (char_length(btrim(name)) > 0 AND char_length(name) <= 128),
    owner text NOT NULL CHECK (owner ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    team_id text CHECK (
        team_id IS NULL OR team_id ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'
    ),
    member_cells text NOT NULL CHECK (jsonb_typeof(member_cells::jsonb) = 'array'),
    rules text NOT NULL CHECK (jsonb_typeof(rules::jsonb) = 'array'),
    total_streams bigint NOT NULL CHECK (total_streams BETWEEN 0 AND 9007199254740991),
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 0 AND 9007199254740991)
);

CREATE TABLE IF NOT EXISTS cp_alert_rules (
    id text PRIMARY KEY CHECK (id ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    category text NOT NULL CHECK (category ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    warn_percent smallint NOT NULL CHECK (warn_percent BETWEEN 1 AND 99),
    critical_percent smallint NOT NULL CHECK (critical_percent BETWEEN 2 AND 100),
    enabled boolean NOT NULL DEFAULT true,
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 0 AND 9007199254740991),
    CHECK (warn_percent < critical_percent)
);

CREATE TABLE IF NOT EXISTS cp_backup_records (
    backup_id text PRIMARY KEY CHECK (backup_id ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    target text NOT NULL CHECK (target IN ('local', 'offsite-s3', 'offsite-fs')),
    state text NOT NULL CHECK (state IN ('verified', 'failed', 'running')),
    size_bytes bigint NOT NULL CHECK (size_bytes BETWEEN 0 AND 9007199254740991),
    operations_count bigint NOT NULL CHECK (operations_count BETWEEN 0 AND 9007199254740991),
    completed_at bigint NOT NULL CHECK (completed_at BETWEEN 0 AND 9007199254740991),
    verified_at bigint CHECK (
        verified_at IS NULL OR verified_at BETWEEN 0 AND 9007199254740991
    ),
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[a-f0-9]{64}$'),
    CHECK ((state = 'verified') = (verified_at IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS cp_net_audit (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (seq BETWEEN 1 AND 9007199254740991),
    resource_kind text NOT NULL CHECK (
        resource_kind IN (
            'egress_policy',
            'wg_peer',
            'project_mesh',
            'alert_rule',
            'backup_record'
        )
    ),
    resource_id text NOT NULL CHECK (resource_id ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    action text NOT NULL CHECK (action IN ('upsert', 'delete', 'record')),
    actor text NOT NULL CHECK (char_length(btrim(actor)) > 0 AND char_length(actor) <= 64),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS cp_egress_policies_team
    ON cp_egress_policies (team_id, id);
CREATE INDEX IF NOT EXISTS cp_project_meshes_owner
    ON cp_project_meshes (owner, project_id);
CREATE INDEX IF NOT EXISTS cp_backup_records_completed
    ON cp_backup_records (completed_at DESC, backup_id ASC);
CREATE INDEX IF NOT EXISTS cp_net_audit_resource
    ON cp_net_audit (resource_kind, resource_id, seq DESC);
