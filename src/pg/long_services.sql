-- Long-running services (RC78) and reverse-proxy ingress routes (RC80).
-- Control-plane metadata only: never guest commands, stdout, or credentials.

CREATE TABLE IF NOT EXISTS cp_services (
    id text PRIMARY KEY CHECK (id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    name text NOT NULL CHECK (name ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    project_id text NOT NULL CHECK (project_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    owner text NOT NULL CHECK (owner ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    team_id text CHECK (team_id IS NULL OR team_id ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    runtime text NOT NULL CHECK (runtime IN ('microvm', 'container')),
    image_id text NOT NULL CHECK (
        char_length(image_id) BETWEEN 1 AND 256
        AND image_id ~ '^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$'
        AND position('..' in image_id) = 0
    ),
    vcpu integer NOT NULL CHECK (vcpu BETWEEN 1 AND 64),
    memory_mib integer NOT NULL CHECK (memory_mib BETWEEN 128 AND 262144),
    disk_gib integer NOT NULL CHECK (disk_gib BETWEEN 1 AND 4096),
    restart_policy text NOT NULL CHECK (restart_policy IN ('always', 'on_failure', 'never')),
    desired_running boolean NOT NULL,
    auto_recover_on_reboot boolean NOT NULL,
    health_probe jsonb CHECK (health_probe IS NULL OR jsonb_typeof(health_probe) = 'object'),
    shared_mounts jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(shared_mounts) = 'array'),
    egress_gateway_cell text CHECK (
        egress_gateway_cell IS NULL OR egress_gateway_cell ~ '^c-[a-f0-9]{32}$'
    ),
    current_cell_id text CHECK (
        current_cell_id IS NULL OR current_cell_id ~ '^c-[a-f0-9]{32}$'
    ),
    host text CHECK (host IS NULL OR host ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    health text NOT NULL CHECK (
        health IN ('starting', 'healthy', 'unhealthy', 'stopped', 'crash_loop_backoff')
    ),
    restart_count integer NOT NULL DEFAULT 0 CHECK (restart_count >= 0),
    backoff_seconds integer NOT NULL DEFAULT 0 CHECK (backoff_seconds BETWEEN 0 AND 300),
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 1 AND 9007199254740991),
    CHECK (
        egress_gateway_cell IS NULL
        OR current_cell_id IS NULL
        OR egress_gateway_cell <> current_cell_id
    )
);

CREATE TABLE IF NOT EXISTS cp_ingress_routes (
    id text PRIMARY KEY CHECK (id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    hostname text NOT NULL CHECK (
        char_length(hostname) BETWEEN 3 AND 253
        AND hostname ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
        AND hostname !~ '^[0-9.]+$'
    ),
    path_prefix text NOT NULL CHECK (
        char_length(path_prefix) BETWEEN 1 AND 256
        AND left(path_prefix, 1) = '/'
        AND position('..' in path_prefix) = 0
        AND position('//' in path_prefix) = 0
        AND (path_prefix = '/' OR right(path_prefix, 1) <> '/')
    ),
    project_id text NOT NULL CHECK (project_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    owner text NOT NULL CHECK (owner ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    target_service_id text NOT NULL REFERENCES cp_services(id) ON DELETE RESTRICT,
    target_port integer NOT NULL CHECK (target_port BETWEEN 1 AND 65535),
    websocket boolean NOT NULL,
    tls_mode text NOT NULL CHECK (tls_mode IN ('auto_acme', 'internal_ca', 'passthrough')),
    auth_mode text NOT NULL CHECK (auth_mode IN ('portal_oidc', 'team_only', 'public', 'mtls')),
    allowed_teams jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(allowed_teams) = 'array'),
    enabled boolean NOT NULL,
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 1 AND 9007199254740991),
    UNIQUE (hostname, path_prefix),
    CHECK (auth_mode <> 'team_only' OR jsonb_array_length(allowed_teams) > 0),
    CHECK (auth_mode <> 'public' OR jsonb_array_length(allowed_teams) = 0)
);

CREATE TABLE IF NOT EXISTS cp_service_audit (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (seq BETWEEN 1 AND 9007199254740991),
    entity_kind text NOT NULL CHECK (entity_kind IN ('service', 'ingress_route')),
    entity_id text NOT NULL CHECK (entity_id ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    action text NOT NULL CHECK (
        action IN (
            'service_upserted',
            'service_desired_changed',
            'service_health_recorded',
            'service_deleted',
            'ingress_upserted',
            'ingress_deleted'
        )
    ),
    actor text NOT NULL CHECK (actor ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    owner text NOT NULL CHECK (owner ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    detail text NOT NULL CHECK (char_length(detail) BETWEEN 1 AND 256),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS cp_services_owner_idx
    ON cp_services (owner, id);
CREATE INDEX IF NOT EXISTS cp_ingress_routes_owner_idx
    ON cp_ingress_routes (owner, id);
CREATE INDEX IF NOT EXISTS cp_ingress_routes_service_idx
    ON cp_ingress_routes (target_service_id);
CREATE INDEX IF NOT EXISTS cp_service_audit_entity_idx
    ON cp_service_audit (entity_kind, entity_id, seq DESC);
