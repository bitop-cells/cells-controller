-- Dynamic storage catalog and disk reclamation tables (RC63).
-- Stores control-plane metadata only: never guest payloads, secrets, or arbitrary host paths.
CREATE TABLE IF NOT EXISTS cp_storage_pools (
    id text PRIMARY KEY CHECK (id ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    name text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
    region text NOT NULL CHECK (region ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    zone text NOT NULL CHECK (zone ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    backend text NOT NULL CHECK (backend IN ('local-ext4', 'zfs', 's3-object')),
    total_gib bigint NOT NULL CHECK (total_gib BETWEEN 1 AND 9007199254740991),
    used_gib bigint NOT NULL CHECK (used_gib BETWEEN 0 AND 9007199254740991),
    reserved_gib bigint NOT NULL CHECK (reserved_gib BETWEEN 0 AND 9007199254740991),
    status text NOT NULL CHECK (status IN ('healthy', 'degraded', 'draining')),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (used_gib + reserved_gib <= total_gib)
);

CREATE TABLE IF NOT EXISTS cp_volumes (
    id text PRIMARY KEY CHECK (
        id ~ '^vol-[a-f0-9]{16,32}$'
        OR id ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'
    ),
    name text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
    pool_id text NOT NULL REFERENCES cp_storage_pools(id) ON DELETE RESTRICT,
    owner text NOT NULL CHECK (owner ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    team_id text CHECK (team_id IS NULL OR team_id ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    size_gib bigint NOT NULL CHECK (size_gib BETWEEN 1 AND 9007199254740991),
    state text NOT NULL CHECK (state IN ('available', 'attached', 'deleting', 'quarantined')),
    attached_cell_id text CHECK (attached_cell_id IS NULL OR attached_cell_id ~ '^c-[a-f0-9]{32}$'),
    mount_path text CHECK (
        mount_path IS NULL
        OR (
            char_length(mount_path) BETWEEN 2 AND 256
            AND mount_path ~ '^/[A-Za-z0-9._/-]+$'
            AND position('..' IN mount_path) = 0
            AND position('//' IN mount_path) = 0
            AND right(mount_path, 1) <> '/'
            AND mount_path !~ '(^|/)\.(/|$)'
        )
    ),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((state = 'attached') = (attached_cell_id IS NOT NULL)),
    CHECK (state = 'attached' OR mount_path IS NULL),
    CHECK (updated_at >= created_at)
);

CREATE TABLE IF NOT EXISTS cp_snapshots (
    id text PRIMARY KEY CHECK (id ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    name text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
    source_volume_id text REFERENCES cp_volumes(id) ON DELETE SET NULL CHECK (
        source_volume_id IS NULL
        OR source_volume_id ~ '^vol-[a-f0-9]{16,32}$'
        OR source_volume_id ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'
    ),
    source_cell_id text CHECK (source_cell_id IS NULL OR source_cell_id ~ '^c-[a-f0-9]{32}$'),
    pool_id text NOT NULL REFERENCES cp_storage_pools(id) ON DELETE RESTRICT,
    owner text NOT NULL CHECK (owner ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    team_id text CHECK (team_id IS NULL OR team_id ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    size_gib bigint NOT NULL CHECK (size_gib BETWEEN 1 AND 9007199254740991),
    sha256 text CHECK (sha256 IS NULL OR sha256 ~ '^[a-f0-9]{64}$'),
    state text NOT NULL CHECK (state IN ('ready', 'uploading', 'deleting')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE IF NOT EXISTS cp_caches (
    id text PRIMARY KEY CHECK (id ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    name text NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 64),
    ecosystem text NOT NULL CHECK (ecosystem IN ('cargo', 'npm', 'pip', 'go', 'apt', 'generic')),
    pool_id text NOT NULL REFERENCES cp_storage_pools(id) ON DELETE RESTRICT,
    owner text NOT NULL CHECK (owner ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    team_id text CHECK (team_id IS NULL OR team_id ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    size_mib bigint NOT NULL CHECK (size_mib BETWEEN 1 AND 9007199254740991),
    hit_count bigint NOT NULL DEFAULT 0 CHECK (hit_count BETWEEN 0 AND 9007199254740991),
    last_used_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (last_used_at >= created_at)
);

CREATE TABLE IF NOT EXISTS cp_orphan_disks (
    id text PRIMARY KEY CHECK (id ~ '^[a-z]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    host text NOT NULL CHECK (host ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    pool_id text NOT NULL REFERENCES cp_storage_pools(id) ON DELETE RESTRICT,
    path text NOT NULL UNIQUE CHECK (
        char_length(path) BETWEEN 12 AND 512
        AND path ~ '^/(var/lib/cells|srv/cells)/[A-Za-z0-9._:/-]+$'
        AND position('..' IN path) = 0
        AND position('//' IN path) = 0
        AND right(path, 1) <> '/'
        AND path !~ '(^|/)\.(/|$)'
    ),
    size_mib bigint NOT NULL CHECK (size_mib BETWEEN 1 AND 9007199254740991),
    reason text NOT NULL CHECK (reason IN ('unreferenced', 'quarantined', 'incomplete_delete')),
    detected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    reclaimed_at timestamptz,
    reclaimed_by text CHECK (reclaimed_by IS NULL OR reclaimed_by ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    CHECK ((reclaimed_at IS NULL) = (reclaimed_by IS NULL)),
    CHECK (reclaimed_at IS NULL OR reclaimed_at >= detected_at)
);

CREATE TABLE IF NOT EXISTS cp_storage_audit (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (seq BETWEEN 1 AND 9007199254740991),
    resource_kind text NOT NULL CHECK (resource_kind IN ('pool', 'volume', 'snapshot', 'cache', 'orphan')),
    resource_id text NOT NULL CHECK (char_length(resource_id) BETWEEN 1 AND 64),
    action text NOT NULL CHECK (
        action IN (
            'pool_upserted',
            'volume_created',
            'volume_attached',
            'volume_detached',
            'volume_deleted',
            'snapshot_created',
            'snapshot_deleted',
            'cache_upserted',
            'cache_deleted',
            'orphan_recorded',
            'orphan_reclaimed'
        )
    ),
    actor text NOT NULL CHECK (actor ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    owner text CHECK (owner IS NULL OR owner ~ '^[a-z]([a-z0-9-]{0,30}[a-z0-9])?$'),
    request_id text UNIQUE CHECK (request_id IS NULL OR request_id ~ '^[a-f0-9]{32}$'),
    detail text CHECK (detail IS NULL OR char_length(detail) BETWEEN 1 AND 256),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS cp_volumes_owner_idx ON cp_volumes (owner, id);
CREATE INDEX IF NOT EXISTS cp_volumes_pool_idx ON cp_volumes (pool_id, id);
CREATE INDEX IF NOT EXISTS cp_snapshots_owner_idx ON cp_snapshots (owner, id);
CREATE INDEX IF NOT EXISTS cp_caches_owner_idx ON cp_caches (owner, id);
CREATE INDEX IF NOT EXISTS cp_orphan_disks_unreclaimed_idx
    ON cp_orphan_disks (detected_at DESC, id) WHERE reclaimed_at IS NULL;
CREATE INDEX IF NOT EXISTS cp_storage_audit_resource_idx
    ON cp_storage_audit (resource_kind, resource_id, seq DESC);
