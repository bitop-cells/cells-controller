-- Images and launch templates catalog schema and audit trail (RC64).
-- Stores pinned catalog metadata only: never secret values or credentials.
CREATE TABLE IF NOT EXISTS cp_images (
    id text PRIMARY KEY CHECK (id ~ '^[a-z][a-z0-9_-]{2,63}$'),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    runtime text NOT NULL CHECK (runtime IN ('microvm', 'container')),
    kind text NOT NULL CHECK (kind IN ('base', 'dev')),
    arch text NOT NULL CHECK (arch IN ('amd64', 'arm64')),
    reference text NOT NULL CHECK (
        char_length(reference) BETWEEN 1 AND 512
        AND reference !~ '[[:space:]]'
        AND reference !~ '\.\.'
    ),
    digest text NOT NULL CHECK (
        char_length(digest) = 71
        AND digest ~ '^sha256:[a-f0-9]{64}$'
    ),
    size_mib integer NOT NULL CHECK (size_mib BETWEEN 1 AND 1048576),
    default_vcpu integer NOT NULL CHECK (default_vcpu BETWEEN 1 AND 32),
    default_memory_mib integer NOT NULL CHECK (default_memory_mib BETWEEN 256 AND 131072),
    default_disk_gib integer NOT NULL CHECK (default_disk_gib BETWEEN 1 AND 1024),
    visibility text NOT NULL CHECK (visibility IN ('global', 'team')),
    team_id text CHECK (
        team_id IS NULL
        OR (team_id ~ '^[a-z][a-z0-9-]{0,31}$' AND right(team_id, 1) <> '-')
    ),
    enabled boolean NOT NULL DEFAULT true,
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 512),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((visibility = 'team') = (team_id IS NOT NULL)),
    CHECK (updated_at >= created_at)
);

CREATE TABLE IF NOT EXISTS cp_templates (
    id text PRIMARY KEY CHECK (id ~ '^[a-z][a-z0-9_-]{2,63}$'),
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
    description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 512),
    scope text NOT NULL CHECK (scope IN ('global', 'team', 'user')),
    owner text NOT NULL CHECK (
        owner ~ '^[a-z][a-z0-9-]{0,31}$' AND right(owner, 1) <> '-'
    ),
    team_id text CHECK (
        team_id IS NULL
        OR (team_id ~ '^[a-z][a-z0-9-]{0,31}$' AND right(team_id, 1) <> '-')
    ),
    image_id text NOT NULL REFERENCES cp_images(id) ON DELETE RESTRICT,
    runtime text NOT NULL CHECK (runtime IN ('microvm', 'container')),
    arch text NOT NULL CHECK (arch IN ('amd64', 'arm64')),
    vcpu integer NOT NULL CHECK (vcpu BETWEEN 1 AND 32),
    memory_mib integer NOT NULL CHECK (memory_mib BETWEEN 256 AND 131072),
    disk_gib integer NOT NULL CHECK (disk_gib BETWEEN 1 AND 1024),
    network_profile text NOT NULL CHECK (network_profile IN ('none', 'internet', 'project')),
    volume_ids text[] NOT NULL DEFAULT ARRAY[]::text[] CHECK (cardinality(volume_ids) <= 16),
    lease_seconds bigint NOT NULL CHECK (lease_seconds BETWEEN 60 AND 86400),
    max_renewals integer NOT NULL CHECK (max_renewals BETWEEN 0 AND 64),
    idle_suspend_seconds bigint CHECK (
        idle_suspend_seconds IS NULL
        OR idle_suspend_seconds BETWEEN 60 AND 86400
    ),
    env_keys text[] NOT NULL DEFAULT ARRAY[]::text[] CHECK (cardinality(env_keys) <= 64),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((scope = 'team') = (team_id IS NOT NULL)),
    CHECK (updated_at >= created_at)
);

CREATE TABLE IF NOT EXISTS cp_catalog_audit (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (seq BETWEEN 1 AND 9007199254740991),
    entity_kind text NOT NULL CHECK (entity_kind IN ('image', 'template')),
    entity_id text NOT NULL CHECK (entity_id ~ '^[a-z][a-z0-9_-]{2,63}$'),
    action text NOT NULL CHECK (action IN ('upsert', 'delete')),
    actor text NOT NULL CHECK (
        actor ~ '^[a-z][a-z0-9-]{0,31}$' AND right(actor, 1) <> '-'
    ),
    request_id text UNIQUE CHECK (request_id IS NULL OR request_id ~ '^[a-f0-9]{32}$'),
    summary text NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 256),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS cp_images_visibility
    ON cp_images (visibility, team_id, enabled, id);
CREATE INDEX IF NOT EXISTS cp_templates_scope_owner
    ON cp_templates (scope, owner, team_id, id);
CREATE INDEX IF NOT EXISTS cp_templates_image_id
    ON cp_templates (image_id);
CREATE INDEX IF NOT EXISTS cp_catalog_audit_entity
    ON cp_catalog_audit (entity_kind, entity_id, seq DESC);
