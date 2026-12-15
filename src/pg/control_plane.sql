CREATE TABLE IF NOT EXISTS cp_policies (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 48),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    description TEXT NOT NULL DEFAULT '',
    allowed_isolations TEXT NOT NULL,
    allowed_networks TEXT NOT NULL,
    egress_policy_id TEXT,
    allowed_image_ids TEXT NOT NULL DEFAULT '[]',
    max_cells_per_owner SMALLINT NOT NULL CHECK (max_cells_per_owner BETWEEN 1 AND 64),
    max_vcpu_per_cell INTEGER NOT NULL CHECK (max_vcpu_per_cell BETWEEN 1 AND 64),
    max_memory_mib_per_cell INTEGER NOT NULL CHECK (max_memory_mib_per_cell BETWEEN 256 AND 262144),
    max_disk_gib_per_cell INTEGER NOT NULL CHECK (max_disk_gib_per_cell BETWEEN 1 AND 2048),
    max_lease_seconds BIGINT NOT NULL CHECK (max_lease_seconds BETWEEN 60 AND 604800),
    max_renewals SMALLINT NOT NULL CHECK (max_renewals BETWEEN 0 AND 64),
    idle_suspend_seconds BIGINT CHECK (idle_suspend_seconds IS NULL OR idle_suspend_seconds BETWEEN 30 AND 86400),
    allow_human_direct_launch BOOLEAN NOT NULL DEFAULT TRUE,
    allow_self_service_agents BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at BIGINT NOT NULL CHECK (updated_at >= 0)
);

CREATE TABLE IF NOT EXISTS cp_teams (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 48),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    description TEXT NOT NULL DEFAULT '',
    max_cells SMALLINT NOT NULL CHECK (max_cells BETWEEN 1 AND 256),
    max_vcpu INTEGER NOT NULL CHECK (max_vcpu BETWEEN 1 AND 1024),
    max_memory_mib INTEGER NOT NULL CHECK (max_memory_mib BETWEEN 256 AND 4194304),
    max_storage_gib INTEGER NOT NULL CHECK (max_storage_gib BETWEEN 1 AND 65536),
    default_policy_id TEXT REFERENCES cp_policies(id) ON DELETE RESTRICT,
    created_at BIGINT NOT NULL CHECK (created_at >= 0),
    updated_at BIGINT NOT NULL CHECK (updated_at >= 0)
);

CREATE TABLE IF NOT EXISTS cp_users (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 48),
    email TEXT NOT NULL UNIQUE CHECK (length(email) BETWEEN 3 AND 160),
    display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 80),
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'manager', 'member', 'viewer')),
    team_ids TEXT NOT NULL DEFAULT '[]',
    policy_id TEXT REFERENCES cp_policies(id) ON DELETE RESTRICT,
    max_agents SMALLINT NOT NULL CHECK (max_agents BETWEEN 0 AND 32),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at BIGINT NOT NULL CHECK (created_at >= 0),
    updated_at BIGINT NOT NULL CHECK (updated_at >= 0)
);

CREATE TABLE IF NOT EXISTS cp_agents (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 48),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 48),
    owner_user_id TEXT NOT NULL CHECK (length(owner_user_id) BETWEEN 1 AND 48 AND owner_user_id <> 'operator'),
    team_id TEXT REFERENCES cp_teams(id) ON DELETE SET NULL,
    policy_id TEXT REFERENCES cp_policies(id) ON DELETE RESTRICT,
    quota SMALLINT NOT NULL CHECK (quota BETWEEN 1 AND 32),
    allowed_network TEXT NOT NULL CHECK (allowed_network IN ('none', 'internet', 'project')),
    cert_fingerprint TEXT CHECK (cert_fingerprint IS NULL OR length(cert_fingerprint) = 64),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    description TEXT NOT NULL DEFAULT '',
    created_at BIGINT NOT NULL CHECK (created_at >= 0),
    updated_at BIGINT NOT NULL CHECK (updated_at >= 0)
);

CREATE INDEX IF NOT EXISTS cp_agents_owner_idx ON cp_agents(owner_user_id);

CREATE TABLE IF NOT EXISTS cp_pools (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 48),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    region TEXT NOT NULL CHECK (length(region) BETWEEN 1 AND 32),
    zone TEXT NOT NULL CHECK (length(zone) BETWEEN 1 AND 32),
    isolations TEXT NOT NULL,
    gpu_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    cpu_overcommit_bps INTEGER NOT NULL CHECK (cpu_overcommit_bps BETWEEN 10000 AND 40000),
    memory_overcommit_bps INTEGER NOT NULL CHECK (memory_overcommit_bps BETWEEN 10000 AND 20000),
    protected_vcpu INTEGER NOT NULL CHECK (protected_vcpu BETWEEN 0 AND 256),
    protected_memory_mib INTEGER NOT NULL CHECK (protected_memory_mib BETWEEN 0 AND 1048576),
    protected_disk_gib INTEGER NOT NULL CHECK (protected_disk_gib BETWEEN 0 AND 65536),
    accepting BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at BIGINT NOT NULL CHECK (updated_at >= 0)
);

CREATE TABLE IF NOT EXISTS cp_audit_events (
    seq BIGSERIAL PRIMARY KEY,
    actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 64),
    action TEXT NOT NULL CHECK (action IN ('upsert', 'delete', 'seed')),
    resource_kind TEXT NOT NULL CHECK (resource_kind IN ('policy', 'team', 'user', 'agent', 'pool')),
    resource_id TEXT NOT NULL CHECK (length(resource_id) BETWEEN 1 AND 64),
    summary TEXT NOT NULL CHECK (length(summary) <= 400),
    created_at BIGINT NOT NULL CHECK (created_at >= 0)
);

CREATE OR REPLACE FUNCTION cp_audit_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'cp_audit_events is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS cp_audit_no_mutate ON cp_audit_events;
CREATE TRIGGER cp_audit_no_mutate
    BEFORE UPDATE OR DELETE ON cp_audit_events
    FOR EACH ROW EXECUTE FUNCTION cp_audit_immutable();
