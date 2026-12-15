-- Dynamic per-host join tokens, pending host enrollment queue, approved host
-- registry, and immutable host enrollment audit log (RC89).
-- Plaintext join tokens are NEVER persisted; only their SHA-256 hex digest is stored.

CREATE TABLE IF NOT EXISTS cp_join_tokens (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    token_hash TEXT NOT NULL UNIQUE CHECK (
        length(token_hash) = 64 AND token_hash ~ '^[a-f0-9]{64}$'
    ),
    region TEXT NOT NULL CHECK (length(region) BETWEEN 1 AND 32),
    zone TEXT NOT NULL CHECK (length(zone) BETWEEN 1 AND 32),
    pool TEXT NOT NULL CHECK (length(pool) BETWEEN 1 AND 48),
    max_uses SMALLINT NOT NULL CHECK (max_uses BETWEEN 1 AND 32),
    uses_count SMALLINT NOT NULL DEFAULT 0 CHECK (uses_count >= 0 AND uses_count <= max_uses),
    expires_at BIGINT NOT NULL CHECK (expires_at > 0),
    created_by TEXT NOT NULL CHECK (length(created_by) BETWEEN 1 AND 64),
    revoked_at BIGINT CHECK (revoked_at IS NULL OR revoked_at >= 0),
    created_at BIGINT NOT NULL CHECK (created_at >= 0)
);

CREATE INDEX IF NOT EXISTS cp_join_tokens_created_idx
    ON cp_join_tokens (created_at DESC, id);

CREATE TABLE IF NOT EXISTS cp_pending_hosts (
    host TEXT PRIMARY KEY CHECK (length(host) BETWEEN 1 AND 64),
    region TEXT NOT NULL CHECK (length(region) BETWEEN 1 AND 32),
    zone TEXT NOT NULL CHECK (length(zone) BETWEEN 1 AND 32),
    pool TEXT NOT NULL CHECK (length(pool) BETWEEN 1 AND 48),
    arch TEXT NOT NULL CHECK (arch IN ('amd64', 'arm64')),
    runtimes JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(runtimes) = 'array'),
    public_key_b64 TEXT NOT NULL DEFAULT '' CHECK (length(public_key_b64) <= 4096),
    wg_public_key TEXT CHECK (
        wg_public_key IS NULL
        OR (length(wg_public_key) = 44 AND wg_public_key ~ '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$')
    ),
    wg_endpoint TEXT CHECK (
        wg_endpoint IS NULL OR length(wg_endpoint) BETWEEN 3 AND 260
    ),
    capabilities JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (
        jsonb_typeof(capabilities) = 'object' OR jsonb_typeof(capabilities) = 'array'
    ),
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'rejected')),
    token_id TEXT NOT NULL REFERENCES cp_join_tokens(id) ON DELETE RESTRICT,
    requested_at BIGINT NOT NULL CHECK (requested_at >= 0),
    decided_at BIGINT CHECK (decided_at IS NULL OR decided_at >= 0),
    decided_by TEXT CHECK (decided_by IS NULL OR length(decided_by) BETWEEN 1 AND 64)
);

CREATE INDEX IF NOT EXISTS cp_pending_hosts_state_idx
    ON cp_pending_hosts (state, requested_at DESC, host);

CREATE TABLE IF NOT EXISTS cp_hosts (
    host TEXT PRIMARY KEY CHECK (length(host) BETWEEN 1 AND 64),
    region TEXT NOT NULL CHECK (length(region) BETWEEN 1 AND 32),
    zone TEXT NOT NULL CHECK (length(zone) BETWEEN 1 AND 32),
    pool TEXT NOT NULL CHECK (length(pool) BETWEEN 1 AND 48),
    arch TEXT NOT NULL CHECK (arch IN ('amd64', 'arm64')),
    trust TEXT NOT NULL DEFAULT 'private' CHECK (length(trust) BETWEEN 1 AND 32),
    cert_fingerprint TEXT CHECK (
        cert_fingerprint IS NULL
        OR (length(cert_fingerprint) = 64 AND cert_fingerprint ~ '^[a-f0-9]{64}$')
    ),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    approved_by TEXT NOT NULL CHECK (length(approved_by) BETWEEN 1 AND 64),
    approved_at BIGINT NOT NULL CHECK (approved_at >= 0),
    updated_at BIGINT NOT NULL CHECK (updated_at >= 0)
);

CREATE TABLE IF NOT EXISTS cp_host_enroll_audit (
    seq BIGSERIAL PRIMARY KEY,
    actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 64),
    action TEXT NOT NULL CHECK (
        action IN ('mint_token', 'revoke_token', 'enroll', 'approve', 'reject')
    ),
    resource_kind TEXT NOT NULL CHECK (resource_kind IN ('join_token', 'host')),
    resource_id TEXT NOT NULL CHECK (length(resource_id) BETWEEN 1 AND 64),
    summary TEXT NOT NULL CHECK (length(summary) <= 400),
    created_at BIGINT NOT NULL CHECK (created_at >= 0)
);

CREATE OR REPLACE FUNCTION cp_host_enroll_audit_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'cp_host_enroll_audit is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS cp_host_enroll_audit_no_mutate ON cp_host_enroll_audit;
CREATE TRIGGER cp_host_enroll_audit_no_mutate
    BEFORE UPDATE OR DELETE ON cp_host_enroll_audit
    FOR EACH ROW EXECUTE FUNCTION cp_host_enroll_audit_immutable();
