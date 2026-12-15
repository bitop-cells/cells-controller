-- IAM/Cedar Cloud Policy Engine store & append-only audit trail (RC105).
-- Control-plane authorization policies only: never guest commands or secrets.

CREATE TABLE IF NOT EXISTS cp_iam_policies (
    id TEXT PRIMARY KEY CHECK (
        char_length(id) BETWEEN 1 AND 63
        AND id ~ '^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$'
    ),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
    scope TEXT NOT NULL CHECK (
        scope IN ('org_scp', 'team', 'user', 'agent_boundary', 'resource')
    ),
    target_id TEXT CHECK (
        target_id IS NULL
        OR (
            char_length(target_id) BETWEEN 1 AND 128
            AND position('..' in target_id) = 0
        )
    ),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    priority INTEGER NOT NULL DEFAULT 0 CHECK (priority BETWEEN -10000 AND 10000),
    enforcing_ceiling BOOLEAN NOT NULL DEFAULT FALSE,
    statements_json JSONB NOT NULL CHECK (
        jsonb_typeof(statements_json) = 'array'
        AND jsonb_array_length(statements_json) BETWEEN 1 AND 64
    ),
    description TEXT NOT NULL DEFAULT '' CHECK (char_length(description) <= 400),
    created_by TEXT NOT NULL CHECK (char_length(created_by) BETWEEN 1 AND 64),
    created_at BIGINT NOT NULL CHECK (created_at >= 0),
    updated_at BIGINT NOT NULL CHECK (updated_at >= 0),
    CHECK (
        (scope = 'org_scp' AND (target_id IS NULL OR target_id = ''))
        OR (scope <> 'org_scp' AND target_id IS NOT NULL AND char_length(target_id) >= 1)
    ),
    CHECK (NOT enforcing_ceiling OR scope = 'org_scp')
);

CREATE INDEX IF NOT EXISTS cp_iam_policies_scope_target_idx
    ON cp_iam_policies (scope, target_id, id);

CREATE TABLE IF NOT EXISTS cp_iam_policy_audit (
    seq BIGSERIAL PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE CHECK (request_id ~ '^[a-f0-9]{32}$'),
    actor TEXT NOT NULL CHECK (char_length(actor) BETWEEN 1 AND 64),
    action TEXT NOT NULL CHECK (action IN ('create', 'update', 'delete', 'simulate')),
    policy_id TEXT CHECK (
        policy_id IS NULL
        OR (
            char_length(policy_id) BETWEEN 1 AND 63
            AND policy_id ~ '^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$'
        )
    ),
    summary TEXT NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 400),
    created_at BIGINT NOT NULL CHECK (created_at >= 0)
);

CREATE INDEX IF NOT EXISTS cp_iam_policy_audit_policy_idx
    ON cp_iam_policy_audit (policy_id, seq DESC);

CREATE OR REPLACE FUNCTION cp_iam_policy_audit_immutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'cp_iam_policy_audit is append-only';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS cp_iam_policy_audit_no_mutate ON cp_iam_policy_audit;
CREATE TRIGGER cp_iam_policy_audit_no_mutate
    BEFORE UPDATE OR DELETE ON cp_iam_policy_audit
    FOR EACH ROW EXECUTE FUNCTION cp_iam_policy_audit_immutable();
