-- One certificate can receive a single immutable project grant. The
-- private receipt stays readable by its issuer after the project changes.
CREATE TABLE IF NOT EXISTS project_reader_grants (
    credential_id text PRIMARY KEY CHECK (credential_id ~ '^[a-f0-9]{64}$'),
    runner text NOT NULL,
    owner text NOT NULL,
    project text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    grant_body text NOT NULL CHECK (octet_length(grant_body) <= 4096),
    issued_at bigint NOT NULL CHECK (issued_at > 0),
    expires_at bigint NOT NULL CHECK (expires_at > issued_at AND expires_at <= issued_at + 900),
    issued_by text NOT NULL UNIQUE REFERENCES operations(request_id),
    revoked_by text UNIQUE REFERENCES operations(request_id),
    FOREIGN KEY (runner,owner,project,revision)
        REFERENCES project_changes(actor,owner,name,revision)
);
