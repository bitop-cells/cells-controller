-- Only fixed public metadata. A launch can have one approval in its
-- lifetime. Revocation and consumption race on the same row.
CREATE TABLE IF NOT EXISTS secret_checks (
    approval_id text PRIMARY KEY REFERENCES operations(request_id),
    launch_id text UNIQUE NOT NULL REFERENCES ownership(request_id),
    policy text NOT NULL,
    approval text NOT NULL,
    valid_until bigint NOT NULL,
    revoked_by text UNIQUE REFERENCES operations(request_id),
    consumed_by text UNIQUE REFERENCES operations(request_id),
    CHECK (revoked_by IS NULL OR consumed_by IS NULL)
);
