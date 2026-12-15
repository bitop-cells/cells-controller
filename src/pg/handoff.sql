-- One generation, one launch, one pair of independent credentials. The
-- original ownership row stays with the operator-approved dedicated runner.
CREATE TABLE IF NOT EXISTS agent_handoffs (
    binding_id text PRIMARY KEY REFERENCES operations(request_id),
    launch_key text NOT NULL UNIQUE REFERENCES ownership(request_id),
    cell_id text NOT NULL UNIQUE,
    runner text NOT NULL, owner text NOT NULL, host text NOT NULL,
    sender text NOT NULL UNIQUE, recipient text NOT NULL UNIQUE,
    CHECK (sender <> recipient),
    expires_at bigint NOT NULL CHECK (expires_at > 0),
    revision bigint NOT NULL CHECK (revision > 0),
    holder text NOT NULL CHECK (holder IN ('sender','offered','recipient','revoked')),
    offer_id text REFERENCES operations(request_id), offer_until bigint,
    CHECK ((holder = 'offered') = (offer_id IS NOT NULL)),
    CHECK ((holder = 'offered') = (offer_until IS NOT NULL)),
    CHECK (offer_until > 0 AND offer_until <= expires_at),
    pending text REFERENCES operations(request_id)
);
-- Exact metadata survives withdrawal and deletion. No command text or
-- output is persisted. An unfinished command blocks further agent work.
CREATE TABLE IF NOT EXISTS handoff_receipts (
    request_id text PRIMARY KEY REFERENCES operations(request_id),
    binding_id text NOT NULL REFERENCES agent_handoffs(binding_id),
    participant text NOT NULL CHECK (participant IN ('owner','sender','recipient')),
    body text NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 4096)
);
