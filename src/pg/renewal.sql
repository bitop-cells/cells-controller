-- One operator-approved renewal policy per disposable installation. IDs are never recycled.
CREATE TABLE IF NOT EXISTS renewal_ledger (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    ledger_id text NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', '')
        CHECK (ledger_id ~ '^[0-9a-f]{32}$')
);
INSERT INTO renewal_ledger DEFAULT VALUES ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS lease_renewals (
    policy_id text PRIMARY KEY CHECK (policy_id ~ '^[0-9a-f]{32}$'),
    grant_id text NOT NULL UNIQUE CHECK (grant_id ~ '^[0-9a-f]{32}$' AND grant_id <> policy_id),
    actor text NOT NULL,
    owner_id text NOT NULL,
    host text NOT NULL,
    cell_id text NOT NULL,
    generation bigint NOT NULL CHECK (generation >= 1),
    launch_key text NOT NULL REFERENCES operations(request_id),
    pins bytea NOT NULL CHECK (octet_length(pins) = 32),
    current_expires_at bigint NOT NULL CHECK (current_expires_at >= 1),
    max_end_at bigint NOT NULL CHECK (max_end_at >= current_expires_at),
    state text NOT NULL CHECK (state IN (
        'active', 'pending', 'completed', 'blocked',
        'revoked', 'stopped', 'deleted', 'expired'
    )),
    receipt bytea NOT NULL CHECK (octet_length(receipt) BETWEEN 1 AND 32768),
    retired_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS enrolled_renewal
    ON lease_renewals ((true)) WHERE retired_at IS NULL;

-- Each renewal attempt permanently consumes one operation ID and sequence number
-- before worker I/O. Ambiguous outcomes stay unconfirmed and are never replayed.
CREATE TABLE IF NOT EXISTS lease_renewal_attempts (
    policy_id text NOT NULL REFERENCES lease_renewals(policy_id),
    sequence smallint NOT NULL CHECK (sequence BETWEEN 1 AND 64),
    request_id text NOT NULL UNIQUE REFERENCES operations(request_id),
    previous_expires_at bigint NOT NULL CHECK (previous_expires_at >= 1),
    requested_expires_at bigint NOT NULL CHECK (requested_expires_at > previous_expires_at),
    committed_expires_at bigint CHECK (
        committed_expires_at IS NULL OR committed_expires_at = requested_expires_at
    ),
    state text NOT NULL CHECK (state IN ('pending', 'confirmed', 'unconfirmed')),
    PRIMARY KEY (policy_id, sequence)
);
