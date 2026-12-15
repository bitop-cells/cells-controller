-- Isolated administration lab. A single immutable receipt is both the
-- decision and its audit event. Restoring the roster records another row.
CREATE TABLE IF NOT EXISTS runner_policy_events (
    revision bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (revision BETWEEN 1 AND 9007199254740991),
    request_id text NOT NULL UNIQUE CHECK (request_id ~ '^[a-f0-9]{32}$'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor text NOT NULL,
    runner text NOT NULL,
    member_name text NOT NULL,
    network text NOT NULL CHECK (network IN ('none','internet','project')),
    maximum smallint NOT NULL CHECK (maximum BETWEEN 1 AND 8),
    previous_quota smallint NOT NULL CHECK (previous_quota BETWEEN 1 AND maximum),
    quota smallint NOT NULL CHECK (quota BETWEEN 1 AND maximum),
    used smallint NOT NULL CHECK (used BETWEEN 0 AND quota),
    previous_paused boolean NOT NULL,
    paused boolean NOT NULL,
    CHECK (previous_quota <> quota OR previous_paused <> paused)
);
CREATE INDEX IF NOT EXISTS runner_policy_by_actor ON runner_policy_events (runner, revision DESC);
