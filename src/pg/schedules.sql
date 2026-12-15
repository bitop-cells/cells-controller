-- One operator approval per disposable installation. An ID is never recycled.
CREATE TABLE IF NOT EXISTS schedule_ledger (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    ledger_id text NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', '')
        CHECK (ledger_id ~ '^[0-9a-f]{32}$')
);
INSERT INTO schedule_ledger DEFAULT VALUES ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS runner_schedules (
    schedule_id text PRIMARY KEY CHECK (schedule_id ~ '^[0-9a-f]{32}$'),
    actor text NOT NULL,
    owner_id text NOT NULL,
    host text NOT NULL,
    launch_key text NOT NULL REFERENCES operations(request_id),
    pins bytea NOT NULL CHECK (octet_length(pins)=32),
    receipt bytea NOT NULL CHECK (octet_length(receipt) BETWEEN 1 AND 8192),
    retired_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS enrolled_schedule
    ON runner_schedules ((true)) WHERE retired_at IS NULL;

-- Each slot permanently consumes one operation ID before worker I/O.
-- The raw command and its output are never inserted here.
CREATE TABLE IF NOT EXISTS scheduled_checks (
    schedule_id text NOT NULL REFERENCES runner_schedules,
    number smallint NOT NULL CHECK (number BETWEEN 1 AND 8),
    request_id text NOT NULL UNIQUE REFERENCES operations(request_id),
    PRIMARY KEY(schedule_id, number)
);
