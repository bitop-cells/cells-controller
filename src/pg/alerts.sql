-- Operator alerting state and immutable audit log (RC59).
-- Stores control-plane metadata only: never guest commands, output, or secrets.
CREATE TABLE IF NOT EXISTS operator_alerts (
    fingerprint text PRIMARY KEY CHECK (fingerprint ~ '^[a-z][a-z0-9:_-]{2,127}$'),
    category text NOT NULL CHECK (
        category IN (
            'host_unavailable',
            'capacity_pressure',
            'cleanup_stalled',
            'operation_failure',
            'lease_expiry_overdue'
        )
    ),
    severity text NOT NULL CHECK (severity IN ('warning', 'critical')),
    state text NOT NULL CHECK (state IN ('firing', 'acknowledged', 'resolved')),
    host text NOT NULL,
    cell_id text CHECK (cell_id IS NULL OR cell_id ~ '^c-[a-f0-9]{32}$'),
    resource text CHECK (resource IS NULL OR resource IN ('cpu', 'memory', 'disk')),
    summary text NOT NULL CHECK (char_length(summary) BETWEEN 1 AND 256),
    observed_value bigint NOT NULL CHECK (observed_value BETWEEN 0 AND 9007199254740991),
    threshold_value bigint NOT NULL CHECK (threshold_value BETWEEN 0 AND 9007199254740991),
    first_seen_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    resolved_at timestamptz,
    ack_request_id text UNIQUE CHECK (ack_request_id IS NULL OR ack_request_id ~ '^[a-f0-9]{32}$'),
    ack_actor text,
    ack_at timestamptz,
    ack_note text CHECK (ack_note IS NULL OR char_length(ack_note) BETWEEN 1 AND 256),
    CHECK ((state = 'resolved') = (resolved_at IS NOT NULL)),
    CHECK (
        (ack_request_id IS NULL AND ack_actor IS NULL AND ack_at IS NULL AND ack_note IS NULL)
        OR (ack_request_id IS NOT NULL AND ack_actor IS NOT NULL AND ack_at IS NOT NULL AND ack_note IS NOT NULL)
    ),
    CHECK (state <> 'firing' OR ack_request_id IS NULL),
    CHECK (state <> 'acknowledged' OR ack_request_id IS NOT NULL),
    CHECK (last_seen_at >= first_seen_at)
);

CREATE TABLE IF NOT EXISTS operator_alert_events (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (seq BETWEEN 1 AND 9007199254740991),
    fingerprint text NOT NULL REFERENCES operator_alerts(fingerprint),
    transition text NOT NULL CHECK (
        transition IN ('fired', 'escalated', 'reopened', 'acknowledged', 'resolved')
    ),
    severity text NOT NULL CHECK (severity IN ('warning', 'critical')),
    state text NOT NULL CHECK (state IN ('firing', 'acknowledged', 'resolved')),
    actor text NOT NULL,
    request_id text UNIQUE CHECK (request_id IS NULL OR request_id ~ '^[a-f0-9]{32}$'),
    note text CHECK (note IS NULL OR char_length(note) BETWEEN 1 AND 256),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (transition <> 'acknowledged' OR (request_id IS NOT NULL AND note IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS operator_alerts_active
    ON operator_alerts (severity, fingerprint) WHERE state <> 'resolved';
CREATE INDEX IF NOT EXISTS operator_alert_events_fp
    ON operator_alert_events (fingerprint, seq DESC);
