CREATE TABLE IF NOT EXISTS assignments (
    name text PRIMARY KEY,
    host text NOT NULL,
    id text UNIQUE,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS operations (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id text UNIQUE NOT NULL,
    verb text NOT NULL,
    host text,
    cell_id text,
    state text NOT NULL CHECK (state IN ('dispatched','ok','unconfirmed')),
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz
);
-- No guest commands, request bodies, credentials or output stored here.
