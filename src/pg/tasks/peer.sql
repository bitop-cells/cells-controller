-- Only the isolated peer fixture installs this table. No payloads, addresses
-- supplied by the guest or credentials. One immutable pair per destination.
CREATE TABLE peer_approvals (
  destination text PRIMARY KEY REFERENCES tasks(task_id),
  source text NOT NULL REFERENCES tasks(task_id) CHECK (source <> destination),
  digest text UNIQUE NOT NULL,
  service text NOT NULL,
  request_id text UNIQUE NOT NULL,
  issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);
