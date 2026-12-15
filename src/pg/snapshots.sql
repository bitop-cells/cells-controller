-- Opt-in disposable ledger only. Save/delete receipts contain identity and
-- checksums. No storage path, filesystem data or guest output is captured.
CREATE TABLE IF NOT EXISTS snapshot_receipts (
    request_id text PRIMARY KEY REFERENCES operations(request_id),
    snapshot_id text NOT NULL,
    revision bigint NOT NULL,
    runner text NOT NULL,
    member_id text NOT NULL,
    host text NOT NULL,
    source_launch text REFERENCES operations(request_id),
    receipt text NOT NULL,
    UNIQUE(snapshot_id, revision)
);
CREATE TABLE IF NOT EXISTS snapshot_launches (
    request_id text PRIMARY KEY REFERENCES operations(request_id),
    saved_by text NOT NULL REFERENCES snapshot_receipts(request_id)
);
