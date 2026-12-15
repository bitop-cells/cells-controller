-- An enrollment indexes only new operations of one linked runner. Keep the
-- actor, global audit cursor and ledger key behind the private projection.
CREATE TABLE IF NOT EXISTS runner_event_ledger (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    ledger_id text NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', '')
        CHECK (ledger_id ~ '^[0-9a-f]{32}$')
);
INSERT INTO runner_event_ledger DEFAULT VALUES ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS runner_event_feeds (
    feed_id text PRIMARY KEY CHECK (feed_id ~ '^[a-f0-9]{32}$'),
    runner text NOT NULL,
    owner_id text NOT NULL,
    binding bytea NOT NULL CHECK (octet_length(binding)=32),
    tail bigint NOT NULL DEFAULT 0 CHECK (tail BETWEEN 0 AND 9007199254740991),
    retired_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS runner_event_active
    ON runner_event_feeds(runner) WHERE retired_at IS NULL;

CREATE TABLE IF NOT EXISTS runner_event_items (
    feed_id text NOT NULL REFERENCES runner_event_feeds(feed_id),
    ordinal bigint NOT NULL CHECK (ordinal > 0),
    source_cursor bigint NOT NULL UNIQUE REFERENCES activity(cursor),
    request_id text NOT NULL,
    phase text NOT NULL CHECK (phase IN ('dispatched','unconfirmed','ok')),
    PRIMARY KEY(feed_id,ordinal),
    UNIQUE(feed_id,request_id,phase)
);

-- cells_audit holds 438496305003 until commit. The feed is advanced in
-- that same transaction. Rollback cannot leave a hole or a phantom event.
CREATE OR REPLACE FUNCTION cells_index_runner_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    enrollment text;
    next_position bigint;
BEGIN
    IF NEW.verb NOT IN ('create','run','exec','get','put','start','stop','delete',
                        'create-refused','run-refused','delete-refused','start-unsent','stop-unsent') THEN
        RETURN NEW;
    END IF;
    SELECT feed_id INTO enrollment FROM runner_event_feeds
      WHERE runner=NEW.actor AND retired_at IS NULL;
    IF NOT FOUND THEN RETURN NEW; END IF;
    -- A late reply for a previous owner or an operation predating enrollment
    -- cannot enter the new feed. Never rebuild this link from assignments.
    IF NEW.state <> 'dispatched' AND NOT EXISTS (
        SELECT FROM runner_event_items e JOIN activity a ON a.cursor=e.source_cursor
          WHERE e.feed_id=enrollment AND e.request_id=NEW.request_id AND e.phase='dispatched'
            AND a.actor=NEW.actor AND a.verb=split_part(NEW.verb,'-',1)
            AND (a.verb IN ('create','run') OR a.cell_id=NEW.cell_id)
    ) THEN RETURN NEW; END IF;
    IF EXISTS (SELECT FROM runner_event_items WHERE feed_id=enrollment
               AND request_id=NEW.request_id AND phase=NEW.state) THEN
        RETURN NEW;
    END IF;
    UPDATE runner_event_feeds SET tail=tail+1 WHERE feed_id=enrollment
      RETURNING tail INTO STRICT next_position;
    INSERT INTO runner_event_items(feed_id,ordinal,source_cursor,request_id,phase)
      VALUES(enrollment,next_position,NEW.cursor,NEW.request_id,NEW.state);
    RETURN NEW;
END $$;

CREATE OR REPLACE TRIGGER index_runner_event AFTER INSERT ON activity
    FOR EACH ROW EXECUTE FUNCTION cells_index_runner_event();
