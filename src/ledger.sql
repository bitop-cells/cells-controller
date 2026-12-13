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
-- One immutable event per transition. Serialize sequence allocation through
-- commit so readers never skip a slower transaction with a smaller cursor.
ALTER TABLE operations ADD COLUMN IF NOT EXISTS actor text NOT NULL DEFAULT 'operator';
CREATE TABLE IF NOT EXISTS activity (
 cursor bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 request_id text NOT NULL, actor text NOT NULL, verb text NOT NULL,
 host text, cell_id text, state text NOT NULL
);
CREATE TABLE IF NOT EXISTS ownership(
 request_id text PRIMARY KEY REFERENCES operations(request_id),
 actor text NOT NULL, cell_id text UNIQUE, host text,
 released_at timestamptz
);
CREATE INDEX IF NOT EXISTS ownership_active_actor ON ownership (actor) WHERE released_at IS NULL;
CREATE OR REPLACE FUNCTION cells_audit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 PERFORM pg_advisory_xact_lock(438496305003);
 INSERT INTO activity(request_id,actor,verb,host,cell_id,state)
 VALUES(NEW.request_id,NEW.actor,NEW.verb,NEW.host,NEW.cell_id,NEW.state);
 IF NEW.state='ok' AND NEW.verb IN ('create','run') THEN
   UPDATE ownership SET cell_id=NEW.cell_id,host=NEW.host WHERE request_id=NEW.request_id;
 ELSIF NEW.state='ok' AND NEW.verb='delete' THEN
   UPDATE ownership SET released_at=clock_timestamp() WHERE cell_id=NEW.cell_id AND released_at IS NULL;
 END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER audit_transition AFTER INSERT OR UPDATE OF state
 ON operations FOR EACH ROW EXECUTE FUNCTION cells_audit();
