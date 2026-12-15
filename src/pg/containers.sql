-- Private provider bindings are never reconstructed from an inventory.
CREATE TABLE IF NOT EXISTS container_ledger (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 ledger_id text NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', '')
    CHECK(ledger_id ~ '^[0-9a-f]{32}$')
);
INSERT INTO container_ledger DEFAULT VALUES ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS container_cells (
 launch_key text PRIMARY KEY REFERENCES ownership(request_id),
 cell_id text NOT NULL UNIQUE,
 name text NOT NULL UNIQUE,
 allocation text NOT NULL UNIQUE,
 actor text NOT NULL, owner_id text NOT NULL, host text NOT NULL,
 identity_hash text NOT NULL CHECK (identity_hash ~ '^[0-9a-f]{64}$'),
 binding text NOT NULL CHECK (octet_length(binding) BETWEEN 1 AND 4096),
 phase text NOT NULL CHECK (phase IN ('preparing','running','stopped','released')),
 pending text UNIQUE REFERENCES operations(request_id),
 removal text,
 CHECK ((phase = 'released') = (removal IS NOT NULL)),
 CHECK (phase <> 'released' OR pending IS NULL)
);
-- The first dedicated worker has exactly one slot. Retain even an
-- interrupted reservation until the worker supplies a positive tombstone.
CREATE UNIQUE INDEX IF NOT EXISTS container_one_slot
 ON container_cells ((true)) WHERE phase <> 'released';

CREATE OR REPLACE FUNCTION container_keep_charge() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT FROM container_cells c WHERE c.launch_key=OLD.request_id AND c.phase <> 'released')
    AND (TG_OP='DELETE' OR NEW.released_at IS NOT NULL OR NEW.cell_id IS DISTINCT FROM OLD.cell_id
        OR NEW.host IS DISTINCT FROM OLD.host OR NEW.actor <> OLD.actor) THEN
    RAISE EXCEPTION 'container allocation needs removal evidence';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER container_keep_charge BEFORE UPDATE OR DELETE ON ownership
 FOR EACH ROW EXECUTE FUNCTION container_keep_charge();

CREATE OR REPLACE FUNCTION container_keep_assignment() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF EXISTS(SELECT FROM container_cells c WHERE (c.cell_id=OLD.id OR c.name=OLD.name)
             AND c.phase <> 'released') THEN
   RAISE EXCEPTION 'container assignment cannot be reconciled by inventory';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER container_keep_assignment BEFORE UPDATE OR DELETE ON assignments
 FOR EACH ROW EXECUTE FUNCTION container_keep_assignment();
