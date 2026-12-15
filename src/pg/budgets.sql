-- Disposable budget lab. Each policy change is a new revision. A charge
-- follows the existing ownership row for its entire lifetime, including
-- uncertain launches, stopped Cells and incomplete teardown.
-- A policy is pinned to this installation so a new, empty database cannot
-- substitute for the one that holds live reservations.
CREATE TABLE IF NOT EXISTS team_budget_ledger (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    ledger_id text NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', '')
        CHECK (ledger_id ~ '^[0-9a-f]{32}$')
);
INSERT INTO team_budget_ledger DEFAULT VALUES ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS team_budget_versions (
    revision bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    policy text NOT NULL CHECK (octet_length(policy) BETWEEN 2 AND 16384
                              AND jsonb_typeof(policy::jsonb) = 'array')
);
CREATE TABLE IF NOT EXISTS team_charges (
    request_id text PRIMARY KEY REFERENCES ownership(request_id),
    revision bigint NOT NULL REFERENCES team_budget_versions(revision),
    team text NOT NULL,
    vcpu integer NOT NULL CHECK (vcpu BETWEEN 1 AND 2),
    memory_mib integer NOT NULL CHECK (memory_mib BETWEEN 768 AND 5376 AND memory_mib % 128 = 0),
    scratch_gib integer NOT NULL CHECK (scratch_gib BETWEEN 1 AND 32)
);

-- Keep a legacy writer from committing a reservation without its charge.
-- This is separate from cells_audit, which standard builds reinstall.
CREATE OR REPLACE FUNCTION check_team_charge() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    active_revision bigint;
    expected text;
BEGIN
    SELECT p.revision, g->>'team' INTO active_revision, expected
      FROM (SELECT revision,policy FROM team_budget_versions ORDER BY revision DESC LIMIT 1) p,
           jsonb_array_elements(p.policy::jsonb) g,
           jsonb_array_elements(g->'runners') m
      WHERE m->>'runner' = NEW.actor;
    IF expected IS NOT NULL AND NOT EXISTS (
        SELECT FROM team_charges c WHERE c.request_id=NEW.request_id
          AND c.revision=active_revision AND c.team=expected
    ) THEN
        RAISE EXCEPTION 'missing team charge';
    END IF;
    RETURN NULL;
END $$;
CREATE OR REPLACE FUNCTION immutable_team_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'team history is immutable';
END $$;
CREATE OR REPLACE TRIGGER retain_team_charge BEFORE UPDATE OR DELETE ON team_charges
 FOR EACH ROW EXECUTE FUNCTION immutable_team_history();
CREATE OR REPLACE TRIGGER retain_team_policy BEFORE UPDATE OR DELETE ON team_budget_versions
 FOR EACH ROW EXECUTE FUNCTION immutable_team_history();
CREATE OR REPLACE TRIGGER retain_team_ledger BEFORE UPDATE OR DELETE ON team_budget_ledger
 FOR EACH ROW EXECUTE FUNCTION immutable_team_history();
DO $$
BEGIN
    IF NOT EXISTS(SELECT FROM pg_trigger WHERE tgname='require_team_charge'
                  AND tgrelid='ownership'::regclass) THEN
        CREATE CONSTRAINT TRIGGER require_team_charge AFTER INSERT ON ownership
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_team_charge();
    END IF;
END $$;
