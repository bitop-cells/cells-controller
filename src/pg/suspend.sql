-- Durable suspend/wake ledger. Suspended Cells release active CPU and RAM
-- only after confirmed stop, while retaining scratch disk and storage quota
-- charge until verified deletion. Hard lease expiry never changes.

CREATE TABLE IF NOT EXISTS suspended_cells (
    cell_id text PRIMARY KEY CHECK (cell_id ~ '^c-[0-9a-f]{32}$'),
    launch_key text NOT NULL UNIQUE REFERENCES ownership(request_id),
    actor text NOT NULL,
    owner_id text NOT NULL,
    host text NOT NULL,
    state text NOT NULL CHECK (state IN ('active', 'suspending', 'suspended', 'waking', 'deleted')),
    generation bigint NOT NULL CHECK (generation >= 1),
    expires_at bigint NOT NULL CHECK (expires_at >= 1),
    scratch_gib integer NOT NULL CHECK (scratch_gib BETWEEN 1 AND 32),
    revoked boolean NOT NULL DEFAULT false,
    pending_request_id text UNIQUE REFERENCES operations(request_id),
    record bytea NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 8192),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((state IN ('suspending', 'waking')) = (pending_request_id IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS suspended_cells_active
    ON suspended_cells(actor, state)
    WHERE state IN ('suspending', 'suspended', 'waking');

-- Append-only log of suspend and wake attempts for lost-reply reconciliation
-- without replaying commands or double-charging reservations.
CREATE TABLE IF NOT EXISTS suspend_transitions (
    request_id text PRIMARY KEY REFERENCES operations(request_id),
    cell_id text NOT NULL REFERENCES suspended_cells(cell_id),
    action text NOT NULL CHECK (action IN ('suspend', 'wake')),
    from_generation bigint NOT NULL CHECK (from_generation >= 1),
    to_generation bigint CHECK (to_generation IS NULL OR to_generation = from_generation + 1),
    outcome text NOT NULL CHECK (outcome IN ('pending', 'confirmed', 'aborted', 'unconfirmed')),
    receipt bytea CHECK (receipt IS NULL OR octet_length(receipt) BETWEEN 1 AND 4096),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    settled_at timestamptz
);

CREATE INDEX IF NOT EXISTS suspend_transitions_cell
    ON suspend_transitions(cell_id, recorded_at DESC);

-- Prevent early release of storage quota/ownership while a Cell is suspending,
-- suspended, or waking. Even inventory reconciliation or a legacy writer cannot
-- clear ownership.released_at until the Cell is verified deleted.
CREATE OR REPLACE FUNCTION cells_suspend_retain_storage() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.released_at IS NULL AND NEW.released_at IS NOT NULL THEN
        IF EXISTS (
            SELECT 1 FROM suspended_cells s
            WHERE (s.launch_key = NEW.request_id OR s.cell_id = NEW.cell_id)
              AND s.state IN ('suspending', 'suspended', 'waking')
        ) THEN
            RAISE EXCEPTION 'suspended cell retains storage charge until verified deletion';
        END IF;
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE TRIGGER suspend_retain_storage
    BEFORE UPDATE OF released_at ON ownership
    FOR EACH ROW EXECUTE FUNCTION cells_suspend_retain_storage();

-- Enforce immutable identity, immutable hard lease expiry, monotonic generation
-- (+1 only on waking -> active), irreversible revocation, and terminal deletion.
CREATE OR REPLACE FUNCTION cells_suspend_enforce_invariants() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.state IN ('suspending', 'suspended', 'waking') THEN
        IF EXISTS (
            SELECT 1 FROM ownership o
            WHERE o.request_id = NEW.launch_key AND o.released_at IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'cannot suspend or wake released ownership';
        END IF;
    END IF;
    IF NEW.state = 'waking' AND NEW.revoked THEN
        RAISE EXCEPTION 'revoked cell cannot wake';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF NEW.cell_id <> OLD.cell_id
            OR NEW.launch_key <> OLD.launch_key
            OR NEW.actor <> OLD.actor
            OR NEW.owner_id <> OLD.owner_id
            OR NEW.host <> OLD.host
            OR NEW.scratch_gib <> OLD.scratch_gib
        THEN
            RAISE EXCEPTION 'suspend identity is immutable';
        END IF;
        IF NEW.expires_at <> OLD.expires_at THEN
            RAISE EXCEPTION 'suspend lease expiry is immutable';
        END IF;
        IF OLD.revoked AND NOT NEW.revoked THEN
            RAISE EXCEPTION 'revocation is irreversible';
        END IF;
        IF OLD.state = 'deleted' AND NEW.state <> 'deleted' THEN
            RAISE EXCEPTION 'deleted cell cannot transition';
        END IF;
        IF OLD.state = 'waking' AND NEW.state = 'active' THEN
            IF NEW.generation <> OLD.generation + 1 THEN
                RAISE EXCEPTION 'wake confirmation must increment generation by 1';
            END IF;
        ELSIF NEW.generation <> OLD.generation THEN
            RAISE EXCEPTION 'generation only increments on confirmed wake';
        END IF;
    END IF;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END $$;

CREATE OR REPLACE TRIGGER suspend_enforce_invariants
    BEFORE INSERT OR UPDATE ON suspended_cells
    FOR EACH ROW EXECUTE FUNCTION cells_suspend_enforce_invariants();

CREATE OR REPLACE FUNCTION cells_suspend_immutable_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME = 'suspend_transitions' AND TG_OP = 'UPDATE' THEN
        IF OLD.outcome IN ('confirmed', 'aborted') THEN
            RAISE EXCEPTION 'settled suspend transition is immutable';
        END IF;
        IF OLD.outcome = 'unconfirmed' AND NEW.outcome = 'pending' THEN
            RAISE EXCEPTION 'suspend transition cannot revert to pending';
        END IF;
        IF NEW.request_id <> OLD.request_id
            OR NEW.cell_id <> OLD.cell_id
            OR NEW.action <> OLD.action
            OR NEW.from_generation <> OLD.from_generation
        THEN
            RAISE EXCEPTION 'suspend transition identity is immutable';
        END IF;
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'suspend ledger history is immutable';
END $$;

CREATE OR REPLACE TRIGGER suspend_no_delete
    BEFORE DELETE ON suspended_cells
    FOR EACH ROW EXECUTE FUNCTION cells_suspend_immutable_history();

CREATE OR REPLACE TRIGGER suspend_transition_immutable
    BEFORE UPDATE OR DELETE ON suspend_transitions
    FOR EACH ROW EXECUTE FUNCTION cells_suspend_immutable_history();
