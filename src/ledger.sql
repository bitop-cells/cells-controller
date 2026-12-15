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
-- Only validated HTTPS uploads have a receipt. Legacy rows remain ineligible.
ALTER TABLE operations ADD COLUMN IF NOT EXISTS put_digest bytea;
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
   UPDATE ownership SET released_at=clock_timestamp()
    WHERE cell_id=NEW.cell_id AND host=NEW.host AND released_at IS NULL;
 END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER audit_transition AFTER INSERT OR UPDATE OF state
 ON operations FOR EACH ROW EXECUTE FUNCTION cells_audit();

-- Job identity and owner are independent of any ephemeral allocation.
CREATE TABLE IF NOT EXISTS tasks (
    task_id text PRIMARY KEY,
    owner_id text NOT NULL,
    agent text NOT NULL,
    runner text NOT NULL,
    project text NOT NULL,
    revision text NOT NULL,
    plan_sha256 text NOT NULL,
    resources jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    deadline timestamptz,
    claim_id uuid UNIQUE,
    run_key text UNIQUE,
    delete_key text UNIQUE,
    step text,
    state text NOT NULL DEFAULT 'queued'
        CHECK (state IN ('queued','running','succeeded','failed','cancelled','unconfirmed')),
    cleanup text NOT NULL DEFAULT 'pending'
        CHECK (cleanup IN ('pending','verified','unconfirmed','not_needed')),
    report jsonb,
    had_report boolean NOT NULL DEFAULT false,
    finished_at timestamptz,
    result_hash text
);
-- Only a claim that opted into cooperative cancellation can be interrupted.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cooperative boolean NOT NULL DEFAULT false;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS cancel_requested boolean NOT NULL DEFAULT false;
-- One replaceable sample per active claim. Never copy output into events.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS live_log text
    CHECK (char_length(live_log) <= 1024);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS live_seq bigint;
-- Keep deletion independent of application version, including on rollback.
CREATE OR REPLACE FUNCTION cells_clear_sample() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.live_log := NULL;
    NEW.live_seq := NULL;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER clear_task_sample BEFORE UPDATE OF state ON tasks
    FOR EACH ROW WHEN (NEW.state <> 'running') EXECUTE FUNCTION cells_clear_sample();
CREATE INDEX IF NOT EXISTS tasks_owner_recent ON tasks(owner_id,created_at DESC,task_id DESC);
CREATE INDEX IF NOT EXISTS tasks_agent_recent ON tasks(owner_id,agent,plan_sha256,created_at DESC,task_id DESC);
CREATE INDEX IF NOT EXISTS tasks_worker_active ON tasks(runner,created_at) WHERE state IN ('queued','running');
CREATE UNIQUE INDEX IF NOT EXISTS tasks_one_running ON tasks(runner) WHERE state='running';
CREATE INDEX IF NOT EXISTS tasks_report_retention ON tasks(finished_at) WHERE report IS NOT NULL;
CREATE INDEX IF NOT EXISTS tasks_queue_expiry ON tasks(expires_at) WHERE state='queued';
CREATE INDEX IF NOT EXISTS tasks_run_expiry ON tasks(deadline) WHERE state='running';
CREATE INDEX IF NOT EXISTS tasks_pending_cleanup ON tasks(runner,run_key) WHERE cleanup='unconfirmed';
CREATE TABLE IF NOT EXISTS task_events (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    task_id text NOT NULL REFERENCES tasks(task_id),
    actor text NOT NULL,
    state text NOT NULL,
    step text,
    cleanup text NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE task_events ADD COLUMN IF NOT EXISTS cancel_request boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS task_events_history ON task_events(task_id,seq);
-- The launch network and name are recorded with the intent, before dispatch,
-- and never change. NULL on legacy rows and on other verbs. A clone without
-- explicit flags records 'inherited' because it keeps its snapshot's network.
ALTER TABLE operations ADD COLUMN IF NOT EXISTS network text;
ALTER TABLE operations ADD COLUMN IF NOT EXISTS launch_name text;
CREATE OR REPLACE FUNCTION cells_launch_record() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.network IS DISTINCT FROM OLD.network OR NEW.launch_name IS DISTINCT FROM OLD.launch_name THEN
   RAISE EXCEPTION 'launch record is immutable';
 END IF;
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER launch_record BEFORE UPDATE OF network,launch_name
 ON operations FOR EACH ROW EXECUTE FUNCTION cells_launch_record();
CREATE INDEX IF NOT EXISTS operations_restricted_launch ON operations(cell_id)
 WHERE network IN ('internet','inherited');
-- RC26: a network project launch records 'project'. Its approval is distinct
-- from internet; an inherited clone or an unknown assignment needs both.
CREATE INDEX IF NOT EXISTS operations_project_launch ON operations(cell_id)
 WHERE network IN ('project','inherited');
-- Managed VM grouping only: a name for a set of one dedicated runner's own
-- confirmed sandboxes, namespaced by that runner and its explicit compute
-- owner. Retain revisions across deletion and recreation. Each
-- change is audited by one ordinary operations row (project-set/delete).
CREATE TABLE IF NOT EXISTS projects (
 actor text NOT NULL, owner text NOT NULL, name text NOT NULL,
 revision bigint NOT NULL CHECK (revision >= 1),
 retired_at timestamptz,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (actor, owner, name)
);
-- A Cell belongs to at most one project. Reads drop a member whose Cell is
-- no longer the runner's assigned confirmed sandbox.
CREATE TABLE IF NOT EXISTS project_members (
 actor text NOT NULL, owner text NOT NULL, project text NOT NULL,
 member text NOT NULL, cell_id text NOT NULL UNIQUE,
 PRIMARY KEY (actor, owner, project, member),
 FOREIGN KEY (actor, owner, project) REFERENCES projects(actor, owner, name)
);

-- Keep project details off fleet activity while retaining a revision receipt.
CREATE TABLE IF NOT EXISTS project_changes (
 request_id text PRIMARY KEY REFERENCES operations(request_id),
 actor text NOT NULL, owner text NOT NULL, name text NOT NULL,
 revision bigint NOT NULL CHECK (revision >= 1),
 FOREIGN KEY (actor, owner, name) REFERENCES projects(actor, owner, name),
 UNIQUE(actor, owner, name, revision)
);
CREATE INDEX IF NOT EXISTS active_projects ON projects(actor,owner,name) WHERE retired_at IS NULL;

-- A pending or ambiguous open holds its project until a confirmed close
-- or bounded expiry. Never persist guest bytes or display rules in activity.
CREATE TABLE IF NOT EXISTS project_connections (
 request_id text PRIMARY KEY REFERENCES operations(request_id),
 actor text NOT NULL, owner text NOT NULL, name text NOT NULL,
 revision bigint NOT NULL CHECK (revision >= 1),
 host text NOT NULL, policy jsonb NOT NULL,
 expires_at timestamptz NOT NULL,
 closed_by text UNIQUE REFERENCES operations(request_id),
 FOREIGN KEY (actor, owner, name) REFERENCES projects(actor, owner, name)
);
CREATE INDEX IF NOT EXISTS project_connections_pending
 ON project_connections(actor,owner,name,expires_at) WHERE closed_by IS NULL;
-- Isolated relay pilot: a split grant names every participating host here,
-- sorted, and leaves host empty so a same-host reader fails closed. NULL on
-- same-host rows. A split grant closes only when every named host confirms.
ALTER TABLE project_connections ADD COLUMN IF NOT EXISTS hosts text[];
