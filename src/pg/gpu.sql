-- Live host GPU / iGPU inventory, 1:1 exclusive device claims, and
-- append-only GPU scheduling audit trail (RC90).

CREATE TABLE IF NOT EXISTS cp_host_gpus (
    host text NOT NULL CHECK (host ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    device_id text NOT NULL CHECK (device_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$'),
    vendor text NOT NULL CHECK (vendor IN ('nvidia', 'intel', 'amd')),
    kind text NOT NULL CHECK (kind IN ('discrete_gpu', 'igpu_render')),
    model text NOT NULL CHECK (char_length(btrim(model)) > 0 AND char_length(model) <= 128),
    vram_mib bigint CHECK (vram_mib IS NULL OR vram_mib BETWEEN 1 AND 4294967295),
    device_paths_json text NOT NULL CHECK (jsonb_typeof(device_paths_json::jsonb) = 'array'),
    exclusive boolean NOT NULL DEFAULT true,
    claimed_by_cell text CHECK (
        claimed_by_cell IS NULL OR claimed_by_cell ~ '^c-[0-9a-f]{32}$'
    ),
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 0 AND 9007199254740991),
    PRIMARY KEY (host, device_id),
    CHECK (kind <> 'discrete_gpu' OR exclusive = true)
);

CREATE TABLE IF NOT EXISTS cp_gpu_audit (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (seq BETWEEN 1 AND 9007199254740991),
    request_id text NOT NULL UNIQUE CHECK (request_id ~ '^[0-9a-f]{32}$'),
    action text NOT NULL CHECK (action IN ('sync', 'claim', 'release')),
    host text CHECK (host IS NULL OR host ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    device_id text CHECK (device_id IS NULL OR device_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,95}$'),
    cell_id text CHECK (cell_id IS NULL OR cell_id ~ '^c-[0-9a-f]{32}$'),
    actor text NOT NULL CHECK (char_length(btrim(actor)) > 0 AND char_length(actor) <= 64),
    detail_json text NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(detail_json::jsonb) = 'object'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS cp_host_gpus_claimed
    ON cp_host_gpus (claimed_by_cell)
    WHERE claimed_by_cell IS NOT NULL;

CREATE INDEX IF NOT EXISTS cp_gpu_audit_cell
    ON cp_gpu_audit (cell_id, seq DESC)
    WHERE cell_id IS NOT NULL;
