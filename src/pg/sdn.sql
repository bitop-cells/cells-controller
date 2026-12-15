-- Durable Software-Defined Network (SDN) registry, collision-free host subnet IPAM,
-- attached Cell members, and append-only audit log (RC95 & RC96).
-- Stores control-plane metadata only: never guest traffic, payloads, or secrets.

CREATE TABLE IF NOT EXISTS cp_sdn_networks (
    id text PRIMARY KEY CHECK (id ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    name text NOT NULL CHECK (char_length(btrim(name)) > 0 AND char_length(name) <= 128),
    owner text NOT NULL CHECK (owner ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    team text CHECK (team IS NULL OR team ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    mode text NOT NULL CHECK (mode IN ('zero_trust_directed', 'private_lan')),
    cidr text NOT NULL CHECK (char_length(cidr) BETWEEN 9 AND 18),
    dns_zone text NOT NULL UNIQUE CHECK (
        char_length(dns_zone) BETWEEN 16 AND 78
        AND dns_zone ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.cells\.internal$'
    ),
    egress_policy_id text CHECK (
        egress_policy_id IS NULL
        OR egress_policy_id ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'
    ),
    vpn_gateway_cell text CHECK (
        vpn_gateway_cell IS NULL
        OR vpn_gateway_cell ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'
    ),
    rules_json text NOT NULL CHECK (jsonb_typeof(rules_json::jsonb) = 'array'),
    enabled boolean NOT NULL DEFAULT true,
    created_at bigint NOT NULL CHECK (created_at BETWEEN 1 AND 9007199254740991),
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 1 AND 9007199254740991)
);

CREATE TABLE IF NOT EXISTS cp_host_subnets (
    host text PRIMARY KEY CHECK (host ~ '^[a-z0-9]([a-z0-9_-]{0,62}[a-z0-9])?$'),
    subnet_slot integer NOT NULL UNIQUE CHECK (subnet_slot BETWEEN 1 AND 4094),
    cidr text NOT NULL UNIQUE CHECK (
        cidr ~ '^10\.(9[6-9]|10[0-9]|11[01])\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.0/24$'
    ),
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 1 AND 9007199254740991)
);

CREATE TABLE IF NOT EXISTS cp_sdn_members (
    sdn_id text NOT NULL REFERENCES cp_sdn_networks(id) ON DELETE CASCADE,
    cell_id text NOT NULL CHECK (cell_id ~ '^c-[a-f0-9]{32}$'),
    member_name text NOT NULL CHECK (member_name ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
    host text NOT NULL REFERENCES cp_host_subnets(host) ON DELETE RESTRICT,
    cell_ip text NOT NULL UNIQUE CHECK (
        cell_ip ~ '^10\.(9[6-9]|10[0-9]|11[01])\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$'
    ),
    isolation text NOT NULL CHECK (isolation IN ('microvm', 'container')),
    updated_at bigint NOT NULL CHECK (updated_at BETWEEN 1 AND 9007199254740991),
    PRIMARY KEY (sdn_id, member_name),
    UNIQUE (sdn_id, cell_id)
);

CREATE TABLE IF NOT EXISTS cp_sdn_audit (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (seq BETWEEN 1 AND 9007199254740991),
    request_id text NOT NULL UNIQUE CHECK (request_id ~ '^[a-f0-9]{32}$'),
    entity_kind text NOT NULL CHECK (entity_kind IN ('sdn_network', 'sdn_member', 'host_subnet')),
    entity_id text NOT NULL CHECK (char_length(entity_id) BETWEEN 1 AND 128),
    action text NOT NULL CHECK (action IN ('upsert', 'delete', 'attach', 'detach', 'allocate')),
    actor text NOT NULL CHECK (char_length(btrim(actor)) > 0 AND char_length(actor) <= 64),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX IF NOT EXISTS cp_sdn_networks_owner_idx
    ON cp_sdn_networks (owner, id);
CREATE INDEX IF NOT EXISTS cp_sdn_members_host_idx
    ON cp_sdn_members (host, cell_ip);
CREATE INDEX IF NOT EXISTS cp_sdn_audit_entity_idx
    ON cp_sdn_audit (entity_kind, entity_id, seq DESC);
