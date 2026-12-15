//! Durable Software-Defined Network (SDN) registry, host subnet IPAM,
//! member endpoint attachment, and internal DNS snapshot builder (RC95 & RC96).
//!
//! All mutations serialize under PostgreSQL transaction advisory lock `438496305003`
//! and append idempotency-checked audit records to `cp_sdn_audit`.

use super::{Writer, tasks::Error};
use cells_core::{
    Isolation,
    sdn::{
        DEFAULT_DNS_TTL_SECS, DnsZoneSnapshot, HostSubnet, MAX, SdnIsolationMode,
        SdnMemberEndpoint, SdnNetwork, SdnRule, allocate_cell_ip, allocate_host_subnet,
        build_dns_zone_snapshot, render_sdn_nftables, slot_to_subnet, valid_cell_id,
        valid_member_name, valid_sdn_id, valid_text, wg_allowed_ips_for_host,
    },
};
use postgres::{IsolationLevel, Row, Transaction};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Error>;

pub(crate) const ADVISORY_LOCK_KEY: i64 = 438_496_305_003;
pub const MEMBER_SDN_QUOTA: usize = 5;

const SDN_COLUMNS: &str = "
    id, name, owner, team, mode, cidr, dns_zone, egress_policy_id,
    vpn_gateway_cell, rules_json, enabled, created_at, updated_at
";

const MEMBER_COLUMNS: &str = "
    sdn_id, cell_id, member_name, host, cell_ip, isolation, updated_at
";

const SUBNET_COLUMNS: &str = "host, subnet_slot, cidr, updated_at";

/// Full SDN view including attached member endpoints and timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdnDetail {
    #[serde(flatten)]
    pub network: SdnNetwork,
    pub members: Vec<SdnMemberEndpoint>,
    pub created_at: u64,
    pub updated_at: u64,
}

/// Host subnet allocation enriched with WireGuard `AllowedIPs` routing entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSubnetAllocation {
    pub host: String,
    pub subnet_slot: u16,
    pub cidr: String,
    pub gateway_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wg_overlay_ip: Option<String>,
    pub wg_allowed_ips: Vec<String>,
    pub updated_at: u64,
}

/// Request payload to attach or update (restart/migrate) an SDN member endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachSdnMember {
    pub cell_id: String,
    pub member_name: String,
    pub host: String,
    pub isolation: Isolation,
}

impl AttachSdnMember {
    pub fn valid(&self) -> bool {
        valid_cell_id(&self.cell_id)
            && valid_member_name(&self.member_name)
            && valid_sdn_id(&self.host)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > 4096 {
            return None;
        }
        if *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
            return None;
        }
        let parsed: Self = serde_json::from_slice(bytes).ok()?;
        let wire: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let canonical = serde_json::to_value(&parsed).ok()?;
        let (Some(wire_map), Some(canon_map)) = (wire.as_object(), canonical.as_object()) else {
            return None;
        };
        let exact = wire_map
            .iter()
            .all(|(k, v)| canon_map.get(k).is_some_and(|cv| cv == v));
        (exact && parsed.valid()).then_some(parsed)
    }
}

/// Live DNS zone and per-host nftables preview for an SDN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdnDnsInspection {
    pub sdn_id: String,
    pub dns_zone: String,
    pub mode: SdnIsolationMode,
    pub snapshot: DnsZoneSnapshot,
    pub nftables_previews: BTreeMap<String, String>,
}

fn valid_actor(actor: &str) -> bool {
    valid_text(actor, 64)
}

pub(crate) fn valid_request_id(request_id: &str) -> bool {
    request_id.len() == 32
        && request_id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Pure tenant ownership check used before any scoped read or mutation.
pub(crate) fn check_owner_scope(owner_scope: Option<&str>, resource_owner: &str) -> Result<()> {
    match owner_scope {
        None => Ok(()),
        Some(scope) if !valid_sdn_id(scope) => Err(Error::Invalid),
        Some(scope) if scope == resource_owner => Ok(()),
        Some(_) => Err(Error::Denied),
    }
}

/// Pure per-member SDN creation quota enforcement (`MEMBER_SDN_QUOTA` max SDNs per member).
pub(crate) fn check_member_sdn_quota(
    owner_scope: Option<&str>,
    updating_existing: bool,
    current_owned_count: usize,
) -> Result<()> {
    if owner_scope.is_some() && !updating_existing && current_owned_count >= MEMBER_SDN_QUOTA {
        return Err(Error::Full);
    }
    Ok(())
}

/// Pure deterministic Cell IP selection for attach / same-host restart / cross-host migration.
///
/// - Same `(host, cell_id)`: idempotent reuse of existing `cell_ip`.
/// - New member, cross-host migration, or same-host restart with a new `cell_id`:
///   allocates the next free `.2..=.254` IP in `subnet_slot` (falling back to reusing
///   the previous IP on the same host only if all other 252 host IPs are occupied).
pub(crate) fn plan_member_ip(
    subnet_slot: u16,
    existing: Option<(&str, &str, Ipv4Addr)>,
    new_cell_id: &str,
    new_host: &str,
    used_ips_on_host: &BTreeSet<Ipv4Addr>,
) -> Result<Ipv4Addr> {
    if let Some((old_host, old_cell_id, old_ip)) = existing
        && old_host == new_host
        && old_cell_id == new_cell_id
    {
        return Ok(old_ip);
    }
    if let Some(fresh) = allocate_cell_ip(subnet_slot, used_ips_on_host) {
        return Ok(fresh);
    }
    if let Some((old_host, _, old_ip)) = existing
        && old_host == new_host
    {
        return Ok(old_ip);
    }
    Err(Error::Full)
}

fn now() -> Result<u64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    if (1..=MAX).contains(&secs) {
        Ok(secs)
    } else {
        Err(Error::Unavailable)
    }
}

fn timestamp_col(row: &Row, col: &str) -> Result<u64> {
    let raw: i64 = row.try_get(col)?;
    u64::try_from(raw)
        .ok()
        .filter(|&v| (1..=MAX).contains(&v))
        .ok_or(Error::Unavailable)
}

fn isolation_str(iso: Isolation) -> &'static str {
    match iso {
        Isolation::Microvm => "microvm",
        Isolation::Container => "container",
    }
}

fn parse_isolation(raw: &str) -> Option<Isolation> {
    match raw {
        "microvm" => Some(Isolation::Microvm),
        "container" => Some(Isolation::Container),
        _ => None,
    }
}

fn decode_sdn_row(row: &Row) -> Result<(SdnNetwork, u64, u64)> {
    let mode_raw: String = row.try_get("mode")?;
    let mode = SdnIsolationMode::parse(&mode_raw).ok_or(Error::Unavailable)?;
    let rules_raw: String = row.try_get("rules_json")?;
    let rules: Vec<SdnRule> = serde_json::from_str(&rules_raw).map_err(|_| Error::Unavailable)?;
    let network = SdnNetwork {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        owner: row.try_get("owner")?,
        team: row.try_get("team")?,
        mode,
        cidr_base: row.try_get("cidr")?,
        dns_zone: row.try_get("dns_zone")?,
        egress_policy_id: row.try_get("egress_policy_id")?,
        vpn_gateway_cell: row.try_get("vpn_gateway_cell")?,
        rules,
        enabled: row.try_get("enabled")?,
    };
    if !network.valid() {
        return Err(Error::Unavailable);
    }
    let created_at = timestamp_col(row, "created_at")?;
    let updated_at = timestamp_col(row, "updated_at")?;
    Ok((network, created_at, updated_at))
}

fn decode_member_row(row: &Row) -> Result<SdnMemberEndpoint> {
    let iso_raw: String = row.try_get("isolation")?;
    let isolation = parse_isolation(&iso_raw).ok_or(Error::Unavailable)?;
    let member = SdnMemberEndpoint {
        sdn_id: row.try_get("sdn_id")?,
        cell_id: row.try_get("cell_id")?,
        member_name: row.try_get("member_name")?,
        host: row.try_get("host")?,
        cell_ip: row.try_get("cell_ip")?,
        isolation,
        interface_name: None,
    };
    if !member.valid() {
        return Err(Error::Unavailable);
    }
    Ok(member)
}

fn decode_host_subnet_row(row: &Row) -> Result<(HostSubnet, u64)> {
    let host: String = row.try_get("host")?;
    let slot_raw: i32 = row.try_get("subnet_slot")?;
    let subnet_slot = u16::try_from(slot_raw).map_err(|_| Error::Unavailable)?;
    let cidr: String = row.try_get("cidr")?;
    let updated_at = timestamp_col(row, "updated_at")?;
    let (_, _, gw) = slot_to_subnet(subnet_slot).ok_or(Error::Unavailable)?;
    let subnet = HostSubnet {
        host,
        subnet_slot,
        cidr,
        gateway_ip: gw.to_string(),
    };
    if !subnet.valid() {
        return Err(Error::Unavailable);
    }
    Ok((subnet, updated_at))
}

fn record_audit(
    tx: &mut Transaction<'_>,
    request_id: &str,
    entity_kind: &str,
    entity_id: &str,
    action: &str,
    actor: &str,
) -> Result<()> {
    let inserted = tx.execute(
        "INSERT INTO cp_sdn_audit (request_id, entity_kind, entity_id, action, actor)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (request_id) DO NOTHING",
        &[&request_id, &entity_kind, &entity_id, &action, &actor],
    )?;
    if inserted != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn ensure_host_subnet_tx(tx: &mut Transaction<'_>, host: &str, ts: u64) -> Result<HostSubnet> {
    if !valid_sdn_id(host) {
        return Err(Error::Invalid);
    }
    if let Some(row) = tx.query_opt(
        &format!("SELECT {SUBNET_COLUMNS} FROM cp_host_subnets WHERE host = $1"),
        &[&host],
    )? {
        let (subnet, _) = decode_host_subnet_row(&row)?;
        return Ok(subnet);
    }

    let mut used_slots = BTreeSet::new();
    for row in tx.query("SELECT subnet_slot FROM cp_host_subnets", &[])? {
        let raw: i32 = row.try_get(0)?;
        let slot = u16::try_from(raw).map_err(|_| Error::Unavailable)?;
        used_slots.insert(slot);
    }
    let allocated = allocate_host_subnet(host, &used_slots).ok_or(Error::Full)?;
    let row = tx.query_one(
        &format!(
            "INSERT INTO cp_host_subnets (host, subnet_slot, cidr, updated_at)
             VALUES ($1, $2, $3, $4)
             RETURNING {SUBNET_COLUMNS}"
        ),
        &[
            &allocated.host,
            &i32::from(allocated.subnet_slot),
            &allocated.cidr,
            &(ts as i64),
        ],
    )?;
    let (saved, _) = decode_host_subnet_row(&row)?;
    Ok(saved)
}

fn load_sdn_members_tx(tx: &mut Transaction<'_>, sdn_id: &str) -> Result<Vec<SdnMemberEndpoint>> {
    let mut members = Vec::new();
    for row in tx.query(
        &format!(
            "SELECT {MEMBER_COLUMNS} FROM cp_sdn_members
             WHERE sdn_id = $1 ORDER BY member_name ASC"
        ),
        &[&sdn_id],
    )? {
        members.push(decode_member_row(&row)?);
    }
    Ok(members)
}

impl Writer {
    /// Creates or updates an SDN network under advisory lock `438496305003`.
    /// Enforces `owner_scope`, per-member SDN quota (`MEMBER_SDN_QUOTA`), `dns_zone`
    /// uniqueness, and `request_id` audit uniqueness.
    pub fn upsert_sdn(
        &self,
        actor: &str,
        owner_scope: Option<&str>,
        request_id: &str,
        sdn: &SdnNetwork,
    ) -> Result<SdnDetail> {
        if !valid_actor(actor) || !valid_request_id(request_id) || !sdn.valid() {
            return Err(Error::Invalid);
        }
        check_owner_scope(owner_scope, &sdn.owner)?;
        let rules_json = serde_json::to_string(&sdn.rules).map_err(|_| Error::Invalid)?;
        let ts = now()?;

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        // Prevent overwriting another tenant's SDN and enforce per-member quota on create.
        let existing_owner: Option<String> = tx
            .query_opt(
                "SELECT owner FROM cp_sdn_networks WHERE id = $1",
                &[&sdn.id],
            )?
            .map(|r| r.try_get(0))
            .transpose()?;
        if let Some(ref existing) = existing_owner {
            check_owner_scope(owner_scope, existing)?;
        }
        if let Some(scope) = owner_scope {
            let owned_count: i64 = tx
                .query_one(
                    "SELECT count(*) FROM cp_sdn_networks WHERE owner = $1",
                    &[&scope],
                )?
                .try_get(0)?;
            let count = usize::try_from(owned_count).map_err(|_| Error::Unavailable)?;
            check_member_sdn_quota(owner_scope, existing_owner.is_some(), count)?;
        }

        // Prevent dns_zone hijacking across distinct SDN IDs.
        let zone_conflict = tx.query_opt(
            "SELECT id FROM cp_sdn_networks WHERE dns_zone = $1 AND id <> $2",
            &[&sdn.dns_zone, &sdn.id],
        )?;
        if zone_conflict.is_some() {
            return Err(Error::Conflict);
        }

        record_audit(&mut tx, request_id, "sdn_network", &sdn.id, "upsert", actor)?;

        let row = tx.query_one(
            &format!(
                "INSERT INTO cp_sdn_networks
                 (id, name, owner, team, mode, cidr, dns_zone, egress_policy_id,
                  vpn_gateway_cell, rules_json, enabled, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)
                 ON CONFLICT (id) DO UPDATE SET
                    name = EXCLUDED.name,
                    owner = EXCLUDED.owner,
                    team = EXCLUDED.team,
                    mode = EXCLUDED.mode,
                    cidr = EXCLUDED.cidr,
                    dns_zone = EXCLUDED.dns_zone,
                    egress_policy_id = EXCLUDED.egress_policy_id,
                    vpn_gateway_cell = EXCLUDED.vpn_gateway_cell,
                    rules_json = EXCLUDED.rules_json,
                    enabled = EXCLUDED.enabled,
                    updated_at = EXCLUDED.updated_at
                 RETURNING {SDN_COLUMNS}"
            ),
            &[
                &sdn.id,
                &sdn.name,
                &sdn.owner,
                &sdn.team,
                &sdn.mode.as_str(),
                &sdn.cidr_base,
                &sdn.dns_zone,
                &sdn.egress_policy_id,
                &sdn.vpn_gateway_cell,
                &rules_json,
                &sdn.enabled,
                &(ts as i64),
            ],
        )?;
        let (network, created_at, updated_at) = decode_sdn_row(&row)?;
        let members = load_sdn_members_tx(&mut tx, &network.id)?;
        tx.commit()?;
        Ok(SdnDetail {
            network,
            members,
            created_at,
            updated_at,
        })
    }

    /// Reads one SDN with its attached members, enforcing `owner_scope`.
    pub fn get_sdn(&self, id: &str, owner_scope: Option<&str>) -> Result<SdnDetail> {
        if !valid_sdn_id(id) || owner_scope.is_some_and(|s| !valid_sdn_id(s)) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let Some(row) = tx.query_opt(
                &format!("SELECT {SDN_COLUMNS} FROM cp_sdn_networks WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let (network, created_at, updated_at) = decode_sdn_row(&row)?;
            check_owner_scope(owner_scope, &network.owner)?;
            let members = load_sdn_members_tx(tx, &network.id)?;
            Ok(SdnDetail {
                network,
                members,
                created_at,
                updated_at,
            })
        })
    }

    /// Lists all SDNs (admin `None`) or SDNs scoped to `owner` (member `Some(actor)`).
    pub fn list_sdns(&self, owner_scope: Option<&str>) -> Result<Vec<SdnDetail>> {
        if owner_scope.is_some_and(|s| !valid_sdn_id(s)) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let rows = match owner_scope {
                Some(owner) => tx.query(
                    &format!(
                        "SELECT {SDN_COLUMNS} FROM cp_sdn_networks
                         WHERE owner = $1 ORDER BY id ASC"
                    ),
                    &[&owner],
                )?,
                None => tx.query(
                    &format!("SELECT {SDN_COLUMNS} FROM cp_sdn_networks ORDER BY id ASC"),
                    &[],
                )?,
            };
            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                let (network, created_at, updated_at) = decode_sdn_row(row)?;
                let members = load_sdn_members_tx(tx, &network.id)?;
                out.push(SdnDetail {
                    network,
                    members,
                    created_at,
                    updated_at,
                });
            }
            Ok(out)
        })
    }

    /// Deletes an SDN (cascading attached members) under advisory lock `438496305003`.
    pub fn delete_sdn(
        &self,
        actor: &str,
        owner_scope: Option<&str>,
        request_id: &str,
        id: &str,
    ) -> Result<bool> {
        if !valid_actor(actor)
            || !valid_request_id(request_id)
            || !valid_sdn_id(id)
            || owner_scope.is_some_and(|s| !valid_sdn_id(s))
        {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let Some(row) = tx.query_opt("SELECT owner FROM cp_sdn_networks WHERE id = $1", &[&id])?
        else {
            return Ok(false);
        };
        let existing_owner: String = row.try_get(0)?;
        check_owner_scope(owner_scope, &existing_owner)?;

        record_audit(&mut tx, request_id, "sdn_network", id, "delete", actor)?;
        let deleted = tx.execute("DELETE FROM cp_sdn_networks WHERE id = $1", &[&id])?;
        tx.commit()?;
        Ok(deleted == 1)
    }

    /// Allocates or retrieves the deterministic collision-free `10.96.<slot>.0/24` subnet for `host`.
    pub fn ensure_host_subnet(&self, host: &str) -> Result<HostSubnet> {
        if !valid_sdn_id(host) {
            return Err(Error::Invalid);
        }
        let ts = now()?;
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        let subnet = ensure_host_subnet_tx(&mut tx, host, ts)?;
        tx.commit()?;
        Ok(subnet)
    }

    /// Lists all allocated host subnets combined with WireGuard `AllowedIPs` (if `cp_wg_peers` exists).
    pub fn list_host_subnets(&self) -> Result<Vec<HostSubnetAllocation>> {
        self.1.snapshot(|tx| {
            let has_wg_table: bool = tx
                .query_one("SELECT to_regclass('cp_wg_peers') IS NOT NULL", &[])?
                .try_get(0)?;
            let mut wg_ips: BTreeMap<String, String> = BTreeMap::new();
            if has_wg_table {
                for row in tx.query("SELECT host, mesh_ip FROM cp_wg_peers", &[])? {
                    let h: String = row.try_get("host")?;
                    let ip: String = row.try_get("mesh_ip")?;
                    wg_ips.insert(h, ip);
                }
            }

            let mut out = Vec::new();
            for row in tx.query(
                &format!("SELECT {SUBNET_COLUMNS} FROM cp_host_subnets ORDER BY subnet_slot ASC"),
                &[],
            )? {
                let (subnet, updated_at) = decode_host_subnet_row(&row)?;
                let wg_overlay_ip = wg_ips.get(&subnet.host).cloned();
                let wg_allowed_ips = wg_overlay_ip
                    .as_deref()
                    .and_then(|ip| wg_allowed_ips_for_host(ip, &subnet))
                    .unwrap_or_else(|| vec![subnet.cidr.clone()]);
                out.push(HostSubnetAllocation {
                    host: subnet.host,
                    subnet_slot: subnet.subnet_slot,
                    cidr: subnet.cidr,
                    gateway_ip: subnet.gateway_ip,
                    wg_overlay_ip,
                    wg_allowed_ips,
                    updated_at,
                });
            }
            Ok(out)
        })
    }

    /// Attaches a member Cell to an SDN, allocating a free `.2..=.254` IP in the target host's
    /// subnet and cleanly updating the member's IP on Cell restart or cross-host migration.
    pub fn attach_sdn_member(
        &self,
        actor: &str,
        owner_scope: Option<&str>,
        request_id: &str,
        sdn_id: &str,
        req: &AttachSdnMember,
    ) -> Result<SdnMemberEndpoint> {
        if !valid_actor(actor)
            || !valid_request_id(request_id)
            || !valid_sdn_id(sdn_id)
            || !req.valid()
            || owner_scope.is_some_and(|s| !valid_sdn_id(s))
        {
            return Err(Error::Invalid);
        }
        let ts = now()?;
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let Some(sdn_row) = tx.query_opt(
            "SELECT owner FROM cp_sdn_networks WHERE id = $1",
            &[&sdn_id],
        )?
        else {
            return Err(Error::Unknown);
        };
        let sdn_owner: String = sdn_row.try_get(0)?;
        check_owner_scope(owner_scope, &sdn_owner)?;

        // Reject binding the same cell_id under a different member_name in the same SDN.
        let dup_cell = tx.query_opt(
            "SELECT member_name FROM cp_sdn_members
             WHERE sdn_id = $1 AND cell_id = $2 AND member_name <> $3",
            &[&sdn_id, &req.cell_id, &req.member_name],
        )?;
        if dup_cell.is_some() {
            return Err(Error::Conflict);
        }

        let host_subnet = ensure_host_subnet_tx(&mut tx, &req.host, ts)?;

        let existing = tx
            .query_opt(
                "SELECT host, cell_id, cell_ip FROM cp_sdn_members
                 WHERE sdn_id = $1 AND member_name = $2",
                &[&sdn_id, &req.member_name],
            )?
            .map(|r| -> Result<(String, String, Ipv4Addr)> {
                let h: String = r.try_get("host")?;
                let c: String = r.try_get("cell_id")?;
                let ip_s: String = r.try_get("cell_ip")?;
                let ip: Ipv4Addr = ip_s.parse().map_err(|_| Error::Unavailable)?;
                Ok((h, c, ip))
            })
            .transpose()?;

        let mut used_ips = BTreeSet::new();
        for row in tx.query(
            "SELECT cell_ip FROM cp_sdn_members WHERE host = $1",
            &[&req.host],
        )? {
            let ip_s: String = row.try_get(0)?;
            if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                used_ips.insert(ip);
            }
        }

        let chosen_ip = plan_member_ip(
            host_subnet.subnet_slot,
            existing
                .as_ref()
                .map(|(h, c, ip)| (h.as_str(), c.as_str(), *ip)),
            &req.cell_id,
            &req.host,
            &used_ips,
        )?;
        let cell_ip_str = chosen_ip.to_string();
        let entity_id = format!("{sdn_id}:{}", req.member_name);
        record_audit(
            &mut tx,
            request_id,
            "sdn_member",
            &entity_id,
            "attach",
            actor,
        )?;

        let row = tx.query_one(
            &format!(
                "INSERT INTO cp_sdn_members
                 (sdn_id, cell_id, member_name, host, cell_ip, isolation, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 ON CONFLICT (sdn_id, member_name) DO UPDATE SET
                    cell_id = EXCLUDED.cell_id,
                    host = EXCLUDED.host,
                    cell_ip = EXCLUDED.cell_ip,
                    isolation = EXCLUDED.isolation,
                    updated_at = EXCLUDED.updated_at
                 RETURNING {MEMBER_COLUMNS}"
            ),
            &[
                &sdn_id,
                &req.cell_id,
                &req.member_name,
                &req.host,
                &cell_ip_str,
                &isolation_str(req.isolation),
                &(ts as i64),
            ],
        )?;
        let saved = decode_member_row(&row)?;
        tx.commit()?;
        Ok(saved)
    }

    /// Detaches a member from an SDN under advisory lock `438496305003`.
    pub fn detach_sdn_member(
        &self,
        actor: &str,
        owner_scope: Option<&str>,
        request_id: &str,
        sdn_id: &str,
        member_name: &str,
    ) -> Result<bool> {
        if !valid_actor(actor)
            || !valid_request_id(request_id)
            || !valid_sdn_id(sdn_id)
            || !valid_member_name(member_name)
            || owner_scope.is_some_and(|s| !valid_sdn_id(s))
        {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let Some(sdn_row) = tx.query_opt(
            "SELECT owner FROM cp_sdn_networks WHERE id = $1",
            &[&sdn_id],
        )?
        else {
            return Err(Error::Unknown);
        };
        let sdn_owner: String = sdn_row.try_get(0)?;
        check_owner_scope(owner_scope, &sdn_owner)?;

        let exists = tx.query_opt(
            "SELECT 1 FROM cp_sdn_members WHERE sdn_id = $1 AND member_name = $2",
            &[&sdn_id, &member_name],
        )?;
        if exists.is_none() {
            return Ok(false);
        }

        let entity_id = format!("{sdn_id}:{member_name}");
        record_audit(
            &mut tx,
            request_id,
            "sdn_member",
            &entity_id,
            "detach",
            actor,
        )?;
        let deleted = tx.execute(
            "DELETE FROM cp_sdn_members WHERE sdn_id = $1 AND member_name = $2",
            &[&sdn_id, &member_name],
        )?;
        tx.commit()?;
        Ok(deleted == 1)
    }

    /// Builds a consistent internal `*.cells.internal` DNS snapshot for either the entire fleet
    /// (`None`) or a specific worker host (`Some(host)` — including all cross-host peers for every
    /// SDN present on `host`).
    pub fn build_dns_snapshot(&self, host_filter: Option<&str>) -> Result<DnsZoneSnapshot> {
        if host_filter.is_some_and(|h| !valid_sdn_id(h)) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let mut all_networks = Vec::new();
            let mut max_ts: u64 = 1;
            for row in tx.query(
                &format!("SELECT {SDN_COLUMNS} FROM cp_sdn_networks ORDER BY id ASC"),
                &[],
            )? {
                let (net, _, updated_at) = decode_sdn_row(&row)?;
                max_ts = max_ts.max(updated_at);
                all_networks.push(net);
            }
            let mut all_members = Vec::new();
            for row in tx.query(
                &format!(
                    "SELECT {MEMBER_COLUMNS} FROM cp_sdn_members
                     ORDER BY sdn_id ASC, member_name ASC"
                ),
                &[],
            )? {
                let updated_at = timestamp_col(&row, "updated_at")?;
                max_ts = max_ts.max(updated_at);
                all_members.push(decode_member_row(&row)?);
            }

            let (networks, members) = match host_filter {
                None => (all_networks, all_members),
                Some(host) => {
                    let active_sdns: BTreeSet<String> = all_members
                        .iter()
                        .filter(|m| m.host == host)
                        .map(|m| m.sdn_id.clone())
                        .collect();
                    let filtered_nets: Vec<SdnNetwork> = all_networks
                        .into_iter()
                        .filter(|n| active_sdns.contains(&n.id))
                        .collect();
                    let filtered_members: Vec<SdnMemberEndpoint> = all_members
                        .into_iter()
                        .filter(|m| active_sdns.contains(&m.sdn_id))
                        .collect();
                    (filtered_nets, filtered_members)
                }
            };

            let mut snap =
                build_dns_zone_snapshot(max_ts, DEFAULT_DNS_TTL_SECS, &networks, &members)
                    .map_err(|_| Error::Unavailable)?;
            if let Some(host) = host_filter {
                let local_ips: BTreeSet<String> = members
                    .iter()
                    .filter(|m| m.host == host)
                    .map(|m| m.cell_ip.clone())
                    .collect();
                snap.callers.retain(|c| local_ips.contains(&c.cell_ip));
            }
            Ok(snap)
        })
    }

    /// Inspects one SDN's live `*.cells.internal` DNS zone and per-host nftables preview,
    /// strictly enforcing `owner_scope`.
    pub fn inspect_sdn_dns(&self, id: &str, owner_scope: Option<&str>) -> Result<SdnDnsInspection> {
        if !valid_sdn_id(id) || owner_scope.is_some_and(|s| !valid_sdn_id(s)) {
            return Err(Error::Invalid);
        }
        self.1.snapshot(|tx| {
            let Some(row) = tx.query_opt(
                &format!("SELECT {SDN_COLUMNS} FROM cp_sdn_networks WHERE id = $1"),
                &[&id],
            )?
            else {
                return Err(Error::Unknown);
            };
            let (network, _, updated_at) = decode_sdn_row(&row)?;
            check_owner_scope(owner_scope, &network.owner)?;
            let members = load_sdn_members_tx(tx, &network.id)?;

            let snapshot = build_dns_zone_snapshot(
                updated_at,
                DEFAULT_DNS_TTL_SECS,
                std::slice::from_ref(&network),
                &members,
            )
            .map_err(|_| Error::Unavailable)?;

            let mut hosts: BTreeSet<String> = members.iter().map(|m| m.host.clone()).collect();
            let mut nftables_previews = BTreeMap::new();
            if hosts.is_empty() {
                if let Some(preview_subnet) = allocate_host_subnet("preview", &BTreeSet::new()) {
                    let nft = render_sdn_nftables(
                        &preview_subnet,
                        std::slice::from_ref(&network),
                        &members,
                    )
                    .map_err(|_| Error::Unavailable)?;
                    nftables_previews.insert("preview".to_owned(), nft);
                }
            } else {
                for host in std::mem::take(&mut hosts) {
                    if let Some(srow) = tx.query_opt(
                        &format!("SELECT {SUBNET_COLUMNS} FROM cp_host_subnets WHERE host = $1"),
                        &[&host],
                    )? {
                        let (subnet, _) = decode_host_subnet_row(&srow)?;
                        let nft =
                            render_sdn_nftables(&subnet, std::slice::from_ref(&network), &members)
                                .map_err(|_| Error::Unavailable)?;
                        nftables_previews.insert(host, nft);
                    }
                }
            }

            Ok(SdnDnsInspection {
                sdn_id: network.id,
                dns_zone: network.dns_zone,
                mode: network.mode,
                snapshot,
                nftables_previews,
            })
        })
    }
}

#[cfg(test)]
pub(super) fn test_sdn(writer: &Writer) {
    use cells_core::sdn::{DnsResolution, resolve_scoped_query};

    let req = |n: u8| format!("{n:032x}");
    let cid = |n: u8| format!("c-{n:032x}");

    // 1. Deterministic host subnet allocation.
    let s1 = writer.ensure_host_subnet("coder-01").unwrap();
    let s2 = writer.ensure_host_subnet("coder-02").unwrap();
    assert_eq!(s1.subnet_slot, 1);
    assert_eq!(s1.cidr, "10.96.1.0/24");
    assert_eq!(s2.subnet_slot, 2);
    assert_eq!(s2.cidr, "10.96.2.0/24");
    assert_eq!(writer.ensure_host_subnet("coder-01").unwrap(), s1);

    // 2. SDN creation, cross-tenant scoping, and per-member quota cap (5).
    let alice_sdn = SdnNetwork {
        id: "sdn-alice-1".into(),
        name: "Alice Primary".into(),
        owner: "alice".into(),
        team: Some("team-alpha".into()),
        mode: SdnIsolationMode::ZeroTrustDirected,
        cidr_base: "10.96.1.0/24".into(),
        dns_zone: "alice1.cells.internal".into(),
        egress_policy_id: None,
        vpn_gateway_cell: None,
        rules: vec![SdnRule {
            from_member: "web".into(),
            to_member: "api".into(),
            protocol: "tcp".into(),
            port_start: 8080,
            port_end: 8080,
        }],
        enabled: true,
    };
    let saved = writer
        .upsert_sdn("alice", Some("alice"), &req(1), &alice_sdn)
        .unwrap();
    assert_eq!(saved.network, alice_sdn);

    // Replay with same request_id is rejected as Conflict.
    assert!(matches!(
        writer.upsert_sdn("alice", Some("alice"), &req(1), &alice_sdn),
        Err(Error::Conflict)
    ));

    // Bob cannot read or delete Alice's SDN.
    assert!(matches!(
        writer.get_sdn("sdn-alice-1", Some("bob")),
        Err(Error::Denied)
    ));
    assert!(matches!(
        writer.delete_sdn("bob", Some("bob"), &req(2), "sdn-alice-1"),
        Err(Error::Denied)
    ));

    // Create 4 more SDNs for Alice to hit quota = 5, then verify 6th fails with Full.
    for i in 2..=5u8 {
        let extra = SdnNetwork {
            id: format!("sdn-alice-{i}"),
            name: format!("Alice {i}"),
            owner: "alice".into(),
            team: None,
            mode: SdnIsolationMode::PrivateLan,
            cidr_base: format!("10.96.{i}.0/24"),
            dns_zone: format!("alice{i}.cells.internal"),
            egress_policy_id: None,
            vpn_gateway_cell: None,
            rules: vec![],
            enabled: true,
        };
        writer
            .upsert_sdn("alice", Some("alice"), &req(10 + i), &extra)
            .unwrap();
    }
    let sixth = SdnNetwork {
        id: "sdn-alice-6".into(),
        name: "Alice 6".into(),
        owner: "alice".into(),
        team: None,
        mode: SdnIsolationMode::PrivateLan,
        cidr_base: "10.96.6.0/24".into(),
        dns_zone: "alice6.cells.internal".into(),
        egress_policy_id: None,
        vpn_gateway_cell: None,
        rules: vec![],
        enabled: true,
    };
    assert!(matches!(
        writer.upsert_sdn("alice", Some("alice"), &req(16), &sixth),
        Err(Error::Full)
    ));

    // 3. Attach members, verify DNS snapshot scoping & restart/migration IP update.
    let web = writer
        .attach_sdn_member(
            "alice",
            Some("alice"),
            &req(20),
            "sdn-alice-1",
            &AttachSdnMember {
                cell_id: cid(1),
                member_name: "web".into(),
                host: "coder-01".into(),
                isolation: Isolation::Microvm,
            },
        )
        .unwrap();
    assert_eq!(web.cell_ip, "10.96.1.2");

    let api_v1 = writer
        .attach_sdn_member(
            "alice",
            Some("alice"),
            &req(21),
            "sdn-alice-1",
            &AttachSdnMember {
                cell_id: cid(2),
                member_name: "api".into(),
                host: "coder-01".into(),
                isolation: Isolation::Container,
            },
        )
        .unwrap();
    assert_eq!(api_v1.cell_ip, "10.96.1.3");

    let snap1 = writer.build_dns_snapshot(Some("coder-01")).unwrap();
    assert_eq!(
        resolve_scoped_query(
            Ipv4Addr::new(10, 96, 1, 2),
            "sdn-alice-1",
            "api.alice1.cells.internal",
            &snap1
        ),
        DnsResolution::Resolved {
            fqdn: "api.alice1.cells.internal".into(),
            ips: vec![Ipv4Addr::new(10, 96, 1, 3)],
            ttl_secs: DEFAULT_DNS_TTL_SECS,
        }
    );

    // Migrate `api` to coder-02 on restart -> IP updates to 10.96.2.2 immediately.
    let api_v2 = writer
        .attach_sdn_member(
            "alice",
            Some("alice"),
            &req(22),
            "sdn-alice-1",
            &AttachSdnMember {
                cell_id: cid(3),
                member_name: "api".into(),
                host: "coder-02".into(),
                isolation: Isolation::Container,
            },
        )
        .unwrap();
    assert_eq!(api_v2.cell_ip, "10.96.2.2");

    let snap2 = writer.build_dns_snapshot(Some("coder-01")).unwrap();
    assert_eq!(
        resolve_scoped_query(
            Ipv4Addr::new(10, 96, 1, 2),
            "sdn-alice-1",
            "api.alice1.cells.internal",
            &snap2
        ),
        DnsResolution::Resolved {
            fqdn: "api.alice1.cells.internal".into(),
            ips: vec![Ipv4Addr::new(10, 96, 2, 2)],
            ttl_secs: DEFAULT_DNS_TTL_SECS,
        }
    );

    // Inspect DNS & nftables preview.
    let inspect = writer
        .inspect_sdn_dns("sdn-alice-1", Some("alice"))
        .unwrap();
    assert!(inspect.nftables_previews.contains_key("coder-01"));
    assert!(inspect.nftables_previews.contains_key("coder-02"));

    // Host subnet listing includes both hosts.
    let subnets = writer.list_host_subnets().unwrap();
    assert_eq!(subnets.len(), 2);

    // Detach and delete cleanly.
    assert!(
        writer
            .detach_sdn_member("alice", Some("alice"), &req(23), "sdn-alice-1", "api")
            .unwrap()
    );
    assert!(
        writer
            .delete_sdn("alice", Some("alice"), &req(24), "sdn-alice-1")
            .unwrap()
    );
    assert!(matches!(
        writer.get_sdn("sdn-alice-1", Some("alice")),
        Err(Error::Unknown)
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_owner_scope_and_quota_helpers_enforce_bounds() {
        assert!(check_owner_scope(None, "alice").is_ok());
        assert!(check_owner_scope(Some("alice"), "alice").is_ok());
        assert!(matches!(
            check_owner_scope(Some("alice"), "bob"),
            Err(Error::Denied)
        ));
        assert!(matches!(
            check_owner_scope(Some("BAD"), "alice"),
            Err(Error::Invalid)
        ));

        // Member quota allows up to 5 SDNs, blocks 6th creation, allows updates when at cap.
        assert!(check_member_sdn_quota(Some("alice"), false, 4).is_ok());
        assert!(matches!(
            check_member_sdn_quota(Some("alice"), false, 5),
            Err(Error::Full)
        ));
        assert!(check_member_sdn_quota(Some("alice"), true, 5).is_ok());
        // Admin (owner_scope == None) is not capped by per-member quota.
        assert!(check_member_sdn_quota(None, false, 100).is_ok());
    }

    #[test]
    fn pure_plan_member_ip_handles_idempotent_restart_and_migration() {
        let mut used_h1 = BTreeSet::new();
        let ip1 = plan_member_ip(1, None, "c-", "coder-01", &used_h1).unwrap();
        assert_eq!(ip1, Ipv4Addr::new(10, 96, 1, 2));
        used_h1.insert(ip1);

        // Idempotent same host + same cell_id keeps 10.96.1.2.
        let same = plan_member_ip(
            1,
            Some(("coder-01", "c-old", ip1)),
            "c-old",
            "coder-01",
            &used_h1,
        )
        .unwrap();
        assert_eq!(same, Ipv4Addr::new(10, 96, 1, 2));

        // Same-host restart with new cell_id allocates fresh free IP 10.96.1.3.
        let restarted = plan_member_ip(
            1,
            Some(("coder-01", "c-old", ip1)),
            "c-new",
            "coder-01",
            &used_h1,
        )
        .unwrap();
        assert_eq!(restarted, Ipv4Addr::new(10, 96, 1, 3));

        // Cross-host migration to host slot 2 allocates 10.96.2.2.
        let migrated = plan_member_ip(
            2,
            Some(("coder-01", "c-new", restarted)),
            "c-mig",
            "coder-02",
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(migrated, Ipv4Addr::new(10, 96, 2, 2));
    }

    #[test]
    fn attach_sdn_member_strict_json_parser_rejects_unknown_and_invalid_fields() {
        let valid = format!(
            r#"{{"cell_id":"c-{}","member_name":"api","host":"coder-01","isolation":"microvm"}}"#,
            "a".repeat(32)
        );
        let parsed = AttachSdnMember::parse(valid.as_bytes()).unwrap();
        assert_eq!(parsed.member_name, "api");
        assert_eq!(parsed.isolation, Isolation::Microvm);

        let unknown = format!(
            r#"{{"cell_id":"c-{}","member_name":"api","host":"coder-01","isolation":"microvm","extra":1}}"#,
            "a".repeat(32)
        );
        assert!(AttachSdnMember::parse(unknown.as_bytes()).is_none());

        let bad_cell =
            r#"{"cell_id":"bad","member_name":"api","host":"coder-01","isolation":"microvm"}"#;
        assert!(AttachSdnMember::parse(bad_cell.as_bytes()).is_none());
    }
}
