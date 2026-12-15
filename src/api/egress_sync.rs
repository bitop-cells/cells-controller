//! Admin dynamic egress policy synchronization to connected workers (RC85).
//!
//! Loads all `cp_egress_policies` from PostgreSQL, enforces fail-closed policy
//! validation (mandatory private-CIDR/IMDS blocking), and dispatches
//! `["egress-sync", payload_json]` over hybrid TLS 1.3 to every enrolled worker,
//! returning structured per-host sync receipts.

use super::*;
use cells_core::net_plane::EgressPolicy;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const ADMIN_EGRESS_SYNC: &str = "/v1/admin/network/egress/sync";
const MAX_SYNC_POLICIES: usize = 256;

fn now_secs() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn map_pg_err(err: pg::tasks::Error) -> Answer {
    match err {
        pg::tasks::Error::Invalid => bad(),
        pg::tasks::Error::Conflict => error(409, "conflict"),
        pg::tasks::Error::Unknown => error(404, "not found"),
        _ => error(503, "net-plane unavailable"),
    }
}

/// Validates and serializes a deterministic `egress-sync` payload for workers.
pub(super) fn build_sync_payload(
    policies: &[EgressPolicy],
    synced_at: u64,
) -> Result<String, &'static str> {
    if policies.len() > MAX_SYNC_POLICIES {
        return Err("too many egress policies");
    }
    let mut seen = BTreeSet::new();
    let mut sorted = Vec::with_capacity(policies.len());
    for policy in policies {
        if !policy.valid() {
            return Err("invalid egress policy in ledger");
        }
        if !policy.block_private_cidrs {
            return Err("egress policy must enforce mandatory block_private_cidrs");
        }
        if !seen.insert(policy.id.as_str()) {
            return Err("duplicate egress policy id");
        }
        sorted.push(policy.clone());
    }
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    serde_json::to_string(&json!({
        "version": 1u64,
        "synced_at": synced_at,
        "policies": sorted,
    }))
    .map_err(|_| "failed to serialize egress sync payload")
}

/// Dispatches `["egress-sync", payload]` to all workers and aggregates receipts.
pub(super) fn dispatch_to_hosts<F>(
    hosts: &[String],
    policies: &[EgressPolicy],
    synced_at: u64,
    send: F,
) -> Result<Value, &'static str>
where
    F: Fn(&str, &[&str]) -> Reply,
{
    let payload = build_sync_payload(policies, synced_at)?;
    let mut policy_ids: Vec<&str> = policies.iter().map(|p| p.id.as_str()).collect();
    policy_ids.sort_unstable();

    let mut sorted_hosts = hosts.to_vec();
    sorted_hosts.sort();

    let mut results = Vec::with_capacity(sorted_hosts.len());
    let mut hosts_synced = 0usize;

    for host in &sorted_hosts {
        match send(host, &["egress-sync", &payload]) {
            Ok(reply_val) => {
                let synced = reply_val["synced"].as_bool().unwrap_or(true);
                if synced {
                    hosts_synced += 1;
                }
                results.push(json!({
                    "host": host,
                    "synced": synced,
                    "policy_count": reply_val["policy_count"]
                        .as_u64()
                        .unwrap_or(policies.len() as u64),
                    "vpn_gateway_policies": reply_val["vpn_gateway_policies"]
                        .as_u64()
                        .unwrap_or(0),
                    "sha256": reply_val["sha256"],
                    "rule_files": reply_val["rule_files"],
                }));
            }
            Err(err_val) => {
                results.push(json!({
                    "host": host,
                    "synced": false,
                    "error": err_val["error"]
                        .as_str()
                        .unwrap_or("worker egress sync failed"),
                }));
            }
        }
    }

    Ok(json!({
        "policy_count": policies.len(),
        "policy_ids": policy_ids,
        "synced_at": synced_at,
        "hosts_total": sorted_hosts.len(),
        "hosts_synced": hosts_synced,
        "results": results,
    }))
}

pub(super) fn sync_egress_policies(hub: &Hub, _actor: &str) -> Answer {
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };
    let policies = match writer.list_egress_policies() {
        Ok(list) => list,
        Err(err) => return map_pg_err(err),
    };
    let Some(synced_at) = now_secs() else {
        return failed();
    };
    match dispatch_to_hosts(&hub.hosts, &policies, synced_at, |host, cmd| {
        hub.send(host, cmd)
    }) {
        Ok(receipt) => reply(200, receipt),
        Err(msg) => error(409, msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::tests::isolated_hub;
    use cells_core::net_plane::EgressMode;

    fn sample_policy(id: &str, block_private: bool) -> EgressPolicy {
        EgressPolicy {
            id: id.into(),
            name: format!("Policy {id}"),
            description: "Test egress policy".into(),
            mode: EgressMode::Allowlist,
            allowed_domains: vec!["github.com".into(), "*.npmjs.org".into()],
            allowed_cidrs: vec!["198.51.100.0/24".into()],
            allowed_ports: vec![443],
            block_private_cidrs: block_private,
            proxy_profile: None,
            team_id: Some("team-alpha".into()),
            updated_at: 1_700_000_000,
        }
    }

    fn sample_roster() -> Roster {
        let mut map = Roster::new();
        let acct = |role, kind: &str, quota| Account {
            role,
            kind: kind.into(),
            quota,
            compute_owner: None,
            compute_network: None,
            grant: None,
        };
        map.insert("operator".into(), acct(Role::Operator, "user", 0));
        map.insert("admin-one".into(), acct(Role::Manager, "user", 2));
        map.insert("bad-mgr".into(), acct(Role::Manager, "service", 2));
        map.insert("alice".into(), acct(Role::Member, "user", 0));
        map.insert("runner-one".into(), acct(Role::Runner, "service", 1));
        map.insert("viewer-one".into(), acct(Role::Viewer, "service", 0));
        map
    }

    #[test]
    fn payload_builder_enforces_mandatory_private_block_and_sorts() {
        let p_b = sample_policy("egress-b", true);
        let p_a = sample_policy("egress-a", true);
        let raw = build_sync_payload(&[p_b.clone(), p_a.clone()], 1_700_000_500).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["synced_at"], 1_700_000_500);
        let ids: Vec<&str> = parsed["policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["egress-a", "egress-b"]);

        // Reject block_private_cidrs == false (fail closed).
        let unsafe_policy = sample_policy("egress-unsafe", false);
        assert!(build_sync_payload(&[unsafe_policy], 1_700_000_500).is_err());

        // Reject duplicate policy IDs.
        assert!(build_sync_payload(&[p_a.clone(), p_a], 1_700_000_500).is_err());
    }

    #[test]
    fn dispatch_to_hosts_collects_per_host_sync_receipts() {
        let policies = vec![sample_policy("egress-default", true)];
        let hosts = vec!["worker-02".to_string(), "worker-01".to_string()];

        let receipt = dispatch_to_hosts(&hosts, &policies, 1_700_001_000, |host, cmd| {
            assert_eq!(cmd.len(), 2);
            assert_eq!(cmd[0], "egress-sync");
            let payload: Value = serde_json::from_str(cmd[1]).unwrap();
            assert_eq!(payload["policies"].as_array().unwrap().len(), 1);
            if host == "worker-01" {
                Ok(json!({
                    "synced": true,
                    "policy_count": 1,
                    "vpn_gateway_policies": 0,
                    "sha256": "a".repeat(64),
                    "rule_files": ["policy-egress-default.rules"],
                }))
            } else {
                Err(json!({ "error": "host disconnected or outcome unknown" }))
            }
        })
        .unwrap();

        assert_eq!(receipt["policy_count"], 1);
        assert_eq!(receipt["hosts_total"], 2);
        assert_eq!(receipt["hosts_synced"], 1);
        let results = receipt["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["host"], "worker-01");
        assert_eq!(results[0]["synced"], true);
        assert_eq!(results[0]["sha256"], "a".repeat(64));
        assert_eq!(results[1]["host"], "worker-02");
        assert_eq!(results[1]["synced"], false);
        assert_eq!(results[1]["error"], "host disconnected or outcome unknown");
    }

    #[test]
    fn admin_egress_sync_route_enforces_auth_method_and_input() {
        let hub = isolated_hub();
        let roster = sample_roster();

        // Non-admin actors strictly denied with 403.
        for actor in ["alice", "runner-one", "viewer-one", "bad-mgr", "ghost"] {
            assert_eq!(
                net_plane::serve(&hub, actor, &roster, "POST", ADMIN_EGRESS_SYNC, None, b"")
                    .status()
                    .as_u16(),
                403,
                "actor={actor}"
            );
        }

        // Admin actors: wrong methods denied with 403, non-empty body or bad key -> 400, valid -> 503 (no PG).
        for actor in ["operator", "admin-one"] {
            for method in ["GET", "PUT", "DELETE"] {
                assert_eq!(
                    net_plane::serve(&hub, actor, &roster, method, ADMIN_EGRESS_SYNC, None, b"")
                        .status()
                        .as_u16(),
                    403,
                    "actor={actor} method={method}"
                );
            }
            assert_eq!(
                net_plane::serve(&hub, actor, &roster, "POST", ADMIN_EGRESS_SYNC, None, b"{}")
                    .status()
                    .as_u16(),
                400
            );
            assert_eq!(
                net_plane::serve(
                    &hub,
                    actor,
                    &roster,
                    "POST",
                    ADMIN_EGRESS_SYNC,
                    Some("not-hex"),
                    b""
                )
                .status()
                .as_u16(),
                400
            );
            assert_eq!(
                net_plane::serve(&hub, actor, &roster, "POST", ADMIN_EGRESS_SYNC, None, b"")
                    .status()
                    .as_u16(),
                503
            );
        }
    }
}
