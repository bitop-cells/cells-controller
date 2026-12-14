//! Ledger verification for same-host project network policies.
//!
//! Confirms that a controller-built [`Policy`] still matches one read-only
//! repeatable-read snapshot of the primary ledger before dispatch and again
//! before confirming the reply. The worker owns live stream revocation.
//!
//! IMPORTANT: The ledger does NOT store authoritative VM generations or lease
//! expiry timestamps. Returning `Ok(true)` only confirms ledger consistency
//! (active project revision and exact membership, same-host unreleased
//! ownership and assignment, explicit `network='project'` launch provenance,
//! and absence of conflicting lifecycle operations). Callers MUST still verify
//! BOTH endpoints against fresh trusted worker observations — including live
//! running state, generation, and lease expiry — and NEVER allow project
//! traffic by the ledger alone.
use super::{
    Writer,
    projects::{self, Error},
    sandboxes,
};
use cells_core::project::network::{Endpoint, Policy};
use postgres::Transaction;
use std::collections::BTreeMap;

impl Writer {
    /// Verify that a controller-built project network `policy` is still current
    /// against one read-only repeatable-read snapshot of the primary ledger.
    ///
    /// Performs no writes and leaves no ledger effects. Returns `Ok(false)` for
    /// any invalid policy, namespace mismatch, lease-window bound failure,
    /// project/membership drift, cross-host or wrong-host assignment, missing
    /// `network='project'` opt-in, offline state, or active/ambiguous/unapproved
    /// lifecycle transition. Returns `Err(Error::Unavailable)` when the ledger
    /// snapshot cannot be read or contains malformed rows.
    ///
    /// The ledger lacks authoritative VM generation and lease expiry. Callers
    /// MUST still verify BOTH endpoints against fresh trusted worker
    /// observations (including generation and lease) before delivering or
    /// permitting traffic; never allow by ledger alone.
    pub fn project_network_current(
        &self,
        actor: &str,
        owner: &str,
        policy: &Policy,
    ) -> Result<bool, Error> {
        if !policy.valid() || actor != policy.runner || owner != policy.owner {
            return Ok(false);
        }
        let Some(host) = policy.endpoints.first().map(|e| e.host.as_str()) else {
            return Ok(false);
        };
        if !policy.endpoints.iter().all(|e| e.host == host) {
            return Ok(false);
        }
        self.1
            .snapshot(|tx| verify(tx, actor, owner, host, policy))
            .map_err(|_| Error::Unavailable)
    }

    /// Verify a cross-worker relay `policy` for the isolated pilot against one
    /// read-only repeatable-read snapshot of the primary ledger.
    ///
    /// Applies every invariant of [`Writer::project_network_current`], except
    /// that each endpoint is checked against its own exact assigned host
    /// instead of one shared host, and at least one rule must join members on
    /// distinct hosts. A same-host policy is refused here; use
    /// `project_network_current` for it. Performs no writes.
    ///
    /// As with the same-host check, `Ok(true)` confirms ledger consistency
    /// only. Callers MUST still verify every endpoint against a fresh trusted
    /// observation from that endpoint's own worker before permitting traffic.
    pub fn relay_policy_current(
        &self,
        actor: &str,
        owner: &str,
        policy: &Policy,
    ) -> Result<bool, Error> {
        if !policy.valid()
            || actor != policy.runner
            || owner != policy.owner
            || !crosses_hosts(policy)
        {
            return Ok(false);
        }
        self.1
            .snapshot(|tx| verify_hosts(tx, actor, owner, None, policy))
            .map_err(|_| Error::Unavailable)
    }
}

/// Whether at least one rule joins two members whose endpoints name distinct
/// hosts. A member or endpoint that cannot be resolved uniquely fails closed.
pub(super) fn crosses_hosts(policy: &Policy) -> bool {
    let host = |name: &str| {
        let mut members = policy.project.members.iter().filter(|m| m.name == name);
        let (Some(member), None) = (members.next(), members.next()) else {
            return None;
        };
        let mut endpoints = policy
            .endpoints
            .iter()
            .filter(|e| e.cell_id == member.cell_id);
        match (endpoints.next(), endpoints.next()) {
            (Some(endpoint), None) => Some(endpoint.host.as_str()),
            _ => None,
        }
    };
    let mut crossing = false;
    for rule in &policy.rules {
        let (Some(from), Some(to)) = (host(&rule.from), host(&rule.to)) else {
            return false;
        };
        crossing |= from != to;
    }
    crossing
}

pub(super) fn verify(
    tx: &mut Transaction<'_>,
    actor: &str,
    owner: &str,
    host: &str,
    policy: &Policy,
) -> Result<bool, super::tasks::Error> {
    verify_hosts(tx, actor, owner, Some(host), policy)
}

/// The relay check of [`Writer::relay_policy_current`] inside the caller's
/// own transaction, as [`verify`] is for one host.
pub(super) fn verify_relay(
    tx: &mut Transaction<'_>,
    actor: &str,
    owner: &str,
    policy: &Policy,
) -> Result<bool, super::tasks::Error> {
    if !crosses_hosts(policy) {
        return Ok(false);
    }
    verify_hosts(tx, actor, owner, None, policy)
}

/// With `host`, every endpoint must be assigned to that one host. Without it,
/// each endpoint must be assigned to the exact host it names.
fn verify_hosts(
    tx: &mut Transaction<'_>,
    actor: &str,
    owner: &str,
    host: Option<&str>,
    policy: &Policy,
) -> Result<bool, super::tasks::Error> {
    let cells = sandboxes::assigned_ids(tx, actor, false)?;
    let active_projects =
        projects::list(tx, actor, owner, &cells).map_err(|_| super::tasks::Error::Unavailable)?;
    let Some(active) = active_projects
        .iter()
        .find(|p| p.name == policy.project.name && p.revision == policy.project.revision)
    else {
        return Ok(false);
    };
    if active.members.len() != policy.project.members.len() {
        return Ok(false);
    }
    let active_members: BTreeMap<&str, &str> = active
        .members
        .iter()
        .map(|m| (m.name.as_str(), m.cell_id.as_str()))
        .collect();
    let policy_members: BTreeMap<&str, &str> = policy
        .project
        .members
        .iter()
        .map(|m| (m.name.as_str(), m.cell_id.as_str()))
        .collect();
    if active_members != policy_members {
        return Ok(false);
    }
    for endpoint in &policy.endpoints {
        let host = host.unwrap_or(endpoint.host.as_str());
        if endpoint.host != host || !endpoint_current(tx, actor, host, endpoint, policy.issued_at)?
        {
            return Ok(false);
        }
    }
    // Sample DB wall-clock time last so a slow read cannot slip past expires_at.
    let now: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )?
        .try_get(0)
        .map_err(|_| super::tasks::Error::Unavailable)?;
    let now = u64::try_from(now).map_err(|_| super::tasks::Error::Unavailable)?;
    Ok(policy.issued_at <= now && now < policy.expires_at)
}

fn endpoint_current(
    tx: &mut Transaction<'_>,
    actor: &str,
    host: &str,
    endpoint: &Endpoint,
    issued_at: u64,
) -> Result<bool, super::tasks::Error> {
    // Require live unreleased own assignment on the exact host with an explicit
    // `network='project'` sandbox launch operation (never private, internet,
    // packages, none, inherited, or legacy NULL).
    let Some(launch) = tx.query_opt(
        "SELECT p.seq, p.verb, a.name, p.request_id
         FROM ownership o
         JOIN operations p ON p.request_id = o.request_id
             AND p.actor = o.actor
             AND p.verb IN ('create', 'run')
             AND p.state = 'ok'
             AND p.cell_id = o.cell_id
             AND p.host = o.host
             AND p.network = 'project'
         JOIN assignments a ON a.id = o.cell_id AND a.host = o.host
         WHERE o.actor = $1
             AND o.cell_id = $2
             AND o.host = $3
             AND o.released_at IS NULL
             AND a.name = 'sandbox-' || left(p.request_id, 12)
             AND (p.launch_name IS NULL OR p.launch_name = a.name)",
        &[&actor, &endpoint.cell_id, &host],
    )?
    else {
        return Ok(false);
    };
    let launch_seq: i64 = launch
        .try_get(0)
        .map_err(|_| super::tasks::Error::Unavailable)?;
    let launch_verb: String = launch
        .try_get(1)
        .map_err(|_| super::tasks::Error::Unavailable)?;
    let assign_name: String = launch
        .try_get(2)
        .map_err(|_| super::tasks::Error::Unavailable)?;
    let launch_key: String = launch
        .try_get(3)
        .map_err(|_| super::tasks::Error::Unavailable)?;

    // Reject if any other launch (including an unresolved/ambiguous or
    // restricted internet/inherited launch) targets this Cell ID or name.
    let other_launch: bool = tx
        .query_one(
            "SELECT EXISTS(
                 SELECT FROM operations l
                 WHERE l.request_id <> $1
                   AND l.verb IN ('create', 'run', 'clone')
                   AND (l.cell_id = $2 OR (l.cell_id IS NULL AND l.launch_name = $3))
             )",
            &[&launch_key, &endpoint.cell_id, &assign_name],
        )?
        .try_get(0)
        .map_err(|_| super::tasks::Error::Unavailable)?;
    if other_launch {
        return Ok(false);
    }

    let (mut online, mut boots) = match launch_verb.as_str() {
        "run" => (true, 1_u64),
        "create" => (false, 0_u64),
        _ => return Ok(false),
    };
    let lifecycle = tx.query(
        "SELECT seq, verb, state, host,
                floor(extract(epoch FROM started_at))::bigint,
                floor(extract(epoch FROM finished_at))::bigint
         FROM operations
         WHERE cell_id = $1 AND verb IN ('stop', 'start', 'delete')
         ORDER BY seq ASC",
        &[&endpoint.cell_id],
    )?;
    for row in lifecycle {
        let seq: i64 = row
            .try_get(0)
            .map_err(|_| super::tasks::Error::Unavailable)?;
        let verb: String = row
            .try_get(1)
            .map_err(|_| super::tasks::Error::Unavailable)?;
        let state: String = row
            .try_get(2)
            .map_err(|_| super::tasks::Error::Unavailable)?;
        let op_host: Option<String> = row
            .try_get(3)
            .map_err(|_| super::tasks::Error::Unavailable)?;
        let started_at: i64 = row
            .try_get(4)
            .map_err(|_| super::tasks::Error::Unavailable)?;
        let finished_at: Option<i64> = row
            .try_get(5)
            .map_err(|_| super::tasks::Error::Unavailable)?;
        let started = u64::try_from(started_at).map_err(|_| super::tasks::Error::Unavailable)?;
        let finished = finished_at
            .map(u64::try_from)
            .transpose()
            .map_err(|_| super::tasks::Error::Unavailable)?;

        // Any delete (in any state), any active/ambiguous stop or start,
        // anomalous ordering, or mismatched host refuses immediately.
        if verb == "delete"
            || state != "ok"
            || seq <= launch_seq
            || op_host.as_deref().is_some_and(|h| h != host)
        {
            return Ok(false);
        }
        // Any stop or start occurring after policy.issued_at requires reapproval.
        let op_at = finished.map_or(started, |f| f.max(started));
        if op_at > issued_at {
            return Ok(false);
        }
        match verb.as_str() {
            "stop" => online = false,
            "start" => {
                online = true;
                boots = boots
                    .checked_add(1)
                    .ok_or(super::tasks::Error::Unavailable)?;
            }
            _ => return Ok(false),
        }
    }
    Ok(online && endpoint.generation == boots)
}

#[cfg(test)]
pub(super) fn test_project_network(writer: &Writer, ledger: &mut super::Ledger) {
    use super::{Launch, claim, finish};
    use cells_core::project::{
        Member, Project, ProjectChange,
        network::{MAX_SECONDS, Rule},
    };

    let (runner, other_runner, owner, other_owner) =
        ("pn-runner", "pn-other", "pn-owner", "pn-other-owner");
    let (host_a, host_b) = ("pn-host-a", "pn-host-b");
    let key = |n: u64| format!("{:012x}{}", 0x6a000 + n, "d".repeat(20));
    let op = |n: u64| format!("{:032x}", 0x6b000 + n);
    let cell = |n: u64| format!("c-{:032x}", 0x6c000 + n);
    let sname = |n: u64| format!("sandbox-{}", &key(n)[..12]);

    let db_now = || -> u64 {
        let secs: i64 = writer
            .0
            .lock()
            .unwrap()
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                &[],
            )
            .unwrap()
            .get(0);
        u64::try_from(secs).unwrap()
    };

    let ledger_counts = || -> [i64; 7] {
        let mut db = writer.0.lock().unwrap();
        let tables = [
            "operations",
            "activity",
            "ownership",
            "assignments",
            "projects",
            "project_members",
            "project_changes",
        ];
        tables.map(|t| {
            db.query_one(&format!("SELECT count(*) FROM {t}"), &[])
                .unwrap()
                .get(0)
        })
    };

    let launch = |actor: &str, n: u64, verb: &str, host: &str, network: Option<&str>, ok: bool| {
        let (k, c, name) = (key(n), cell(n), sname(n));
        let mut db = writer.0.lock().unwrap();
        let rec = network.map(|net| Launch {
            network: net,
            name: name.as_str(),
        });
        claim(&mut db, &k, actor, 16, verb, None, None, rec).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &host, &c],
        )
        .unwrap();
        let status = if ok { "ok" } else { "unconfirmed" };
        finish(&mut db, &k, Some(host), Some(&c), status, false, None).unwrap();
    };

    let lifecycle = |actor: &str, op_id: u64, verb: &str, host: &str, cid: &str, state: &str| {
        let k = op(op_id);
        let mut db = writer.0.lock().unwrap();
        claim(&mut db, &k, actor, 16, verb, Some(host), Some(cid), None).unwrap();
        if state != "dispatched" {
            finish(&mut db, &k, Some(host), Some(cid), state, false, None).unwrap();
        }
    };

    let member = |name: &str, n: u64| Member {
        name: name.into(),
        cell_id: cell(n),
    };
    let endpoint = |n: u64, host: &str, generation: u64, expires_at: u64| Endpoint {
        cell_id: cell(n),
        host: host.into(),
        generation,
        expires_at,
    };
    let rule = |from: &str, to: &str, port: u16| Rule {
        from: from.into(),
        to: to.into(),
        port,
    };
    let set = |name: &str, revision: u64, members: Vec<Member>| ProjectChange {
        name: name.into(),
        revision,
        members,
        delete: false,
    };
    let retire = |name: &str, revision: u64| ProjectChange {
        name: name.into(),
        revision,
        members: Vec::new(),
        delete: true,
    };

    // Baseline: three confirmed project-network sandboxes on host_a.
    for n in [1, 2, 3] {
        launch(runner, n, "run", host_a, Some("project"), true);
    }
    // Another project's sandboxes on host_a and a cross-host sandbox on host_b.
    launch(runner, 4, "run", host_a, Some("project"), true);
    launch(runner, 5, "run", host_a, Some("project"), true);
    launch(runner, 6, "run", host_b, Some("project"), true);
    launch(runner, 7, "run", host_a, Some("project"), true);

    writer
        .change_project(
            runner,
            owner,
            &op(1),
            &set(
                "store",
                0,
                vec![member("web", 1), member("api", 2), member("db", 3)],
            ),
        )
        .unwrap();
    writer
        .change_project(
            runner,
            owner,
            &op(2),
            &set("admin", 0, vec![member("ui", 4), member("ops", 5)]),
        )
        .unwrap();

    let build_store = |issued_at: u64, expires_at: u64| Policy {
        owner: owner.into(),
        runner: runner.into(),
        project: Project {
            name: "store".into(),
            revision: 1,
            members: vec![member("api", 2), member("db", 3), member("web", 1)],
        },
        issued_at,
        expires_at,
        endpoints: vec![
            endpoint(1, host_a, 1, expires_at + 60),
            endpoint(2, host_a, 1, expires_at + 60),
            endpoint(3, host_a, 1, expires_at + 60),
        ],
        rules: vec![rule("web", "api", 8000), rule("api", "db", 5432)],
    };

    let now = db_now();
    let valid = build_store(now, now + 120);

    super::connections::test_receipts(writer, &valid);
    // Happy path and strict read-only invariant (no ledger effects).
    let counts_before = ledger_counts();
    assert_eq!(
        writer.project_network_current(runner, owner, &valid),
        Ok(true)
    );
    assert_eq!(ledger_counts(), counts_before);

    // Member/endpoint ordering does not matter as long as names and IDs match exactly.
    let mut reordered = valid.clone();
    reordered.project.members.reverse();
    reordered.endpoints.reverse();
    assert_eq!(
        writer.project_network_current(runner, owner, &reordered),
        Ok(true)
    );

    // Wrong owner, wrong actor, and operator principals are refused.
    assert_eq!(
        writer.project_network_current(runner, other_owner, &valid),
        Ok(false)
    );
    assert_eq!(
        writer.project_network_current(other_runner, owner, &valid),
        Ok(false)
    );
    assert_eq!(
        writer.project_network_current("operator", owner, &valid),
        Ok(false)
    );
    assert_eq!(
        writer.project_network_current(runner, "operator", &valid),
        Ok(false)
    );
    let mut wrong_owner = valid.clone();
    wrong_owner.owner = other_owner.into();
    assert_eq!(
        writer.project_network_current(runner, other_owner, &wrong_owner),
        Ok(false)
    );
    let mut wrong_actor = valid.clone();
    wrong_actor.runner = other_runner.into();
    assert_eq!(
        writer.project_network_current(other_runner, owner, &wrong_actor),
        Ok(false)
    );

    // Invalid policy shapes fail closed.
    let mut bad_rules = valid.clone();
    bad_rules.rules.clear();
    assert_eq!(
        writer.project_network_current(runner, owner, &bad_rules),
        Ok(false)
    );
    let mut bad_port = valid.clone();
    bad_port.rules[0].port = 3128;
    assert_eq!(
        writer.project_network_current(runner, owner, &bad_port),
        Ok(false)
    );
    let mut short_ep_lease = valid.clone();
    short_ep_lease.endpoints[0].expires_at = short_ep_lease.expires_at - 1;
    assert_eq!(
        writer.project_network_current(runner, owner, &short_ep_lease),
        Ok(false)
    );

    // Other project name (unknown or another active project) is refused.
    let mut unknown_project = valid.clone();
    unknown_project.project.name = "missing".into();
    assert_eq!(
        writer.project_network_current(runner, owner, &unknown_project),
        Ok(false)
    );
    let mut other_project = valid.clone();
    other_project.project.name = "admin".into();
    assert_eq!(
        writer.project_network_current(runner, owner, &other_project),
        Ok(false)
    );

    // Lease window bounds: issued_at <= floored DB clock < expires_at.
    // Re-sample only if the wall-clock second rolls over mid-check so exact
    // 1-second boundary assertions are never flaky.
    let at_same_second = |check: &dyn Fn(u64) -> bool| {
        for _ in 0..3 {
            let t0 = db_now();
            let ok = check(t0);
            if db_now() == t0 {
                assert!(ok);
                return;
            }
        }
        panic!("clock advanced across every retry");
    };
    at_same_second(&|t| {
        writer.project_network_current(runner, owner, &build_store(t - 10, t + 60)) == Ok(true)
            && writer.project_network_current(runner, owner, &build_store(t, t + 1)) == Ok(true)
            && writer.project_network_current(runner, owner, &build_store(t - 10, t)) == Ok(false)
            && writer.project_network_current(runner, owner, &build_store(t - 20, t - 1))
                == Ok(false)
            && writer.project_network_current(runner, owner, &build_store(t + 1, t + 60))
                == Ok(false)
            && writer.project_network_current(runner, owner, &build_store(t, t + MAX_SECONDS + 1))
                == Ok(false)
    });

    // Subset or renamed membership is refused even at the exact revision.
    let mut subset = valid.clone();
    subset.project.members.retain(|m| m.name != "db");
    subset.endpoints.retain(|e| e.cell_id != cell(3));
    subset.rules.retain(|r| r.to != "db");
    assert_eq!(
        writer.project_network_current(runner, owner, &subset),
        Ok(false)
    );
    let mut renamed = valid.clone();
    for m in &mut renamed.project.members {
        if m.name == "db" {
            m.name = "pg".into();
        }
    }
    renamed.rules[1].to = "pg".into();
    assert_eq!(
        writer.project_network_current(runner, owner, &renamed),
        Ok(false)
    );

    // Non-lifecycle operations (exec/put) do not interfere with a live policy.
    lifecycle(runner, 10, "exec", host_a, &cell(1), "ok");
    lifecycle(runner, 11, "exec", host_a, &cell(1), "dispatched");
    lifecycle(runner, 12, "put", host_a, &cell(2), "unconfirmed");
    let now = db_now();
    assert_eq!(
        writer.project_network_current(runner, owner, &build_store(now, now + 120)),
        Ok(true)
    );

    // Wrong host and cross-host policies are refused.
    let mut wrong_host = build_store(now, now + 120);
    for e in &mut wrong_host.endpoints {
        e.host = host_b.into();
    }
    assert_eq!(
        writer.project_network_current(runner, owner, &wrong_host),
        Ok(false)
    );
    let mut mixed_host = build_store(now, now + 120);
    mixed_host.endpoints[1].host = host_b.into();
    assert_eq!(
        writer.project_network_current(runner, owner, &mixed_host),
        Ok(false)
    );
    // Even if two members genuinely live on different hosts, same-host is required.
    writer
        .change_project(
            runner,
            owner,
            &op(3),
            &set("split", 0, vec![member("a", 7), member("b", 6)]),
        )
        .unwrap();
    let split_policy = Policy {
        owner: owner.into(),
        runner: runner.into(),
        project: Project {
            name: "split".into(),
            revision: 1,
            members: vec![member("a", 7), member("b", 6)],
        },
        issued_at: now,
        expires_at: now + 120,
        endpoints: vec![
            endpoint(7, host_a, 1, now + 180),
            endpoint(6, host_b, 1, now + 180),
        ],
        rules: vec![rule("a", "b", 8080)],
    };
    assert_eq!(
        writer.project_network_current(runner, owner, &split_policy),
        Ok(false)
    );
    relay(
        writer,
        &split_policy,
        launch,
        lifecycle,
        &ledger_counts,
        &db_now,
    );
    // An assignment that moved to another host fails verification immediately.
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE assignments SET host=$2 WHERE id=$1",
            &[&cell(2), &host_b],
        )
        .unwrap();
    assert_eq!(
        writer.project_network_current(runner, owner, &build_store(now, now + 120)),
        Ok(false)
    );
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE assignments SET host=$2 WHERE id=$1",
            &[&cell(2), &host_a],
        )
        .unwrap();
    assert_eq!(
        writer.project_network_current(runner, owner, &build_store(now, now + 120)),
        Ok(true)
    );
    writer
        .change_project(runner, owner, &op(4), &retire("split", 1))
        .unwrap();

    // Launch network opt-in: ONLY explicit `network='project'` is accepted.
    let net_runner = "pn-net-runner";
    launch(net_runner, 20, "run", host_a, Some("project"), true);
    for (idx, mode) in [
        (21_u64, None),
        (22, Some("none")),
        (23, Some("private")),
        (24, Some("packages")),
        (25, Some("internet")),
        (26, Some("inherited")),
    ] {
        launch(net_runner, idx, "run", host_a, mode, true);
        let pname = format!("net-{idx}");
        writer
            .change_project(
                net_runner,
                owner,
                &op(20 + idx),
                &set(&pname, 0, vec![member("a", 20), member("b", idx)]),
            )
            .unwrap();
        let t = db_now();
        let p = Policy {
            owner: owner.into(),
            runner: net_runner.into(),
            project: Project {
                name: pname.clone(),
                revision: 1,
                members: vec![member("a", 20), member("b", idx)],
            },
            issued_at: t,
            expires_at: t + 120,
            endpoints: vec![
                endpoint(20, host_a, 1, t + 180),
                endpoint(idx, host_a, 1, t + 180),
            ],
            rules: vec![rule("a", "b", 8080)],
        };
        assert_eq!(
            writer.project_network_current(net_runner, owner, &p),
            Ok(false),
            "launch network {mode:?} must be refused"
        );
        writer
            .change_project(net_runner, owner, &op(60 + idx), &retire(&pname, 1))
            .unwrap();
    }

    // An unresolved restricted launch sharing the sandbox name refuses too.
    launch(net_runner, 27, "run", host_a, Some("project"), true);
    writer
        .change_project(
            net_runner,
            owner,
            &op(90),
            &set("tainted", 0, vec![member("a", 20), member("b", 27)]),
        )
        .unwrap();
    let t = db_now();
    let tainted = Policy {
        owner: owner.into(),
        runner: net_runner.into(),
        project: Project {
            name: "tainted".into(),
            revision: 1,
            members: vec![member("a", 20), member("b", 27)],
        },
        issued_at: t,
        expires_at: t + 120,
        endpoints: vec![
            endpoint(20, host_a, 1, t + 180),
            endpoint(27, host_a, 1, t + 180),
        ],
        rules: vec![rule("a", "b", 8080)],
    };
    assert_eq!(
        writer.project_network_current(net_runner, owner, &tainted),
        Ok(true)
    );
    {
        let mut db = writer.0.lock().unwrap();
        let name = sname(27);
        claim(
            &mut db,
            &op(91),
            net_runner,
            16,
            "run",
            None,
            None,
            Some(Launch {
                network: "internet",
                name: name.as_str(),
            }),
        )
        .unwrap();
        finish(
            &mut db,
            &op(91),
            Some(host_a),
            None,
            "unconfirmed",
            false,
            None,
        )
        .unwrap();
    }
    assert_eq!(
        writer.project_network_current(net_runner, owner, &tainted),
        Ok(false)
    );

    // Offline, active/ambiguous lifecycle, and new-generation reapproval checks.
    let life_runner = "pn-life";
    launch(life_runner, 30, "run", host_a, Some("project"), true);
    launch(life_runner, 31, "create", host_a, Some("project"), true);
    writer
        .change_project(
            life_runner,
            owner,
            &op(100),
            &set("life", 0, vec![member("a", 30), member("b", 31)]),
        )
        .unwrap();
    let life_policy = |gen_a: u64, gen_b: u64, issued_at: u64| Policy {
        owner: owner.into(),
        runner: life_runner.into(),
        project: Project {
            name: "life".into(),
            revision: 1,
            members: vec![member("a", 30), member("b", 31)],
        },
        issued_at,
        expires_at: issued_at + 120,
        endpoints: vec![
            endpoint(30, host_a, gen_a, issued_at + 180),
            endpoint(31, host_a, gen_b, issued_at + 180),
        ],
        rules: vec![rule("a", "b", 8080)],
    };
    // Created but never started -> offline -> refused.
    let t = db_now();
    assert_eq!(
        writer.project_network_current(life_runner, owner, &life_policy(1, 1, t)),
        Ok(false)
    );
    // Starting the created Cell brings it online at generation 1.
    lifecycle(life_runner, 101, "start", host_a, &cell(31), "ok");
    let t = db_now();
    assert_eq!(
        writer.project_network_current(life_runner, owner, &life_policy(1, 1, t)),
        Ok(true)
    );
    // Pre-dated policy before the start is refused even with matching generation.
    assert_eq!(
        writer.project_network_current(life_runner, owner, &life_policy(1, 1, t - 10)),
        Ok(false)
    );
    // Wrong generation (ahead of ledger boots) is refused.
    assert_eq!(
        writer.project_network_current(life_runner, owner, &life_policy(2, 1, t)),
        Ok(false)
    );
    // Active stop/start/delete and unconfirmed stop/start/delete all refuse.
    for (op_id, verb, state) in [
        (102, "stop", "dispatched"),
        (103, "stop", "unconfirmed"),
        (104, "start", "dispatched"),
        (105, "start", "unconfirmed"),
        (106, "delete", "dispatched"),
        (107, "delete", "unconfirmed"),
    ] {
        lifecycle(life_runner, op_id, verb, host_a, &cell(30), state);
        let t = db_now();
        assert_eq!(
            writer.project_network_current(life_runner, owner, &life_policy(1, 1, t)),
            Ok(false),
            "{verb}/{state} must refuse"
        );
        writer
            .0
            .lock()
            .unwrap()
            .execute("DELETE FROM operations WHERE request_id=$1", &[&op(op_id)])
            .unwrap();
    }
    let t = db_now();
    assert_eq!(
        writer.project_network_current(life_runner, owner, &life_policy(1, 1, t)),
        Ok(true)
    );

    // Confirmed stop puts the Cell offline -> refused (including operator stop).
    lifecycle("operator", 110, "stop", host_a, &cell(30), "ok");
    let t = db_now();
    assert_eq!(
        writer.project_network_current(life_runner, owner, &life_policy(1, 1, t)),
        Ok(false)
    );
    // Confirmed start advances generation: old generation 1 is refused without reapproval.
    lifecycle(life_runner, 111, "start", host_a, &cell(30), "ok");
    let t = db_now();
    assert_eq!(
        writer.project_network_current(life_runner, owner, &life_policy(1, 1, t)),
        Ok(false)
    );
    // Reapproved policy at generation 2 issued at/after the restart succeeds.
    assert_eq!(
        writer.project_network_current(life_runner, owner, &life_policy(2, 1, t)),
        Ok(true)
    );
    // Pre-dated policy claiming generation 2 before the restart is refused.
    assert_eq!(
        writer.project_network_current(life_runner, owner, &life_policy(2, 1, t - 10)),
        Ok(false)
    );

    // Stale revision, withdrawn membership, rotated membership, release, and retirement.
    // Withdraw `db` (cell 3) -> rev 2 has [web(1), api(2)].
    writer
        .change_project(
            runner,
            owner,
            &op(200),
            &set("store", 1, vec![member("web", 1), member("api", 2)]),
        )
        .unwrap();
    let t = db_now();
    // Stale rev 1 policy is refused.
    assert_eq!(
        writer.project_network_current(runner, owner, &build_store(t, t + 120)),
        Ok(false)
    );
    // Rev 2 with old 3-member list (withdrawn `db`) is refused.
    let mut rev2_old_members = build_store(t, t + 120);
    rev2_old_members.project.revision = 2;
    assert_eq!(
        writer.project_network_current(runner, owner, &rev2_old_members),
        Ok(false)
    );
    // Rev 2 with matching active members [web, api] succeeds.
    let store_rev2 = Policy {
        owner: owner.into(),
        runner: runner.into(),
        project: Project {
            name: "store".into(),
            revision: 2,
            members: vec![member("api", 2), member("web", 1)],
        },
        issued_at: t,
        expires_at: t + 120,
        endpoints: vec![
            endpoint(1, host_a, 1, t + 180),
            endpoint(2, host_a, 1, t + 180),
        ],
        rules: vec![rule("web", "api", 8000)],
    };
    assert_eq!(
        writer.project_network_current(runner, owner, &store_rev2),
        Ok(true)
    );

    // Rotate `api` from cell 2 to cell 7 -> rev 3.
    writer
        .change_project(
            runner,
            owner,
            &op(201),
            &set("store", 2, vec![member("web", 1), member("api", 7)]),
        )
        .unwrap();
    assert_eq!(
        writer.project_network_current(runner, owner, &store_rev2),
        Ok(false)
    );
    let mut stale_rotated = store_rev2.clone();
    stale_rotated.project.revision = 3;
    assert_eq!(
        writer.project_network_current(runner, owner, &stale_rotated),
        Ok(false)
    );
    let t = db_now();
    let store_rev3 = Policy {
        owner: owner.into(),
        runner: runner.into(),
        project: Project {
            name: "store".into(),
            revision: 3,
            members: vec![member("api", 7), member("web", 1)],
        },
        issued_at: t,
        expires_at: t + 120,
        endpoints: vec![
            endpoint(1, host_a, 1, t + 180),
            endpoint(7, host_a, 1, t + 180),
        ],
        rules: vec![rule("web", "api", 8000)],
    };
    assert_eq!(
        writer.project_network_current(runner, owner, &store_rev3),
        Ok(true)
    );

    // Verified deletion releases ownership -> policy refused immediately.
    lifecycle(runner, 202, "delete", host_a, &cell(7), "ok");
    assert_eq!(
        writer.project_network_current(runner, owner, &store_rev3),
        Ok(false)
    );

    // Reconciliation dropping a Cell (and reusing its name under a new ID) refuses.
    let admin_policy = |issued_at: u64| Policy {
        owner: owner.into(),
        runner: runner.into(),
        project: Project {
            name: "admin".into(),
            revision: 1,
            members: vec![member("ops", 5), member("ui", 4)],
        },
        issued_at,
        expires_at: issued_at + 120,
        endpoints: vec![
            endpoint(4, host_a, 1, issued_at + 180),
            endpoint(5, host_a, 1, issued_at + 180),
        ],
        rules: vec![rule("ui", "ops", 9000)],
    };
    let t = db_now();
    assert_eq!(
        writer.project_network_current(runner, owner, &admin_policy(t)),
        Ok(true)
    );
    let mut rest: Vec<(String, String)> = writer
        .0
        .lock()
        .unwrap()
        .query(
            "SELECT name,id FROM assignments WHERE host=$1 AND id<>$2",
            &[&host_a, &cell(5)],
        )
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    rest.push((sname(5), cell(0x99)));
    ledger.observe(host_a, &rest).unwrap();
    assert_eq!(
        writer.project_network_current(runner, owner, &admin_policy(t)),
        Ok(false)
    );

    // Retirement refuses; reopening advances revision so old policies stay refused.
    writer
        .change_project(
            runner,
            owner,
            &op(203),
            &set("store", 3, vec![member("web", 1), member("api", 2)]),
        )
        .unwrap();
    let mut store_rev4 = store_rev2.clone();
    store_rev4.project.revision = 4;
    let t = db_now();
    store_rev4.issued_at = t;
    store_rev4.expires_at = t + 120;
    for e in &mut store_rev4.endpoints {
        e.expires_at = t + 180;
    }
    assert_eq!(
        writer.project_network_current(runner, owner, &store_rev4),
        Ok(true)
    );
    writer
        .change_project(runner, owner, &op(204), &retire("store", 4))
        .unwrap();
    assert_eq!(
        writer.project_network_current(runner, owner, &store_rev4),
        Ok(false)
    );
    writer
        .change_project(
            runner,
            owner,
            &op(205),
            &set("store", 0, vec![member("web", 1), member("api", 2)]),
        )
        .unwrap();
    assert_eq!(
        writer.project_network_current(runner, owner, &store_rev4),
        Ok(false)
    );
    let mut store_rev6 = store_rev4.clone();
    store_rev6.project.revision = 6;
    assert_eq!(
        writer.project_network_current(runner, owner, &store_rev6),
        Ok(true)
    );

    // Malformed stored row fails closed with Error::Unavailable.
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO projects(actor,owner,name,revision) VALUES ('pn-broken',$1,'Bad',1)",
            &[&owner],
        )
        .unwrap();
    let mut broken = store_rev6.clone();
    broken.runner = "pn-broken".into();
    let before_checks = ledger_counts();
    assert_eq!(
        writer.project_network_current("pn-broken", owner, &broken),
        Err(Error::Unavailable)
    );
    assert_eq!(
        writer.project_network_current(runner, owner, &store_rev6),
        Ok(true)
    );
    assert_eq!(
        ledger_counts(),
        before_checks,
        "verification must never mutate the ledger"
    );
}

/// Cross-worker relay pilot coverage. `split` is a live two-member policy with
/// `a` on one host and `b` on another, already refused by the same-host check.
#[cfg(test)]
fn relay(
    writer: &Writer,
    split: &Policy,
    launch: impl Fn(&str, u64, &str, &str, Option<&str>, bool),
    lifecycle: impl Fn(&str, u64, &str, &str, &str, &str),
    ledger_counts: &dyn Fn() -> [i64; 7],
    db_now: &dyn Fn() -> u64,
) {
    use cells_core::project::{Member, Project, ProjectChange, network::Rule};

    let (runner, owner) = (split.runner.as_str(), split.owner.as_str());
    let (host_a, host_b) = (
        split.endpoints[0].host.clone(),
        split.endpoints[1].host.clone(),
    );
    let (cell_a, cell_b) = (
        split.endpoints[0].cell_id.clone(),
        split.endpoints[1].cell_id.clone(),
    );
    assert_ne!(host_a, host_b);
    let relay = |p: &Policy| writer.relay_policy_current(&p.runner, &p.owner, p);
    let set_host = |cid: &str, host: &str| {
        writer
            .0
            .lock()
            .unwrap()
            .execute("UPDATE assignments SET host=$2 WHERE id=$1", &[&cid, &host])
            .unwrap();
    };
    let forget = |op_id: u64| {
        writer
            .0
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM operations WHERE request_id=$1",
                &[&format!("{:032x}", 0x6b000 + op_id)],
            )
            .unwrap();
    };

    // Split holds, withdrawal and recovery; leaves every hold released.
    super::connections::test_relay(writer, split);

    // Happy path is read-only, and the same-host API still refuses it.
    let before = ledger_counts();
    assert_eq!(relay(split), Ok(true));
    assert_eq!(
        writer.project_network_current(runner, owner, split),
        Ok(false)
    );
    let mut reordered = split.clone();
    reordered.project.members.reverse();
    reordered.endpoints.reverse();
    assert_eq!(relay(&reordered), Ok(true));

    // Principals must match the policy exactly.
    assert_eq!(
        writer.relay_policy_current("pn-other", owner, split),
        Ok(false)
    );
    assert_eq!(
        writer.relay_policy_current(runner, "pn-other-owner", split),
        Ok(false)
    );
    assert_eq!(
        writer.relay_policy_current("operator", owner, split),
        Ok(false)
    );

    // Each endpoint is held to its own exact assigned host.
    let mut swapped = split.clone();
    swapped.endpoints[0].host = host_b.clone();
    swapped.endpoints[1].host = host_a.clone();
    assert_eq!(relay(&swapped), Ok(false));
    let mut unknown = split.clone();
    unknown.endpoints[1].host = "pn-host-c".into();
    assert_eq!(relay(&unknown), Ok(false));
    // A same-host policy is not a relay policy, whichever host it names.
    for host in [&host_a, &host_b] {
        let mut same = split.clone();
        for e in &mut same.endpoints {
            e.host = host.clone();
        }
        assert_eq!(relay(&same), Ok(false));
    }

    // Shape, lease window, generation and revision checks still apply.
    let mut bad_port = split.clone();
    bad_port.rules[0].port = 3128;
    assert_eq!(relay(&bad_port), Ok(false));
    let mut no_rules = split.clone();
    no_rules.rules.clear();
    assert_eq!(relay(&no_rules), Ok(false));
    let mut future = split.clone();
    future.issued_at += 30;
    assert_eq!(relay(&future), Ok(false));
    let mut expired = split.clone();
    expired.issued_at -= 60;
    expired.expires_at = split.issued_at - 1;
    assert_eq!(relay(&expired), Ok(false));
    let mut generation = split.clone();
    generation.endpoints[1].generation = 2;
    assert_eq!(relay(&generation), Ok(false));
    let mut revision = split.clone();
    revision.project.revision = 2;
    assert_eq!(relay(&revision), Ok(false));
    let mut renamed = split.clone();
    renamed.project.members[1].name = "c".into();
    renamed.rules[0].to = "c".into();
    assert_eq!(relay(&renamed), Ok(false));

    // The remote endpoint moving to the local host, or anywhere else, refuses.
    set_host(&cell_b, &host_a);
    assert_eq!(relay(split), Ok(false));
    set_host(&cell_b, "pn-host-c");
    assert_eq!(relay(split), Ok(false));
    set_host(&cell_b, &host_b);
    assert_eq!(relay(split), Ok(true));
    assert_eq!(ledger_counts(), before, "relay checks must not write");

    // Lifecycle on either worker refuses, including one routed to the wrong host.
    for (op_id, verb, state, cid, host) in [
        (300, "stop", "dispatched", &cell_b, &host_b),
        (301, "start", "unconfirmed", &cell_b, &host_b),
        (302, "delete", "dispatched", &cell_b, &host_b),
        (303, "stop", "unconfirmed", &cell_a, &host_a),
        (304, "stop", "dispatched", &cell_b, &host_a),
    ] {
        lifecycle(runner, op_id, verb, host, cid, state);
        assert_eq!(relay(split), Ok(false), "{verb}/{state} must refuse");
        forget(op_id);
        assert_eq!(relay(split), Ok(true));
    }

    // At least one rule must cross hosts; same-host rules may ride along.
    let actor = "pn-relay";
    let cell = |n: u64| format!("c-{:032x}", 0x6c000 + n);
    let member = |name: &str, n: u64| Member {
        name: name.into(),
        cell_id: cell(n),
    };
    let rule = |from: &str, to: &str, port: u16| Rule {
        from: from.into(),
        to: to.into(),
        port,
    };
    launch(actor, 40, "run", &host_a, Some("project"), true);
    launch(actor, 41, "run", &host_a, Some("project"), true);
    launch(actor, 42, "run", &host_b, Some("project"), true);
    launch(actor, 43, "run", &host_b, Some("internet"), true);
    let change = |op_id: u64, name: &str, revision: u64, members: Vec<Member>, delete: bool| {
        writer
            .change_project(
                actor,
                owner,
                &format!("{:032x}", 0x6b000 + op_id),
                &ProjectChange {
                    name: name.into(),
                    revision,
                    members,
                    delete,
                },
            )
            .unwrap();
    };
    change(
        310,
        "relay",
        0,
        vec![member("web", 40), member("api", 41), member("db", 42)],
        false,
    );
    let t = db_now();
    let tri = |rules: Vec<Rule>| Policy {
        owner: owner.into(),
        runner: actor.into(),
        project: Project {
            name: "relay".into(),
            revision: 1,
            members: vec![member("web", 40), member("api", 41), member("db", 42)],
        },
        issued_at: t,
        expires_at: t + 120,
        endpoints: [(40, &host_a), (41, &host_a), (42, &host_b)]
            .into_iter()
            .map(|(n, host)| Endpoint {
                cell_id: cell(n),
                host: host.clone(),
                generation: 1,
                expires_at: t + 180,
            })
            .collect(),
        rules,
    };
    let before = ledger_counts();
    assert_eq!(relay(&tri(vec![rule("web", "api", 8000)])), Ok(false));
    assert_eq!(relay(&tri(vec![rule("api", "db", 5432)])), Ok(true));
    let mixed = tri(vec![rule("web", "api", 8000), rule("api", "db", 5432)]);
    assert_eq!(relay(&mixed), Ok(true));
    assert_eq!(
        writer.project_network_current(actor, owner, &mixed),
        Ok(false)
    );
    // An endpoint no rule touches is still held to its own host.
    let mut idle = tri(vec![rule("api", "db", 5432)]);
    idle.endpoints[0].host = host_b.clone();
    assert_eq!(relay(&idle), Ok(false));
    assert_eq!(ledger_counts(), before, "relay checks must not write");

    // The remote member must carry the explicit project network opt-in.
    change(311, "relay", 1, Vec::new(), true);
    change(
        312,
        "optin",
        0,
        vec![member("api", 41), member("db", 43)],
        false,
    );
    let t = db_now();
    let optin = Policy {
        owner: owner.into(),
        runner: actor.into(),
        project: Project {
            name: "optin".into(),
            revision: 1,
            members: vec![member("api", 41), member("db", 43)],
        },
        issued_at: t,
        expires_at: t + 120,
        endpoints: [(41, &host_a), (43, &host_b)]
            .into_iter()
            .map(|(n, host)| Endpoint {
                cell_id: cell(n),
                host: host.clone(),
                generation: 1,
                expires_at: t + 180,
            })
            .collect(),
        rules: vec![rule("api", "db", 5432)],
    };
    assert_eq!(relay(&optin), Ok(false));
    change(313, "optin", 1, Vec::new(), true);
    // A retired project refuses.
    assert_eq!(relay(&mixed), Ok(false));
}
