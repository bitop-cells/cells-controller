//! Confirm the launch, assignment and boot history in one read-only snapshot.
//! The authenticated worker must separately confirm the current lease and state.
use super::{Approval, id};
use cells_core::compute::label;
use postgres::{Client, IsolationLevel};

/// The allocation the worker must still hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Target {
    pub(super) launch_key: String,
    pub(super) host: String,
    pub(super) name: String,
    pub(super) network: &'static str,
}

/// Malformed rows and read failures are `Err`; any refusal is `Ok(None)`.
#[cfg(any(feature = "terminal", feature = "previews", feature = "member"))]
pub(super) fn resolve(
    db: &mut Client,
    actor: &str,
    cid: &str,
    generation: u64,
    approval: Approval,
) -> Result<Option<Target>, ()> {
    power(db, actor, cid, generation, approval, true)
}

pub(super) fn power(
    db: &mut Client,
    actor: &str,
    cid: &str,
    generation: u64,
    approval: Approval,
    running: bool,
) -> Result<Option<Target>, ()> {
    let mut tx = db
        .build_transaction()
        .read_only(true)
        .isolation_level(IsolationLevel::RepeatableRead)
        .start()
        .map_err(drop)?;
    let result = resolve_in(&mut tx, actor, cid, generation, approval, running)?;
    tx.commit().map_err(drop)?;
    Ok(result)
}

/// A stopped Cell needs a confirmed ledger state. Missing ownership, an
/// unconfirmed transition or a different generation can never establish it.
pub(super) fn resolve_in(
    tx: &mut postgres::Transaction<'_>,
    actor: &str,
    cid: &str,
    generation: u64,
    approval: Approval,
    running: bool,
) -> Result<Option<Target>, ()> {
    // The caller's unreleased ownership, its confirmed launch and the current
    // assignment must agree on Cell, host, actor, key and derived name.
    let rows = tx
        .query(
            "SELECT p.seq, p.verb, a.name, a.host, p.request_id, p.network
             FROM ownership o
             JOIN operations p ON p.request_id = o.request_id
                 AND p.actor = o.actor
                 AND p.verb IN ('create', 'run')
                 AND p.state = 'ok'
                 AND p.cell_id = o.cell_id
                 AND p.host = o.host
             JOIN assignments a ON a.id = o.cell_id AND a.host = o.host
             WHERE o.actor = $1
                 AND o.cell_id = $2
                 AND o.released_at IS NULL
                 AND a.name = 'sandbox-' || left(p.request_id, 12)
                 AND p.launch_name = a.name",
            &[&actor, &cid],
        )
        .map_err(drop)?;
    let [launch] = rows.as_slice() else {
        return Ok(None);
    };
    let launch_seq: i64 = launch.try_get(0).map_err(drop)?;
    let launch_verb: String = launch.try_get(1).map_err(drop)?;
    let name: String = launch.try_get(2).map_err(drop)?;
    let host: String = launch.try_get(3).map_err(drop)?;
    let launch_key: String = launch.try_get(4).map_err(drop)?;
    let network: Option<String> = launch.try_get(5).map_err(drop)?;
    if !label(&host) || !id(&launch_key) {
        return Err(());
    }
    // Exactly none, internet or project. Legacy NULL, private, packages,
    // invalid and inherited launches are never reachable here.
    let network = match network.as_deref() {
        Some("none") => "none",
        Some("internet") if approval.internet => "internet",
        Some("project") if approval.project => "project",
        _ => return Ok(None),
    };
    // Any other launch naming this Cell or an unresolved one reserving its
    // name makes the launch network ambiguous.
    let other: bool = tx
        .query_one(
            "SELECT EXISTS(
                 SELECT FROM operations l
                 WHERE l.request_id <> $1
                   AND l.verb IN ('create', 'run', 'clone')
                   AND (l.cell_id = $2 OR (l.cell_id IS NULL AND l.launch_name = $3))
             )",
            &[&launch_key, &cid, &name],
        )
        .map_err(drop)?
        .try_get(0)
        .map_err(drop)?;
    if other {
        return Ok(None);
    }
    let (mut online, mut boots) = match launch_verb.as_str() {
        "run" => (true, 1_u64),
        "create" => (false, 0_u64),
        _ => return Ok(None),
    };
    let lifecycle = tx
        .query(
            "SELECT seq, verb, state, host FROM operations
             WHERE cell_id = $1 AND verb IN ('stop', 'start', 'delete', 'member-delete')
             ORDER BY seq ASC",
            &[&cid],
        )
        .map_err(drop)?;
    for row in lifecycle {
        let seq: i64 = row.try_get(0).map_err(drop)?;
        let verb: String = row.try_get(1).map_err(drop)?;
        let state: String = row.try_get(2).map_err(drop)?;
        let op_host: Option<String> = row.try_get(3).map_err(drop)?;
        // Any delete, any pending or unconfirmed transition, anomalous order
        // or a transition not confirmed on this exact host refuses.
        if matches!(verb.as_str(), "delete" | "member-delete")
            || state != "ok"
            || seq <= launch_seq
            || op_host.as_deref() != Some(host.as_str())
        {
            return Ok(None);
        }
        match verb.as_str() {
            "stop" => online = false,
            "start" => {
                online = true;
                boots = boots.checked_add(1).ok_or(())?;
            }
            _ => return Ok(None),
        }
    }
    Ok(
        (online == running && boots == generation).then_some(Target {
            launch_key,
            host,
            name,
            network,
        }),
    )
}
