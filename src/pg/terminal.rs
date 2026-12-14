//! Ledger gate for a dedicated runner's interactive agent terminal.
//!
//! Resolves the caller's own confirmed sandbox from one read-only
//! repeatable-read snapshot on the writer session, records the exchange as an
//! ordinary `tty` operation and re-reads the same facts before confirming the
//! reply. No terminal bytes and no guest session key reach the ledger.
//!
//! IMPORTANT: the ledger holds no authoritative VM generation or running
//! state. A resolved target confirms ledger consistency only. The `send`
//! callback MUST still verify the named sandbox, its generation and its
//! network against a fresh trusted worker observation before any guest I/O.
use super::{Approval, Writer, cell_id, claim, finish, id};
use cells_core::compute::label;
use postgres::{Client, IsolationLevel};
use serde_json::{Value, json};

/// The only actions this path forwards. The legacy `open`/`io`/`close`
/// terminal verbs never match.
const ACTIONS: [&str; 5] = [
    "agent-open",
    "agent-input",
    "agent-resize",
    "agent-close",
    "agent-read",
];

/// What the ledger says the worker must still be running.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    host: String,
    name: String,
    network: &'static str,
}

/// Malformed rows and read failures are `Err`; any refusal is `Ok(None)`.
fn resolve(
    db: &mut Client,
    actor: &str,
    cid: &str,
    generation: u64,
    approval: Approval,
) -> Result<Option<Target>, ()> {
    let mut tx = db
        .build_transaction()
        .read_only(true)
        .isolation_level(IsolationLevel::RepeatableRead)
        .start()
        .map_err(drop)?;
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
             WHERE cell_id = $1 AND verb IN ('stop', 'start', 'delete')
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
        if verb == "delete"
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
    tx.commit().map_err(drop)?;
    Ok((online && boots == generation).then_some(Target {
        host,
        name,
        network,
    }))
}

/// Keep only a short plain reason. Never relay a worker or guest body.
fn sanitized(e: &Value) -> Value {
    let text = e["error"]
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 96
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-' | b';' | b',')
                })
        })
        .unwrap_or("terminal request failed");
    json!({ "error": text })
}

impl Writer {
    /// One agent terminal exchange with the caller's own confirmed sandbox.
    /// `Ok(None)` means no authorized destination and leaves no ledger row.
    /// The operator, the legacy terminal verbs and a combined approval never
    /// pass. Never hold the writer mutex or a transaction across `send`,
    /// which receives the assigned host, the command, the expected sandbox
    /// name and the expected launch network.
    pub fn terminal(
        &self,
        actor: &str,
        key: &str,
        command: &[&str],
        approval: Approval,
        send: impl FnOnce(&str, &[&str], &str, &str) -> Result<Value, Value>,
    ) -> Result<Option<Value>, Value> {
        let ["tty", reference, action, guest, ..] = command else {
            return Ok(None);
        };
        let Some((cid, generation_text)) = reference.split_once('@') else {
            return Ok(None);
        };
        let Some(generation) = generation_text
            .parse::<u64>()
            .ok()
            .filter(|g| *g > 0 && g.to_string() == generation_text)
        else {
            return Ok(None);
        };
        // Only the operator holds both approvals, and it has no path here.
        if !ACTIONS.contains(action)
            || !cell_id(cid)
            || !id(guest)
            || !id(key)
            || !label(actor)
            || actor == "operator"
            || (approval.internet && approval.project)
        {
            return Ok(None);
        }
        let unavailable = || json!({"error":"ledger unavailable; verify outcome","request_id":key});
        let target = {
            let mut db = self.0.lock().map_err(|_| unavailable())?;
            Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
            let Some(target) =
                resolve(&mut db, actor, cid, generation, approval).map_err(|()| unavailable())?
            else {
                return Ok(None);
            };
            claim(
                &mut db,
                key,
                actor,
                0,
                "tty",
                Some(&target.host),
                Some(cid),
                None,
            )?;
            target
        };
        let mut result = send(&target.host, command, &target.name, target.network)
            .map_err(|e| sanitized(&e))
            .and_then(|v| {
                let generation_matches = match &v["generation"] {
                    Value::Null => true,
                    other => other.as_u64() == Some(generation),
                };
                if v.is_object() && v["id"] == cid && generation_matches {
                    Ok(v)
                } else {
                    Err(json!({"error":"unconfirmed terminal"}))
                }
            });
        let mut db = self.0.lock().map_err(|_| unavailable())?;
        // A reply is confirmed only if the same facts still hold after it.
        if result.is_ok()
            && resolve(&mut db, actor, cid, generation, approval)
                .ok()
                .flatten()
                .as_ref()
                != Some(&target)
        {
            result = Err(json!({"error":"terminal state changed; verify outcome"}));
        }
        let status = if result.is_ok() { "ok" } else { "unconfirmed" };
        finish(
            &mut db,
            key,
            Some(&target.host),
            Some(cid),
            status,
            false,
            None,
        )?;
        let reply = match &mut result {
            Ok(v) | Err(v) => v,
        };
        if reply.is_object() {
            reply["request_id"] = json!(key);
        }
        result.map(Some)
    }
}

#[cfg(test)]
pub(super) fn test_terminal(writer: &Writer) {
    use super::Launch;
    use std::cell::Cell;

    const GUEST: &str = "feedfacefeedfacefeedfacefeedface";
    const PAYLOAD: &str = "c2VjcmV0LXRlcm1pbmFsLWJ5dGVz";
    const OUTPUT: &str = "Z3Vlc3Qtb3V0cHV0LWJ5dGVz";
    let (runner, other) = ("tt-runner", "tt-other");
    let (host_a, host_b) = ("tt-host-a", "tt-host-b");
    let launch_key = |n: u64| format!("{:012x}{}", 0x7a000 + n, "e".repeat(20));
    let op = |n: u64| format!("{:032x}", 0x7b000 + n);
    let cell = |n: u64| format!("c-{:032x}", 0x7c000 + n);
    let sname = |n: u64| format!("sandbox-{}", &launch_key(n)[..12]);
    let next = Cell::new(1000_u64);
    let fresh = || {
        next.set(next.get() + 1);
        op(next.get())
    };
    let scalar = |sql: &str, arg: &str| -> i64 {
        writer
            .0
            .lock()
            .unwrap()
            .query_one(sql, &[&arg])
            .unwrap()
            .get(0)
    };
    let operations = || {
        scalar(
            "SELECT count(*) FROM operations WHERE $1::text IS NOT NULL",
            "",
        )
    };
    let state = |k: &str| -> Option<String> {
        writer
            .0
            .lock()
            .unwrap()
            .query_opt(
                "SELECT state FROM operations WHERE request_id=$1 AND verb='tty'",
                &[&k],
            )
            .unwrap()
            .map(|r| r.get(0))
    };
    let launch = |actor: &str, n: u64, verb: &str, host: &str, network: Option<&str>| {
        let (k, c, name) = (launch_key(n), cell(n), sname(n));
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
        finish(&mut db, &k, Some(host), Some(&c), "ok", false, None).unwrap();
    };
    let lifecycle = |actor: &str, op_id: u64, verb: &str, host: &str, cid: &str, state: &str| {
        let k = op(op_id);
        let mut db = writer.0.lock().unwrap();
        claim(&mut db, &k, actor, 16, verb, Some(host), Some(cid), None).unwrap();
        if state != "dispatched" {
            finish(&mut db, &k, Some(host), Some(cid), state, false, None).unwrap();
        }
    };
    let forget = |op_id: u64| {
        writer
            .0
            .lock()
            .unwrap()
            .execute("DELETE FROM operations WHERE request_id=$1", &[&op(op_id)])
            .unwrap();
    };
    #[allow(clippy::too_many_arguments)]
    fn call(
        writer: &Writer,
        actor: &str,
        key: &str,
        cid: &str,
        generation: &str,
        action: &str,
        approval: Approval,
        send: impl FnOnce(&str, &[&str], &str, &str) -> Result<Value, Value>,
    ) -> Result<Option<Value>, Value> {
        let reference = format!("{cid}@{generation}");
        writer.terminal(
            actor,
            key,
            &["tty", &reference, action, GUEST, PAYLOAD],
            approval,
            send,
        )
    }
    let denied = |actor: &str, n: u64, generation: &str, approval: Approval| {
        let (k, before) = (fresh(), operations());
        assert_eq!(
            call(
                writer,
                actor,
                &k,
                &cell(n),
                generation,
                "agent-input",
                approval,
                |_, _, _, _| panic!("dispatched a refused terminal"),
            ),
            Ok(None),
            "{actor} cell {n}@{generation} {approval:?}"
        );
        assert_eq!(state(&k), None);
        assert_eq!(operations(), before);
    };
    let allowed = |n: u64, generation: &str, approval: Approval, host: &str, network: &str| {
        let (k, cid) = (fresh(), cell(n));
        let reply = call(
            writer,
            runner,
            &k,
            &cid,
            generation,
            "agent-read",
            approval,
            |h, args, name, net| {
                assert_eq!((h, name, net), (host, sname(n).as_str(), network));
                let reference = format!("{cid}@{generation}");
                assert_eq!(args[..4], ["tty", reference.as_str(), "agent-read", GUEST]);
                // Intent is durable and no lock is held across the worker.
                assert!(writer.0.try_lock().is_ok());
                assert_eq!(state(&k).as_deref(), Some("dispatched"));
                Ok(json!({"id":cid,"data":OUTPUT}))
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(reply, json!({"id":cid,"data":OUTPUT,"request_id":k}));
        assert_eq!(state(&k).as_deref(), Some("ok"));
        k
    };
    let internet = Approval::from(true);
    let project = Approval {
        internet: false,
        project: true,
    };
    let every = [Approval::NONE, internet, project, Approval::OPERATOR];

    launch(runner, 1, "run", host_a, Some("none"));
    launch(runner, 2, "run", host_a, Some("internet"));
    launch(runner, 3, "run", host_b, Some("project"));
    launch(runner, 4, "create", host_a, Some("none"));
    for (n, network) in [
        (5, Some("private")),
        (6, Some("packages")),
        (7, Some("inherited")),
        (8, Some("invalid")),
        (9, None),
    ] {
        launch(runner, n, "run", host_a, network);
    }

    // Success: exact host, name and network; one confirmed `tty` row.
    let done = allowed(1, "1", Approval::NONE, host_a, "none");
    let recorded: i64 = writer
        .0
        .lock()
        .unwrap()
        .query_one(
            "SELECT count(*) FROM operations WHERE request_id=$1 AND verb='tty' AND actor=$2
             AND host=$3 AND cell_id=$4 AND state='ok' AND network IS NULL AND launch_name IS NULL",
            &[&done, &runner, &host_a, &cell(1)],
        )
        .unwrap()
        .get(0);
    assert_eq!(recorded, 1);
    // Replay: a recorded key is never dispatched again.
    let replay = call(
        writer,
        runner,
        &done,
        &cell(1),
        "1",
        "agent-read",
        Approval::NONE,
        |_, _, _, _| panic!("replayed"),
    )
    .unwrap_err();
    assert_eq!(replay["error"], "request already recorded; check events");
    assert_eq!(state(&done).as_deref(), Some("ok"));
    // An unrestricted sandbox does not need, but tolerates, one approval.
    allowed(1, "1", internet, host_a, "none");
    allowed(1, "1", project, host_a, "none");

    // Denial: each restricted network needs exactly its own approval, and
    // the combined operator approval never passes.
    allowed(2, "1", internet, host_a, "internet");
    allowed(3, "1", project, host_b, "project");
    for approval in [Approval::NONE, project, Approval::OPERATOR] {
        denied(runner, 2, "1", approval);
    }
    for approval in [Approval::NONE, internet, Approval::OPERATOR] {
        denied(runner, 3, "1", approval);
    }
    denied(runner, 1, "1", Approval::OPERATOR);
    // Wrong networks: private, packages, inherited, invalid and legacy NULL.
    for n in 5..=9 {
        for approval in every {
            denied(runner, n, "1", approval);
        }
    }

    // Ownership: another runner, the operator and an unknown Cell.
    for approval in every {
        denied(other, 1, "1", approval);
        denied("operator", 1, "1", approval);
        denied(runner, 99, "1", approval);
    }

    // Only the agent actions on a canonical positive generation pass.
    let before = operations();
    let good = format!("{}@1", cell(1));
    let refuse = |command: &[&str]| {
        assert_eq!(
            writer.terminal(
                runner,
                &fresh(),
                command,
                Approval::NONE,
                |_, _, _, _| panic!()
            ),
            Ok(None),
            "{command:?}"
        );
    };
    for action in ["open", "io", "close", "agent-exec", "AGENT-OPEN", ""] {
        refuse(&["tty", &good, action, GUEST, PAYLOAD]);
    }
    for verb in ["put", "get", "exec", "start", "request"] {
        refuse(&[verb, &good, "agent-open", GUEST]);
    }
    for generation in ["0", "01", "+1", "-1", "", "1 ", "18446744073709551616"] {
        refuse(&[
            "tty",
            &format!("{}@{generation}", cell(1)),
            "agent-open",
            GUEST,
        ]);
    }
    refuse(&["tty", &cell(1), "agent-open", GUEST]);
    refuse(&["tty", &good.to_uppercase(), "agent-open", GUEST]);
    refuse(&["tty", &good, "agent-open", "short"]);
    refuse(&["tty", &good, "agent-open", &GUEST.to_uppercase()]);
    refuse(&["tty", &good, "agent-open"]);
    refuse(&["tty", "open", GUEST, "24", "80"]);
    assert_eq!(
        writer.terminal(
            runner,
            "not-a-key",
            &["tty", &good, "agent-open", GUEST],
            Approval::NONE,
            |_, _, _, _| panic!()
        ),
        Ok(None)
    );
    assert_eq!(operations(), before);

    // Stale generation: ahead of the ledger, and created but never started.
    denied(runner, 1, "2", Approval::NONE);
    denied(runner, 4, "1", Approval::NONE);
    lifecycle(runner, 1, "start", host_a, &cell(4), "ok");
    allowed(4, "1", Approval::NONE, host_a, "none");
    denied(runner, 4, "2", Approval::NONE);

    // Ambiguous transitions: pending or unconfirmed stop, start and delete.
    for (op_id, verb, status) in [
        (10, "stop", "dispatched"),
        (11, "stop", "unconfirmed"),
        (12, "start", "dispatched"),
        (13, "start", "unconfirmed"),
        (14, "delete", "dispatched"),
        (15, "delete", "unconfirmed"),
    ] {
        lifecycle(runner, op_id, verb, host_a, &cell(1), status);
        for generation in ["1", "2"] {
            denied(runner, 1, generation, Approval::NONE);
        }
        forget(op_id);
    }
    // A confirmed transition recorded for another host is drift.
    lifecycle(runner, 16, "stop", host_b, &cell(1), "ok");
    denied(runner, 1, "1", Approval::NONE);
    forget(16);
    lifecycle(runner, 17, "start", host_b, &cell(1), "ok");
    denied(runner, 1, "2", Approval::NONE);
    forget(17);
    allowed(1, "1", Approval::NONE, host_a, "none");

    // Stop/start: offline refuses, a restart retires the old generation,
    // including one stopped by the operator.
    lifecycle("operator", 20, "stop", host_a, &cell(1), "ok");
    denied(runner, 1, "1", Approval::NONE);
    denied(runner, 1, "2", Approval::NONE);
    lifecycle(runner, 21, "start", host_a, &cell(1), "ok");
    denied(runner, 1, "1", Approval::NONE);
    denied(runner, 1, "3", Approval::NONE);
    allowed(1, "2", Approval::NONE, host_a, "none");

    // A transition that appears while the worker is busy voids the reply.
    let k = fresh();
    let raced = call(
        writer,
        runner,
        &k,
        &cell(1),
        "2",
        "agent-input",
        Approval::NONE,
        |_, _, _, _| {
            lifecycle(runner, 22, "stop", host_a, &cell(1), "dispatched");
            Ok(json!({"id":cell(1),"data":OUTPUT}))
        },
    )
    .unwrap_err();
    assert_eq!(
        raced,
        json!({"error":"terminal state changed; verify outcome","request_id":k})
    );
    assert_eq!(state(&k).as_deref(), Some("unconfirmed"));
    forget(22);

    // Replies: the exact Cell ID and, if present, the exact generation.
    for reply in [
        json!({"id":cell(2),"data":OUTPUT}),
        json!({"data":OUTPUT}),
        json!([cell(1)]),
        json!({"id":cell(1),"generation":1}),
        json!({"id":cell(1),"generation":"2"}),
    ] {
        let k = fresh();
        let refused = call(
            writer,
            runner,
            &k,
            &cell(1),
            "2",
            "agent-read",
            Approval::NONE,
            |_, _, _, _| Ok(reply),
        )
        .unwrap_err();
        assert_eq!(
            refused,
            json!({"error":"unconfirmed terminal","request_id":k})
        );
        assert_eq!(state(&k).as_deref(), Some("unconfirmed"));
    }
    let k = fresh();
    let confirmed = call(
        writer,
        runner,
        &k,
        &cell(1),
        "2",
        "agent-read",
        Approval::NONE,
        |_, _, _, _| Ok(json!({"id":cell(1),"generation":2})),
    );
    assert_eq!(
        confirmed,
        Ok(Some(json!({"id":cell(1),"generation":2,"request_id":k})))
    );
    // Errors are reduced to a short plain reason and recorded unconfirmed.
    for (error, text) in [
        (json!({"error":"host busy","data":OUTPUT}), "host busy"),
        (
            json!({"error":format!("bad {OUTPUT}\n"),"id":cell(1)}),
            "terminal request failed",
        ),
        (json!({"error":"x".repeat(97)}), "terminal request failed"),
        (json!(OUTPUT), "terminal request failed"),
    ] {
        let k = fresh();
        let failed = call(
            writer,
            runner,
            &k,
            &cell(1),
            "2",
            "agent-read",
            Approval::NONE,
            |_, _, _, _| Err(error),
        )
        .unwrap_err();
        assert_eq!(failed, json!({"error":text,"request_id":k}));
        assert_eq!(state(&k).as_deref(), Some("unconfirmed"));
    }

    // Drift: a moved assignment, a renamed assignment and a second launch
    // naming the Cell or reserving its name.
    let set_host = |host: &str| {
        writer
            .0
            .lock()
            .unwrap()
            .execute(
                "UPDATE assignments SET host=$2 WHERE id=$1",
                &[&cell(2), &host],
            )
            .unwrap();
    };
    set_host(host_b);
    denied(runner, 2, "1", internet);
    set_host(host_a);
    allowed(2, "1", internet, host_a, "internet");
    {
        let mut db = writer.0.lock().unwrap();
        let name = sname(2);
        let rec = Some(Launch {
            network: "none",
            name: name.as_str(),
        });
        claim(&mut db, &op(30), runner, 16, "run", None, None, rec).unwrap();
        finish(
            &mut db,
            &op(30),
            Some(host_a),
            None,
            "unconfirmed",
            false,
            None,
        )
        .unwrap();
    }
    denied(runner, 2, "1", internet);
    // Remove the disposable launch reservation before its parent operation.
    assert_eq!(
        writer
            .0
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM ownership WHERE request_id=$1 AND cell_id IS NULL",
                &[&op(30)],
            )
            .unwrap(),
        1
    );
    forget(30);
    lifecycle(runner, 31, "clone", host_a, &cell(2), "ok");
    denied(runner, 2, "1", internet);
    forget(31);
    allowed(2, "1", internet, host_a, "internet");
    let rename = |from: &str, to: &str| {
        writer
            .0
            .lock()
            .unwrap()
            .execute(
                "UPDATE assignments SET name=$2 WHERE name=$1",
                &[&from, &to],
            )
            .unwrap();
    };
    rename(&sname(2), "tt-renamed");
    denied(runner, 2, "1", internet);
    rename("tt-renamed", &sname(2));
    allowed(2, "1", internet, host_a, "internet");

    // Released ownership and a confirmed delete end access for good.
    writer
        .0
        .lock()
        .unwrap()
        .execute(
            "UPDATE ownership SET released_at=clock_timestamp() WHERE cell_id=$1",
            &[&cell(3)],
        )
        .unwrap();
    for approval in every {
        denied(runner, 3, "1", approval);
    }
    lifecycle(runner, 40, "delete", host_a, &cell(4), "ok");
    denied(runner, 4, "1", Approval::NONE);

    // No payload storage: neither the guest key nor any terminal bytes.
    for secret in [GUEST, PAYLOAD, OUTPUT] {
        for table in ["operations", "activity", "ownership", "assignments"] {
            assert_eq!(
                scalar(
                    &format!("SELECT count(*) FROM {table} t WHERE strpos(t::text, $1) > 0"),
                    secret
                ),
                0,
                "{table} stored terminal data"
            );
        }
    }
    assert!(
        scalar(
            "SELECT count(*) FROM activity WHERE verb='tty' AND $1::text IS NOT NULL",
            ""
        ) >= 2
    );
}
