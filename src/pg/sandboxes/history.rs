//! Member-visible operations and the ledger's expected boot generation.
//! The caller must separately confirm the current lease and state with the worker.
use super::{Error, LIMIT, WORKSPACE_AGENT_LIMIT, WorkspaceAgent, Writer, cell_id, query_owned};
use cells_core::compute::label;
use serde::Serialize;
use std::collections::BTreeSet;

const EVENT_LIMIT: usize = 20;

/// Internal lookup result. The host and launch key must stay in the controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct History {
    pub agent: String,
    pub cell_id: String,
    pub name: String,
    pub host: String,
    pub launch_key: String,
    pub created_at: u64,
    pub observed_at: u64,
    pub running: Option<u64>,
    pub events: Vec<Event>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Event {
    pub at: u64,
    pub verb: String,
    pub state: String,
}

// query_owned established a unique, successful create/run for this key in
// the same snapshot. Including it in the aggregate counts run as one boot
// and create as zero. As in pg/live.rs, only confirmed starts and stops on
// the same host may follow it. Check all actors and unresolved launches by name.
const LIFECYCLE: &str = "
    WITH lifecycle AS (
        SELECT max(seq) FILTER (WHERE request_id=$1) AS launch_seq,
               min(seq) AS first_seq, max(seq) AS last_seq,
               max(seq) FILTER (WHERE verb IN ('run','start')) AS last_boot,
               count(*) FILTER (WHERE verb IN ('run','start')) AS boots,
               bool_and(state='ok' AND host IS NOT DISTINCT FROM $3
                   AND (verb IN ('start','stop') OR
                        (verb IN ('create','run') AND request_id=$1
                         AND launch_name IS NOT DISTINCT FROM $4))) AS stable
        FROM operations
        WHERE (cell_id=$2 AND verb IN ('create','run','clone','start','stop','delete'))
           OR (cell_id IS NULL AND launch_name=$4 AND verb IN ('create','run','clone'))
    )
    SELECT launch_seq, floor(extract(epoch FROM clock_timestamp()))::bigint,
           CASE WHEN stable AND first_seq=launch_seq AND last_seq=last_boot THEN boots END
    FROM lifecycle";

// Filter before the lookahead so even the truncation bit is runner-scoped.
const EVENTS: &str = "
    SELECT floor(extract(epoch FROM started_at))::bigint, verb, state
    FROM operations
    WHERE actor=$1 AND host=$2 AND cell_id=$3 AND seq >= $4
      AND verb IN ('create','run','start','stop','delete','exec','put','get')
      AND state IN ('dispatched','ok','unconfirmed')
    ORDER BY seq DESC LIMIT $5";

fn nonnegative(value: i64) -> Result<u64, Error> {
    u64::try_from(value).map_err(|_| Error::Unavailable)
}

impl Writer {
    /// The caller has authenticated the member and selected its dedicated
    /// runners. A missing or foreign assignment has the same result.
    pub fn cell_history(
        &self,
        owner: &str,
        agents: &[WorkspaceAgent],
        cell: &str,
    ) -> Result<Option<History>, Error> {
        if !label(owner) || owner == "operator" || agents.len() > WORKSPACE_AGENT_LIMIT {
            return Err(Error::Unavailable);
        }
        let mut names = BTreeSet::new();
        for agent in agents {
            if !label(&agent.name)
                || agent.name == "operator"
                || agent.name == owner
                || !(1..=LIMIT as u16).contains(&agent.quota)
                || !names.insert(agent.name.as_str())
            {
                return Err(Error::Unavailable);
            }
        }
        if !cell_id(cell) {
            return Err(Error::Invalid);
        }
        let actors: Vec<_> = names.into_iter().collect();
        self.1.snapshot(|tx| {
            let Some(owned) = query_owned(tx, &actors, false)?
                .into_iter()
                .find(|c| c.id == cell)
            else {
                return Ok(None);
            };
            let row = tx.query_one(
                LIFECYCLE,
                &[&owned.request_id, &owned.id, &owned.host, &owned.name],
            )?;
            let launch_seq: i64 = row.try_get(0)?;
            let observed_at = nonnegative(row.try_get(1)?)?;
            let running = row
                .try_get::<_, Option<i64>>(2)?
                .map(nonnegative)
                .transpose()?;
            let limit = (EVENT_LIMIT + 1) as i64;
            let rows = tx.query(
                EVENTS,
                &[&owned.actor, &owned.host, &owned.id, &launch_seq, &limit],
            )?;
            let truncated = rows.len() > EVENT_LIMIT;
            let mut events = Vec::with_capacity(rows.len().min(EVENT_LIMIT));
            for row in rows.iter().take(EVENT_LIMIT) {
                events.push(Event {
                    at: nonnegative(row.try_get(0)?)?,
                    verb: row.try_get(1)?,
                    state: row.try_get(2)?,
                });
            }
            Ok(Some(History {
                agent: owned.actor,
                cell_id: owned.id,
                name: owned.name,
                host: owned.host,
                launch_key: owned.request_id,
                created_at: nonnegative(owned.created_at)?,
                observed_at,
                running,
                events,
                truncated,
            }))
        })
    }
}

#[cfg(test)]
pub(crate) fn test_history(writer: &Writer) {
    use super::super::{Launch, claim, finish};
    use super::name_for;
    use postgres::types::ToSql;
    use serde_json::json;

    // The disposable PG harness runs these checks serially. Its reader pool
    // reuses the first idle session. Isolate both sessions and the audit trigger
    // from the other fixtures, including operations by the shared operator.
    let reader_path = |sql: &str| {
        writer
            .1
            .snapshot(|tx| {
                tx.batch_execute(sql)?;
                Ok(())
            })
            .unwrap();
    };
    {
        let mut db = writer.0.lock().unwrap();
        db.batch_execute("CREATE SCHEMA rc39_history; SET search_path TO rc39_history")
            .unwrap();
        db.batch_execute(include_str!("../../ledger.sql")).unwrap();
    }
    reader_path("SET search_path TO rc39_history");

    const OWNER: &str = "hist-alice";
    const RUNNER: &str = "hist-alpha";
    const PEER: &str = "hist-beta";
    const FOREIGN: &str = "hist-bob-runner";
    const HOST: &str = "hist-east";
    let agent = |name: &str, quota| WorkspaceAgent {
        name: name.into(),
        quota,
    };
    let agents = [agent(PEER, 2), agent(RUNNER, 1)];
    let read = |cell: &str| writer.cell_history(OWNER, &agents, cell);
    let history = |cell: &str| read(cell).unwrap().unwrap();
    let execute = |sql: &str, params: &[&(dyn ToSql + Sync)]| {
        assert_eq!(writer.0.lock().unwrap().execute(sql, params).unwrap(), 1);
    };
    let audit = || -> (u64, [i64; 4]) {
        let row = writer
            .0
            .lock()
            .unwrap()
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint,
                    (SELECT count(*) FROM operations), (SELECT count(*) FROM activity),
                    (SELECT count(*) FROM ownership), (SELECT count(*) FROM assignments)",
                &[],
            )
            .unwrap();
        (
            u64::try_from(row.get::<_, i64>(0)).unwrap(),
            [row.get(1), row.get(2), row.get(3), row.get(4)],
        )
    };
    let key = |n: u32| format!("39ce{n:08x}{}", "a".repeat(20));
    let cid = |n: u32| format!("c-39ce{n:028x}");
    let seed = |n, actor: &str, verb: &str, recorded: Option<&str>| {
        let (key, cell) = (key(n), cid(n));
        let mut db = writer.0.lock().unwrap();
        let launch = recorded.map(|name| Launch {
            name,
            network: "none",
        });
        claim(&mut db, &key, actor, 16, verb, None, None, launch).unwrap();
        db.execute(
            "UPDATE operations SET started_at=to_timestamp(1700000000.95) WHERE request_id=$1",
            &[&key],
        )
        .unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES($1,$2,$3)",
            &[&name_for(&key), &HOST, &cell],
        )
        .unwrap();
        finish(&mut db, &key, Some(HOST), Some(&cell), "ok", false, None).unwrap();
        cell
    };
    let launch = |n, actor: &str, verb: &str| seed(n, actor, verb, Some(&name_for(&key(n))));
    // Deliberately decreasing timestamps make a time-ordered page fail.
    let mut serial = 1000_u32;
    let mut op = |cell: &str, actor: &str, host: Option<&str>, verb: &str, state: &str| {
        serial += 1;
        let at = 1_700_010_000 - serial;
        execute(
            "INSERT INTO operations(request_id,actor,host,cell_id,verb,state,started_at)
             VALUES($1,$2,$3,$4,$5,$6,to_timestamp($7))",
            &[
                &key(serial),
                &actor,
                &host,
                &cell,
                &verb,
                &state,
                &(f64::from(at) + 0.95),
            ],
        );
        Event {
            at: at.into(),
            verb: verb.into(),
            state: state.into(),
        }
    };

    // Neither a matching operation before this launch nor another principal
    // (including a second owned runner) can contribute to the visible page.
    op(&cid(1), RUNNER, Some(HOST), "exec", "ok");
    let run = launch(1, RUNNER, "run");
    let cold = launch(2, RUNNER, "create");
    let foreign = launch(3, FOREIGN, "run");
    for actor in [OWNER, PEER, FOREIGN, "operator"] {
        op(&run, actor, Some(HOST), "exec", "ok");
    }
    op(&run, RUNNER, Some("hist-west"), "put", "ok");
    op(&run, RUNNER, None, "get", "ok");
    op(&run, RUNNER, Some(HOST), "tty", "ok");
    op(&cold, RUNNER, Some(HOST), "exec", "ok");
    let (before, counts) = audit();
    assert_eq!(read(&foreign), Ok(None));
    assert_eq!(read(&cid(999)), Ok(None));
    assert_eq!(writer.cell_history(OWNER, &[], &run), Ok(None));
    let bob = [agent(FOREIGN, 1)];
    assert_eq!(writer.cell_history("hist-bob", &bob, &run), Ok(None));
    assert!(
        writer
            .cell_history("hist-bob", &bob, &foreign)
            .unwrap()
            .is_some()
    );
    let initial = history(&run);
    let (after, unchanged) = audit();
    assert_eq!(counts, unchanged);
    assert!((before..=after).contains(&initial.observed_at));
    assert_eq!(initial.agent, RUNNER);
    assert_eq!(initial.cell_id, run);
    assert_eq!(initial.name, name_for(&key(1)));
    assert_eq!(initial.host, HOST);
    assert_eq!(initial.launch_key, key(1));
    assert_eq!(initial.created_at, 1_700_000_000);
    assert_eq!(initial.running, Some(1));
    assert!(!initial.truncated);
    assert_eq!(
        serde_json::to_value(&initial.events).unwrap(),
        json!([{"at":1700000000,"verb":"run","state":"ok"}])
    );

    // A create needs its first start. Other actors' transitions still count.
    let created = history(&cold);
    assert_eq!(created.running, None);
    assert_eq!(created.events.last().unwrap().verb, "create");
    let start = op(&cold, RUNNER, Some(HOST), "start", "ok");
    let started = history(&cold);
    assert_eq!(started.running, Some(1));
    assert_eq!(started.events[0], start);
    let stop = op(&cold, RUNNER, Some(HOST), "stop", "ok");
    assert_eq!(history(&cold).running, None);
    op(&cold, "operator", Some(HOST), "start", "ok");
    let restarted = history(&cold);
    assert_eq!(restarted.running, Some(2));
    assert_eq!(restarted.events[0], stop);
    op(&run, "operator", Some(HOST), "stop", "ok");
    assert_eq!(history(&run).running, None);
    op(&run, PEER, Some(HOST), "start", "ok");
    assert_eq!(history(&run).running, Some(2));

    // Only a 21st eligible event sets truncated. The hidden lifecycle and
    // launch can be older than the entire page without losing the generation.
    let mut expected = initial.events;
    for (verb, state) in [
        ("put", "unconfirmed"),
        ("get", "dispatched"),
        ("exec", "ok"),
    ] {
        expected.insert(0, op(&run, RUNNER, Some(HOST), verb, state));
    }
    while expected.len() < 20 {
        expected.insert(0, op(&run, RUNNER, Some(HOST), "get", "ok"));
    }
    op(&run, FOREIGN, Some(HOST), "exec", "ok");
    op(&run, RUNNER, Some(HOST), "snapshot", "ok");
    let full = history(&run);
    assert_eq!(full.events, expected);
    assert!(!full.truncated);
    expected.insert(0, op(&run, RUNNER, Some(HOST), "put", "ok"));
    expected.truncate(20);
    let page = history(&run);
    assert_eq!(page.events, expected);
    assert!(page.truncated);
    assert_eq!(page.running, Some(2));

    // A later success cannot repair ambiguous transitions, even hidden ones.
    for (n, host, verb, state) in [
        (4, Some(HOST), "stop", "dispatched"),
        (5, Some(HOST), "start", "unconfirmed"),
        (6, Some("hist-west"), "stop", "ok"),
        (7, None, "start", "ok"),
        (8, Some(HOST), "clone", "ok"),
        (9, Some(HOST), "run", "unconfirmed"),
    ] {
        let cell = launch(n, PEER, "run");
        op(&cell, "operator", host, verb, state);
        op(&cell, "operator", Some(HOST), "start", "ok");
        let ambiguous = history(&cell);
        assert_eq!(ambiguous.running, None, "case {n}");
        assert_eq!(ambiguous.events.len(), 1);
        op(&cell, "operator", Some(HOST), "delete", "ok");
        assert_eq!(read(&cell), Ok(None));
    }
    op(&cid(10), RUNNER, Some(HOST), "stop", "ok");
    let early = launch(10, RUNNER, "run");
    assert_eq!(history(&early).running, None);
    assert_eq!(history(&early).events.len(), 1);
    let legacy = seed(11, PEER, "run", None);
    let mismatch = seed(12, PEER, "run", Some("another-name"));
    assert_eq!(history(&legacy).running, None);
    assert_eq!(history(&mismatch).running, None);
    let reserved = launch(13, PEER, "run");
    execute(
        "INSERT INTO operations(request_id,actor,verb,state,launch_name)
         VALUES($1,'operator','clone','dispatched',$2)",
        &[&key(14), &name_for(&key(13))],
    );
    assert_eq!(history(&reserved).running, None);
    // Even the same name and host cannot substitute for the exact launch key.
    let duplicate = launch(16, PEER, "run");
    execute(
        "INSERT INTO operations(request_id,actor,host,cell_id,verb,state,launch_name)
         VALUES($1,'operator',$2,$3,'run','ok',$4)",
        &[&key(17), &HOST, &duplicate, &name_for(&key(16))],
    );
    let ambiguous = history(&duplicate);
    assert_eq!(ambiguous.running, None);
    assert_eq!(ambiguous.events.len(), 1);
    let pending = op(&cold, RUNNER, Some(HOST), "delete", "dispatched");
    assert_eq!(history(&cold).events[0], pending);
    assert_eq!(history(&cold).running, None);
    op(&cold, RUNNER, Some(HOST), "delete", "ok");
    assert_eq!(read(&cold), Ok(None));

    // Drift at any part of the assignment join revokes visibility. Expiry
    // releases ownership even if the same reservation later reappears.
    execute(
        "UPDATE assignments SET host='hist-west' WHERE id=$1",
        &[&run],
    );
    assert_eq!(read(&run), Ok(None));
    execute(
        "UPDATE assignments SET host=$2,name='other' WHERE id=$1",
        &[&run, &HOST],
    );
    assert_eq!(read(&run), Ok(None));
    execute(
        "UPDATE assignments SET name=$2,id=$3 WHERE id=$1",
        &[&run, &name_for(&key(1)), &cid(15)],
    );
    assert_eq!(read(&run), Ok(None));
    assert_eq!(read(&cid(15)), Ok(None));
    execute("DELETE FROM assignments WHERE id=$1", &[&cid(15)]);
    execute(
        "UPDATE ownership SET released_at=clock_timestamp() WHERE cell_id=$1",
        &[&run],
    );
    execute(
        "INSERT INTO assignments(name,host,id) VALUES($1,$2,$3)",
        &[&name_for(&key(1)), &HOST, &run],
    );
    assert_eq!(read(&run), Ok(None));
    execute(
        "UPDATE operations SET state='unconfirmed' WHERE request_id=$1",
        &[&key(13)],
    );
    assert_eq!(read(&reserved), Ok(None));

    // Invalid roster entries fail the whole lookup, even for a valid runner.
    for bad in [
        agent("operator", 1),
        agent(OWNER, 1),
        agent("bad name", 1),
        agent(PEER, 0),
        agent(PEER, LIMIT as u16 + 1),
        agent(RUNNER, 2),
    ] {
        assert_eq!(
            writer.cell_history(OWNER, &[agent(RUNNER, 1), bad], &early),
            Err(Error::Unavailable)
        );
    }
    let many: Vec<_> = (0..=WORKSPACE_AGENT_LIMIT)
        .map(|n| agent(&format!("hist-r{n}"), 1))
        .collect();
    assert_eq!(
        writer.cell_history(OWNER, &many, &early),
        Err(Error::Unavailable)
    );
    for owner in ["operator", "bad owner"] {
        assert_eq!(
            writer.cell_history(owner, &agents, &early),
            Err(Error::Unavailable)
        );
    }
    assert_eq!(read("c-short"), Err(Error::Invalid));

    // A quota can be lowered after launch. The hard per-runner bound still
    // applies to the entire assignment set, even when the first row matches.
    let crowded = [agent("hist-crowded", 1)];
    for n in 0..LIMIT {
        launch(100 + n as u32, "hist-crowded", "run");
    }
    let first = cid(100);
    let lookup = || writer.cell_history(OWNER, &crowded, &first);
    assert!(lookup().unwrap().is_some());
    launch(100 + LIMIT as u32, "hist-crowded", "run");
    assert_eq!(lookup(), Err(Error::Unavailable));

    // Reject negative seconds on either a visible event or an owned launch.
    op(&early, RUNNER, Some(HOST), "exec", "ok");
    execute(
        "UPDATE operations SET started_at=to_timestamp(-0.1) WHERE cell_id=$1 AND verb='exec'",
        &[&early],
    );
    assert_eq!(read(&early), Err(Error::Unavailable));
    execute(
        "UPDATE operations SET started_at=to_timestamp(-0.1) WHERE request_id=$1",
        &[&key(11)],
    );
    assert_eq!(read(&legacy), Err(Error::Unavailable));
    assert!(
        writer
            .cell_history("hist-bob", &bob, &foreign)
            .unwrap()
            .is_some()
    );

    reader_path("RESET search_path");
    writer
        .0
        .lock()
        .unwrap()
        .batch_execute("RESET search_path; DROP SCHEMA rc39_history CASCADE")
        .unwrap();
}
