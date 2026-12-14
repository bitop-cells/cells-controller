//! Durable tasks are controller-owned. Workers never supply an owner or agent.
//! The writer mutex only covers local database work, never guest execution.
use super::{Writer, cell_id, id};
use cells_core::{compute::label, preview::Preview};
use postgres::{Row, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub owner: String,
    pub agent: String,
    pub expires_at: i64,
    pub plan: Plan,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lease_seconds: Option<u32>,
    pub project: String,
    revision: String,
    sha256: String,
    pub runner: String,
    steps: Vec<String>,
    artifacts: Vec<String>,
    plan_sha256: String,
}
fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
impl Plan {
    /// The one reviewed private service port, bound by the plan digest.
    /// Privileged ports are never a service, whatever a grant file says.
    pub fn service(&self) -> Option<u16> {
        self.service_port.filter(|port| *port >= 1024)
    }
}
impl Grant {
    pub fn active(&self) -> bool {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .is_ok_and(|t| (t.as_secs() as i64) < self.expires_at)
    }
    pub fn valid(&self) -> bool {
        let p = &self.plan;
        let safe = |s: &String| {
            (1..=128).contains(&s.len())
                && s.as_bytes()[0].is_ascii_alphanumeric()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        };
        // Same field order as the approved launcher's Manifest.
        #[derive(Serialize)]
        struct Manifest<'a> {
            revision: &'a str,
            sha256: &'a str,
            runner: &'a str,
            steps: &'a [String],
            artifacts: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            service_port: Option<u16>,
            #[serde(skip_serializing_if = "Option::is_none")]
            max_lease_seconds: Option<u32>,
        }
        let manifest = Manifest {
            revision: &p.revision,
            sha256: &p.sha256,
            runner: &p.runner,
            steps: &p.steps,
            artifacts: &p.artifacts,
            service_port: p.service_port,
            max_lease_seconds: p.max_lease_seconds,
        };
        matches!(
            (p.service_port, p.max_lease_seconds),
            (None | Some(1024..), None) | (None, Some(7200))
        ) && label(&self.owner)
            && label(&self.agent)
            && label(&p.runner)
            && safe(&p.project)
            && (hex(&p.revision, 40) || hex(&p.revision, 64))
            && hex(&p.sha256, 64)
            && (1..=8).contains(&p.steps.len())
            && p.steps
                .iter()
                .all(|s| safe(s) && s.ends_with(".sh") && s.len() <= 100)
            && (1..=4).contains(&p.artifacts.len())
            && p.artifacts
                .iter()
                .all(|s| safe(s) && s != "project" && s != "source.tar.gz")
            && p.artifacts
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == p.artifacts.len()
            && self.expires_at > 0
            && self.expires_at < 253402300800
            && hash(&serde_json::to_vec(&manifest).expect("manifest")) == p.plan_sha256
    }
}

#[derive(Clone, Copy)]
pub enum Access<'a> {
    Member(&'a str),
    Agent(&'a Grant),
    Worker(&'a Grant),
}
#[derive(Debug, PartialEq)]
pub enum Error {
    Invalid,
    Denied,
    Unknown,
    Conflict,
    Full,
    ServiceBusy,
    Unavailable,
}
impl From<postgres::Error> for Error {
    fn from(_: postgres::Error) -> Self {
        Self::Unavailable
    }
}
type Result<T> = std::result::Result<T, Error>;
fn parse<T: serde::de::DeserializeOwned>(body: Value) -> Result<T> {
    serde_json::from_value(body).map_err(|_| Error::Invalid)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    task_id: String,
    plan_sha256: String,
    resources: Preview,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    #[serde(default)]
    cooperative: bool,
    #[serde(default)]
    extended_lease: bool,
    plan_sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    claim_id: String,
    run: String,
    delete: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    claim_id: String,
    step: String,
    sample: Option<Sample>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    index: u8,
    probe: u32,
    log: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Finish {
    claim_id: String,
    report: Value,
}

fn summary(row: &Row) -> Value {
    let mut value = json!({"task_id":row.get::<_,String>("task_id"),"agent":row.get::<_,String>("agent"),
        "project":row.get::<_,String>("project"),"revision":row.get::<_,String>("revision"),
        "state":row.get::<_,String>("state"),"step":row.get::<_,Option<String>>("step"),
        "cleanup":row.get::<_,String>("cleanup"),"created_at":row.get::<_,i64>("created"),
        "updated_at":row.get::<_,i64>("updated")});
    if row.get::<_, bool>("cancel_requested") {
        value["cancel_requested"] = json!(true);
    }
    value
}
fn read(
    tx: &mut Transaction<'_>,
    owner: &str,
    agent: Option<&str>,
    plan: Option<&str>,
    task: Option<&str>,
    before: Option<&str>,
) -> Result<Value> {
    let rows=tx.query("SELECT task_id,agent,project,revision,state,step,cleanup,cancel_requested,
        extract(epoch from created_at)::bigint AS created,extract(epoch from updated_at)::bigint AS updated,
        CASE WHEN $4::text IS NOT NULL AND state='running' AND deadline>now()
             AND expires_at>now() THEN live_log END AS sample,
        had_report AND finished_at <= now()-interval '7 days' AS expired,
        CASE WHEN $4::text IS NOT NULL AND finished_at > now()-interval '7 days' THEN report::text END AS result
        FROM tasks WHERE owner_id=$1 AND ($2::text IS NULL OR agent=$2)
        AND ($3::text IS NULL OR plan_sha256=$3) AND ($4::text IS NULL OR task_id=$4)
        AND ($5::text IS NULL OR (created_at, task_id) < (SELECT created_at,task_id FROM tasks
            WHERE task_id=$5 AND owner_id=$1 AND ($2::text IS NULL OR agent=$2)
            AND ($3::text IS NULL OR plan_sha256=$3)))
        ORDER BY created_at DESC,task_id DESC LIMIT 101",&[&owner,&agent,&plan,&task,&before])?;
    if task.is_none() {
        let mut page = json!({"tasks":rows.iter().take(100).map(summary).collect::<Vec<_>>()});
        if rows.len() > 100 {
            page["next_before"] = json!(rows[99].get::<_, String>("task_id"));
        }
        return Ok(page);
    }
    let row = rows.first().ok_or(Error::Unknown)?;
    let mut details = summary(row);
    if let Some(log) = row.get::<_, Option<String>>("sample") {
        details["live_log"] = json!(log);
    }
    details["report"] = row
        .get::<_, Option<String>>("result")
        .map(|r| serde_json::from_str(&r))
        .transpose()
        .map_err(|_| Error::Unavailable)?
        .unwrap_or(Value::Null);
    details["report_expired"] = json!(row.get::<_, bool>("expired"));
    // The task id is globally unique and the row above was owner-scoped.
    let events = tx.query(
        "SELECT state,step,cleanup,extract(epoch from recorded_at)::bigint,cancel_request
        FROM task_events WHERE task_id=$1 ORDER BY seq DESC LIMIT 32",
        &[&task],
    )?;
    details["events"] = Value::Array(
        events
            .iter()
            .rev()
            .map(|event| {
                let mut entry = json!({
                    "state":event.get::<_,String>(0), "step":event.get::<_,Option<String>>(1),
                    "cleanup":event.get::<_,String>(2), "at":event.get::<_,i64>(3)
                });
                if event.get::<_, bool>(4) {
                    entry["cancel_request"] = json!(true);
                }
                entry
            })
            .collect(),
    );
    Ok(details)
}
fn event(tx: &mut Transaction<'_>, task: &str, actor: &str) -> Result<()> {
    tx.execute(
        "INSERT INTO task_events(task_id,actor,state,step,cleanup)
        SELECT task_id,$2,state,step,cleanup FROM tasks WHERE task_id=$1",
        &[&task, &actor],
    )?;
    Ok(())
}
fn submit(tx: &mut Transaction<'_>, g: &Grant, key: Option<&str>, input: Submit) -> Result<Value> {
    let task = &input.task_id;
    if !id(task) || key != Some(task) || input.plan_sha256 != g.plan.plan_sha256 {
        return Err(Error::Invalid);
    }
    let spec = input.resources.launch().map_err(|_| Error::Invalid)?;
    if spec.resources.vcpu > 1
        || spec.resources.memory_mib > 1024
        || spec.resources.scratch_gib > 4
        || (spec.lease_seconds > 3600
            && !(g.plan.max_lease_seconds == Some(7200)
                && g.plan.service_port.is_none()
                && spec.lease_seconds <= 7200))
    {
        return Err(Error::Denied);
    }
    if g.plan.max_lease_seconds.is_some() {
        expire_long_queue(tx, Some(g))?;
    }
    let resources = json!(input.resources).to_string();
    let required = if spec.lease_seconds > 3600 {
        i64::from(spec.lease_seconds) + 30
    } else {
        0
    };
    let n=tx.execute("INSERT INTO tasks(task_id,owner_id,agent,runner,project,revision,plan_sha256,resources,expires_at)
        SELECT $1,$2,$3,$4,$5,$6,$7,$8::text::jsonb,to_timestamp($9::bigint)
        WHERE to_timestamp($9::bigint)>now()+$10::bigint*interval '1 second' AND
        (SELECT count(*) FROM tasks WHERE runner=$4 AND state IN ('queued','running'))<8
        ON CONFLICT DO NOTHING",&[task,&g.owner,&g.agent,&g.plan.runner,&g.plan.project,&g.plan.revision,&g.plan.plan_sha256,&resources,&g.expires_at,&required])?;
    if n == 0 {
        if tx.query_opt("SELECT 1 FROM tasks WHERE task_id=$1 AND agent=$2 AND owner_id=$3 AND plan_sha256=$4 AND resources=$5::text::jsonb",
            &[task,&g.agent,&g.owner,&g.plan.plan_sha256,&resources])?.is_none(){
            if required > 0 && !tx.query_one(
                "SELECT to_timestamp($1::bigint)>now()+$2::bigint*interval '1 second'",
                &[&g.expires_at, &required],
            )?.get::<_, bool>(0) {
                return Err(Error::Denied);
            }
            return Err(if tx.query_one("SELECT count(*) FROM tasks WHERE runner=$1 AND state IN ('queued','running')",&[&g.plan.runner])?.get::<_,i64>(0)>=8 {Error::Full}else{Error::Conflict});
        }
    } else {
        event(tx, task, &g.agent)?;
    }
    read(
        tx,
        &g.owner,
        Some(&g.agent),
        Some(&g.plan.plan_sha256),
        Some(task),
        None,
    )
}
// A long task needs room for its entire lease plus a 30-second start
// allowance. Free its queue slot while a shorter request can still run.
// A replacement grant may shorten, but cannot extend, the saved expiry.
fn expire_long_queue(tx: &mut Transaction<'_>, grant: Option<&Grant>) -> Result<()> {
    tx.execute(
        "WITH changed AS (UPDATE tasks SET state='cancelled',cleanup='not_needed',
             updated_at=clock_timestamp(),finished_at=clock_timestamp()
         WHERE task_id IN (SELECT task_id FROM tasks
             WHERE state='queued' AND (resources->>'ttl')::int>3600
             AND ($1::text IS NULL OR (runner=$1 AND owner_id=$2 AND agent=$3 AND plan_sha256=$4))
             AND least(expires_at,to_timestamp($5::bigint)) <=
                 now()+((resources->>'ttl')::int+30)*interval '1 second'
             LIMIT 100 FOR UPDATE SKIP LOCKED)
         RETURNING task_id,state,cleanup)
         INSERT INTO task_events(task_id,actor,state,cleanup)
         SELECT task_id,'controller',state,cleanup FROM changed",
        &[
            &grant.map(|g| &g.plan.runner),
            &grant.map(|g| &g.owner),
            &grant.map(|g| &g.agent),
            &grant.map(|g| &g.plan.plan_sha256),
            &grant.map(|g| g.expires_at),
        ],
    )?;
    Ok(())
}
fn claim(tx: &mut Transaction<'_>, g: &Grant, input: Claim) -> Result<Value> {
    if input.plan_sha256 != g.plan.plan_sha256
        || !g.active()
        || input.extended_lease != g.plan.max_lease_seconds.is_some()
        || ((g.plan.service_port.is_some() || input.extended_lease) && !input.cooperative)
    {
        return Err(Error::Denied);
    }
    if input.extended_lease {
        expire_long_queue(tx, Some(g))?;
    }
    let row=tx.query_opt("UPDATE tasks SET state='running',claim_id=gen_random_uuid(),cooperative=$5,
        updated_at=clock_timestamp(),deadline=clock_timestamp()+((resources->>'ttl')::int+180)*interval '1 second'
        WHERE task_id=(SELECT task_id FROM tasks WHERE owner_id=$1 AND agent=$2 AND runner=$3
        AND plan_sha256=$4 AND expires_at>now() AND state='queued'
        AND ((resources->>'ttl')::int<=3600 OR ($6 AND (resources->>'ttl')::int<=7200
            AND least(expires_at,to_timestamp($7::bigint))>
                clock_timestamp()+((resources->>'ttl')::int+30)*interval '1 second'))
        AND NOT EXISTS(SELECT 1 FROM tasks WHERE runner=$3 AND state='running')
        AND NOT EXISTS(SELECT 1 FROM tasks t JOIN ownership o ON o.request_id=t.run_key
            WHERE t.runner=$3 AND t.cleanup='unconfirmed' AND o.released_at IS NULL)
        ORDER BY created_at,task_id LIMIT 1 FOR UPDATE SKIP LOCKED)
        RETURNING task_id,replace(claim_id::text,'-',''),resources::text",
        &[&g.owner,&g.agent,&g.plan.runner,&g.plan.plan_sha256,&input.cooperative,&input.extended_lease,&g.expires_at])?;
    let Some(row) = row else {
        return Ok(json!({"task":null}));
    };
    let task: String = row.get(0);
    event(tx, &task, &g.plan.runner)?;
    let resources: Value =
        serde_json::from_str(&row.get::<_, String>(2)).map_err(|_| Error::Unavailable)?;
    Ok(
        json!({"task":{"task_id":task,"claim_id":row.get::<_,String>(1),"resources":resources,"plan_sha256":g.plan.plan_sha256}}),
    )
}

fn record_progress(
    tx: &mut Transaction<'_>,
    g: &Grant,
    task: &str,
    row: &Row,
    p: Progress,
) -> Result<bool> {
    if !row.get::<_, bool>("in_time") {
        return Err(Error::Denied);
    }
    // An accepted claim can finish after grant expiry. Continue recording
    // step transitions, but withhold output after either grant expires.
    let allow_log = row.get::<_, bool>("active") && g.active();
    let previous: Option<i64> = row.get("live_seq");
    let (seq, log, new_step) = match p.sample {
        Some(sample) => {
            if g.plan.steps.get(usize::from(sample.index)) != Some(&p.step)
                || sample.log.chars().count() > 1024
                || sample.log.contains('\0')
            {
                return Err(Error::Invalid);
            }
            // Order by script position, then by probe within that script.
            let idx = i64::from(sample.index);
            let seq = (idx << 32) | i64::from(sample.probe);
            if previous.is_some_and(|prior| seq <= prior) {
                return Err(Error::Conflict);
            }
            (
                Some(seq),
                (allow_log && !sample.log.is_empty()).then_some(sample.log),
                previous.is_none_or(|prior| prior >> 32 != idx),
            )
        }
        None if previous.is_none() => (None, None, true), // older worker
        None => return Err(Error::Conflict),
    };
    tx.execute("UPDATE tasks SET step=$2,live_seq=$3,live_log=$4,updated_at=clock_timestamp() WHERE task_id=$1",
    &[&task, &p.step,&seq,&log])?;
    Ok(new_step)
}

fn worker(tx: &mut Transaction<'_>, g: &Grant, task: &str, op: &str, body: Value) -> Result<Value> {
    let claim = body["claim_id"]
        .as_str()
        .filter(|s| id(s))
        .ok_or(Error::Invalid)?
        .to_owned();
    if op == "checkpoint" {
        if body != json!({"claim_id":claim}) {
            return Err(Error::Invalid);
        }
        // Read one flag without locking the task or the writer session.
        let row=tx.query_opt("SELECT cancel_requested FROM tasks
            WHERE task_id=$1 AND claim_id=$2::text::uuid AND runner=$3 AND owner_id=$4
              AND agent=$5 AND plan_sha256=$6 AND cooperative AND run_key IS NOT NULL AND state='running'",
            &[&task,&claim,&g.plan.runner,&g.owner,&g.agent,&g.plan.plan_sha256])?.ok_or(Error::Unknown)?;
        return Ok(json!({"cancel_requested":row.get::<_,bool>(0)}));
    }
    let row=tx.query_opt("SELECT state,run_key,delete_key,result_hash,live_seq,cancel_requested,deadline>now() AS in_time,expires_at>now() AND deadline>now() AS active FROM tasks
        WHERE task_id=$1 AND claim_id=$2::text::uuid AND runner=$3 AND owner_id=$4 AND agent=$5 AND plan_sha256=$6 FOR UPDATE",
        &[&task,&claim,&g.plan.runner,&g.owner,&g.agent,&g.plan.plan_sha256])?.ok_or(Error::Unknown)?;
    let state: String = row.get("state");
    let run: Option<String> = row.get("run_key");
    let requested: bool = row.get("cancel_requested");
    if op == "finish" {
        let input: Finish = parse(body)?;
        if input.claim_id != claim {
            return Err(Error::Denied);
        }
        let digest = hash(input.report.to_string().as_bytes());
        if let Some(saved) = row.get::<_, Option<String>>("result_hash") {
            return if digest == saved {
                Ok(json!({"ok":true}))
            } else {
                Err(Error::Conflict)
            };
        }
        // A cancelled claim without a journal cannot have launched. Allow
        // the worker to acknowledge that fact after its journal was refused.
        if state == "cancelled" && requested && run.is_none() && input.report.is_null() {
            return Ok(json!({"ok":true}));
        }
        if !matches!(state.as_str(), "running" | "unconfirmed") {
            return Err(Error::Conflict);
        }
        let (outcome, cleanup, report) = if input.report.is_null() {
            // Without a journal the executor could not dispatch a launch.
            let cleanup = if run.is_none() {
                "not_needed"
            } else {
                "unconfirmed"
            };
            ("unconfirmed", cleanup, None)
        } else {
            let run = run.ok_or(Error::Conflict)?;
            let delete: String = row.get("delete_key");
            let outcome = report::validate(&input.report, task, &g.plan)?;
            let cid = input.report["cell_id"].as_str().ok_or(Error::Invalid)?;
            let proof=tx.query_one("SELECT EXISTS (SELECT 1 FROM operations WHERE actor=$1 AND request_id=$2 AND verb='run' AND state='ok' AND cell_id=$3),
                    EXISTS(SELECT 1 FROM operations WHERE actor=$1 AND request_id=$4 AND verb='delete' AND state='ok' AND cell_id=$3)",
                    &[&g.plan.runner,&run,&cid,&delete])?;
            if !proof.get::<_, bool>(0) {
                return Err(Error::Conflict);
            }
            let cleanup = if input.report["cleanup_verified"] == true {
                if !proof.get::<_, bool>(1) {
                    return Err(Error::Conflict);
                }
                "verified"
            } else {
                "unconfirmed"
            };
            let outcome = if outcome == "cancelled" {
                if !requested {
                    return Err(Error::Conflict);
                }
                if cleanup == "verified" {
                    "cancelled"
                } else {
                    "unconfirmed"
                }
            } else {
                outcome
            };
            (outcome, cleanup, Some(input.report.to_string()))
        };
        tx.execute("UPDATE tasks SET state=$2,cleanup=$3,report=$4::text::jsonb,had_report=($4::text IS NOT NULL),
            updated_at=clock_timestamp(),finished_at=clock_timestamp(),result_hash=$5 WHERE task_id=$1",
            &[&task,&outcome,&cleanup,&report,&digest])?;
    } else {
        if state != "running" {
            return Err(Error::Conflict);
        }
        match op {
            "journal" => {
                let j: Journal = parse(body)?;
                if !g.active() || !row.get::<_, bool>("active") {
                    return Err(Error::Denied);
                }
                if j.claim_id != claim || !id(&j.run) || !id(&j.delete) || j.run == j.delete {
                    return Err(Error::Invalid);
                }
                if run.is_some() {
                    return Err(Error::Conflict);
                }
                if tx
                    .query_opt(
                        "SELECT 1 FROM operations WHERE request_id IN ($1,$2) LIMIT 1",
                        &[&j.run, &j.delete],
                    )?
                    .is_some()
                {
                    return Err(Error::Conflict);
                }
                tx.execute("UPDATE tasks SET run_key=$2,delete_key=$3,updated_at=clock_timestamp() WHERE task_id=$1",&[&task,&j.run,&j.delete])?;
            }
            "progress" => {
                let p: Progress = parse(body)?;
                if p.claim_id != claim || run.is_none() || !g.plan.steps.contains(&p.step) {
                    return Err(Error::Invalid);
                }
                // An announcement is also a checkpoint. Do not announce
                // another script once the stop transaction has committed.
                if requested {
                    return Ok(json!({"ok":true,"cancel_requested":true}));
                }
                let new_step = record_progress(tx, g, task, &row, p)?;
                if !new_step {
                    return Ok(json!({"ok":true}));
                }
            }
            _ => return Err(Error::Invalid),
        }
    }
    event(tx, task, &g.plan.runner)?;
    Ok(json!({"ok":true}))
}
fn dispatch(
    tx: &mut Transaction<'_>,
    a: Access<'_>,
    method: &str,
    path: &[&str],
    key: Option<&str>,
    body: Value,
) -> Result<Value> {
    if matches!(a, Access::Member(_)) && method != "GET" {
        return Err(Error::Denied);
    }
    if let Access::Agent(g) = a
        && !g.active()
    {
        return Err(Error::Denied);
    }
    if let (Access::Agent(g), "POST", []) = (a, method, path) {
        return submit(tx, g, key, parse(body)?);
    }
    if let (Access::Agent(g), "POST", [task, "cancel"]) = (a, method, path) {
        let allow_running = body == json!({"allow_running":true});
        if !id(task)
            || key != Some(*task)
            || (!allow_running && body != json!({}) && body != json!({"allow_running":false}))
        {
            return Err(Error::Invalid);
        }
        // The journal and cancellation race under the same row lock.
        // No journal means launch is still fenced. After journal commit
        // only a worker report with deletion proof can confirm cancellation.
        let changed = tx.query_opt(
            "UPDATE tasks SET
            cancel_requested=(state='running'),
            state=CASE WHEN run_key IS NULL THEN 'cancelled' ELSE state END,
            cleanup=CASE WHEN run_key IS NULL THEN 'not_needed' ELSE cleanup END,
            finished_at=CASE WHEN run_key IS NULL THEN clock_timestamp() ELSE NULL END,
            updated_at=clock_timestamp()
            WHERE task_id=$1 AND owner_id=$2 AND agent=$3 AND plan_sha256=$4 AND
            (state='queued' OR ($5 AND state='running' AND cooperative AND NOT cancel_requested
              AND expires_at>now() AND deadline>now())) RETURNING state",
            &[
                task,
                &g.owner,
                &g.agent,
                &g.plan.plan_sha256,
                &allow_running,
            ],
        )?;
        if let Some(changed) = changed {
            if changed.get::<_, String>(0) == "running" {
                tx.execute(
                    "INSERT INTO task_events(task_id,actor,state,step,cleanup,cancel_request)
                    SELECT task_id,$2,state,step,cleanup,true FROM tasks WHERE task_id=$1",
                    &[task, &g.agent],
                )?;
            } else {
                event(tx, task, &g.agent)?;
            }
        }
        let current = read(
            tx,
            &g.owner,
            Some(&g.agent),
            Some(&g.plan.plan_sha256),
            Some(task),
            None,
        )?;
        if current["state"] != "cancelled"
            && !(allow_running && current["cancel_requested"] == true)
        {
            return Err(Error::Conflict);
        }
        return Ok(current);
    }
    if key.is_some() {
        return Err(Error::Invalid);
    }
    match (a, method, path) {
        (Access::Worker(g), "POST", ["claim"]) => claim(tx, g, parse(body)?),
        (Access::Worker(g), "POST", [task, op]) if id(task) => worker(tx, g, task, op, body),
        (Access::Member(_) | Access::Agent(_), "GET", _) => {
            let (task, before) = match path {
                [] => (None, None),
                [task] if id(task) => (Some(*task), None),
                ["before", cursor] if id(cursor) => (None, Some(*cursor)),
                _ => return Err(Error::Invalid),
            };
            match a {
                Access::Member(owner) => {
                    let mut result = read(tx, owner, None, None, task, before)?;
                    result["task_owner"] = json!(owner);
                    Ok(result)
                }
                Access::Agent(g) => {
                    let mut result = read(
                        tx,
                        &g.owner,
                        Some(&g.agent),
                        Some(&g.plan.plan_sha256),
                        task,
                        before,
                    )?;
                    if let Some(task) = task
                        && let Some(service) = inventory::detail(tx, g, task)?
                    {
                        result["service"] = service;
                    }
                    Ok(result)
                }
                _ => unreachable!(),
            }
        }
        _ => Err(Error::Denied),
    }
}
mod inventory;
pub mod peer;
mod report;
mod service;

/// Independent, bounded sessions for list/detail. Neither a slow reader nor a
/// lost read connection can interrupt the writer's session advisory lock.
pub(super) struct Readers {
    slots: [std::sync::Mutex<Option<postgres::Client>>; 3],
    connect: Box<dyn Fn() -> std::io::Result<postgres::Client> + Send + Sync>,
}
impl Readers {
    pub(super) fn new(
        connect: impl Fn() -> std::io::Result<postgres::Client> + Send + Sync + 'static,
    ) -> Self {
        Self {
            slots: Default::default(),
            connect: Box::new(connect),
        }
    }
    /// One read-only repeatable-read snapshot of the primary.
    pub(in crate::pg) fn snapshot<T>(
        &self,
        f: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let mut slot = self
            .slots
            .iter()
            .find_map(|m| m.try_lock().ok())
            .ok_or(Error::Unavailable)?;
        if slot.as_ref().is_none_or(postgres::Client::is_closed) {
            *slot = Some((self.connect)().map_err(|_| Error::Unavailable)?);
        }
        let mut tx = slot
            .as_mut()
            .ok_or(Error::Unavailable)?
            .build_transaction()
            .read_only(true)
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .start()?;
        if tx
            .query_one("SELECT pg_is_in_recovery()", &[])?
            .get::<_, bool>(0)
        {
            return Err(Error::Unavailable);
        }
        let value = f(&mut tx)?;
        tx.commit()?;
        Ok(value)
    }
    fn get(
        &self,
        a: Access<'_>,
        method: &str,
        path: &[&str],
        key: Option<&str>,
        body: Value,
    ) -> Result<Value> {
        self.snapshot(|tx| dispatch(tx, a, method, path, key, body))
    }
}
impl Writer {
    pub fn maintain_tasks(&self) -> Result<()> {
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction()?;
        expire_long_queue(&mut tx, None)?;
        // Never redeliver a claimed job. A missing worker is ambiguous.
        // The original claimant may still submit its matching receipt.
        tx.execute(
            "WITH changed AS (UPDATE tasks SET
            state=CASE WHEN state='queued' THEN 'cancelled' ELSE 'unconfirmed' END,
            cleanup=CASE WHEN run_key IS NULL THEN 'not_needed' ELSE 'unconfirmed' END,
            updated_at=clock_timestamp(),finished_at=clock_timestamp()
            WHERE task_id IN (SELECT task_id FROM tasks WHERE (state='queued' AND expires_at<=now())
                OR (state='running' AND deadline<=now()) LIMIT 100 FOR UPDATE SKIP LOCKED)
            RETURNING task_id,state,step,cleanup)
            INSERT INTO task_events(task_id,actor,state,step,cleanup)
            SELECT task_id,'controller',state,step,cleanup FROM changed",
            &[],
        )?;
        tx.execute("UPDATE tasks SET report=NULL WHERE task_id IN (SELECT task_id FROM tasks WHERE report IS NOT NULL
             AND finished_at <= now()-interval '7 days' ORDER BY finished_at LIMIT 100 FOR UPDATE SKIP LOCKED)",&[])?;
        tx.commit()?;
        Ok(())
    }
    pub fn task(
        &self,
        a: Access<'_>,
        method: &str,
        path: &[&str],
        key: Option<&str>,
        body: Value,
    ) -> Result<Value> {
        if method == "GET" || (method == "POST" && matches!(path, [_, "checkpoint"])) {
            return self.1.get(a, method, path, key, body);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction()?;
        let value = dispatch(&mut tx, a, method, path, key, body)?;
        tx.commit()?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::{test_task_history, test_task_service};
