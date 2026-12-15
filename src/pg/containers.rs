//! Durable PostgreSQL ledger for enrolled containerd Cells.
//! Reservations stay charged across crashes and uncertain worker replies until
//! the worker returns a verified Removal receipt for the exact binding.
use super::{Launch, Writer, cell_id, claim_bound, db_error, id};
use cells_core::{
    Resources,
    compute::label,
    container::{Binding, Provider, Removal},
};
use postgres::{IsolationLevel, Transaction};
use serde_json::{Value, json};
use std::io;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    pub ledger_id: String,
    pub host: String,
    pub owner: String,
    pub runner: String,
    pub provider: Provider,
    pub identity_hash: String,
}

impl Enrollment {
    pub fn valid(&self) -> bool {
        id(&self.ledger_id)
            && label(&self.host)
            && self.host != "operator"
            && label(&self.owner)
            && self.owner != "operator"
            && label(&self.runner)
            && self.runner != "operator"
            && self.runner != self.owner
            && self.provider.valid()
            && self.identity_hash.len() == 64
            && self
                .identity_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub launch_key: String,
    pub binding: Binding,
    pub phase: String,
    pub pending: Option<String>,
    pub removal: Option<Removal>,
    pub actor: String,
    pub owner_id: String,
    pub host: String,
    pub identity_hash: String,
}

fn unavailable(token: Option<&str>) -> Value {
    match token {
        Some(t) => json!({"error":"ledger unavailable; verify outcome","request_id":t}),
        None => json!({"error":"ledger unavailable"}),
    }
}

fn decode_row(row: &postgres::Row) -> Result<Record, Value> {
    let raw_binding: String = row.try_get("binding").map_err(|_| unavailable(None))?;
    let binding = Binding::parse(raw_binding.as_bytes()).ok_or_else(|| unavailable(None))?;
    let raw_removal: Option<String> = row.try_get("removal").map_err(|_| unavailable(None))?;
    let removal = match raw_removal {
        Some(raw) => Some(Removal::parse(raw.as_bytes()).ok_or_else(|| unavailable(None))?),
        None => None,
    };
    Ok(Record {
        launch_key: row.try_get("launch_key").map_err(|_| unavailable(None))?,
        binding,
        phase: row.try_get("phase").map_err(|_| unavailable(None))?,
        pending: row.try_get("pending").map_err(|_| unavailable(None))?,
        removal,
        actor: row.try_get("actor").map_err(|_| unavailable(None))?,
        owner_id: row.try_get("owner_id").map_err(|_| unavailable(None))?,
        host: row.try_get("host").map_err(|_| unavailable(None))?,
        identity_hash: row
            .try_get("identity_hash")
            .map_err(|_| unavailable(None))?,
    })
}

const SELECT_COLS: &str = "SELECT launch_key,binding,phase,pending,removal,actor,owner_id,host,identity_hash FROM container_cells";

fn lock_both(tx: &mut Transaction<'_>) -> Result<(), postgres::Error> {
    tx.query_one("SELECT pg_advisory_xact_lock(438496305001)", &[])?;
    tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])?;
    Ok(())
}

impl Writer {
    pub fn container_ledger(&self) -> io::Result<String> {
        let mut db = self
            .0
            .lock()
            .map_err(|_| io::Error::other("ledger unavailable"))?;
        let row = db
            .query_one(
                "SELECT ledger_id FROM container_ledger WHERE singleton",
                &[],
            )
            .map_err(db_error)?;
        Ok(row.get(0))
    }

    pub fn require_no_containers(&self) -> io::Result<()> {
        let mut db = self
            .0
            .lock()
            .map_err(|_| io::Error::other("ledger unavailable"))?;
        super::refuse_active_containers(&mut db)
    }

    pub fn enroll_container(&self, e: &Enrollment) -> io::Result<()> {
        if !e.valid() {
            return Err(io::Error::other("invalid container enrollment"));
        }
        let mut db = self
            .0
            .lock()
            .map_err(|_| io::Error::other("ledger unavailable"))?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let found = db
            .query_opt(
                "SELECT 1 FROM container_ledger WHERE singleton AND ledger_id=$1",
                &[&e.ledger_id],
            )
            .map_err(db_error)?;
        if found.is_none() {
            return Err(io::Error::other("container ledger mismatch"));
        }
        if let Some(row) = db
            .query_opt(
                &format!("{SELECT_COLS} WHERE phase <> 'released' LIMIT 1"),
                &[],
            )
            .map_err(db_error)?
        {
            let rec = decode_row(&row).map_err(|_| io::Error::other("corrupt container row"))?;
            if rec.actor != e.runner
                || rec.owner_id != e.owner
                || rec.host != e.host
                || rec.identity_hash != e.identity_hash
                || rec.binding.provider != e.provider
            {
                return Err(io::Error::other(
                    "active container allocation does not match enrollment",
                ));
            }
        }
        Ok(())
    }

    pub fn container_clock_and_ids(&self) -> Result<(u64, String, String), Value> {
        let mut db = self.0.lock().map_err(|_| unavailable(None))?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let row = db
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint,
                        replace(gen_random_uuid()::text, '-', ''),
                        'c-' || replace(gen_random_uuid()::text, '-', '')",
                &[],
            )
            .map_err(|_| unavailable(None))?;
        let now: i64 = row.get(0);
        let now = u64::try_from(now).map_err(|_| unavailable(None))?;
        Ok((now, row.get(1), row.get(2)))
    }

    pub fn container_slot_available(&self) -> Result<bool, Value> {
        self.1
            .snapshot(|tx| {
                let active = tx.query_opt(
                    "SELECT 1 FROM container_cells WHERE phase <> 'released' LIMIT 1",
                    &[],
                )?;
                Ok(active.is_none())
            })
            .map_err(|_| unavailable(None))
    }

    /// Reserve a container Cell atomically alongside ordinary operations,
    /// runner quota, team budget, ownership, and assignments before calling
    /// the containerd worker.
    pub fn reserve_container(
        &self,
        e: &Enrollment,
        token: &str,
        quota: u16,
        binding: &Binding,
    ) -> Result<Record, Value> {
        if !e.valid()
            || !id(token)
            || !binding.valid()
            || binding.provider != e.provider
            || binding.generation != 1
        {
            return Err(json!({"error":"invalid container launch","request_id":token}));
        }
        let encoded = serde_json::to_string(binding).map_err(|_| unavailable(Some(token)))?;
        let mut db = self.0.lock().map_err(|_| unavailable(Some(token)))?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let launch = Launch {
            network: "container",
            name: &binding.name,
        };
        let cost = Ok(Resources {
            vcpu: 1,
            memory_mib: binding.provider.limits.memory_mib,
            scratch_gib: binding.provider.limits.scratch_mib / 1024,
        });
        let attach = |tx: &mut Transaction<'_>| -> Result<(), Value> {
            let err = |_: postgres::Error| unavailable(Some(token));
            if tx
                .query_opt(
                    "SELECT 1 FROM container_cells WHERE phase <> 'released' LIMIT 1",
                    &[],
                )
                .map_err(err)?
                .is_some()
            {
                return Err(json!({"error":"container slot occupied","request_id":token}));
            }
            if tx
                .query_opt(
                    "SELECT 1 FROM assignments WHERE name=$1 OR id=$2 LIMIT 1",
                    &[&binding.name, &binding.cell_id],
                )
                .map_err(err)?
                .is_some()
            {
                return Err(json!({"error":"name in use","host":e.host,"request_id":token}));
            }
            let updated = tx
                .execute(
                    "UPDATE ownership SET cell_id=$2, host=$3 WHERE request_id=$1 AND released_at IS NULL",
                    &[&token, &binding.cell_id, &e.host],
                )
                .map_err(err)?;
            if updated != 1 {
                return Err(unavailable(Some(token)));
            }
            tx.execute(
                "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
                &[&binding.name, &e.host, &binding.cell_id],
            )
            .map_err(err)?;
            tx.execute(
                "INSERT INTO container_cells(launch_key,cell_id,name,allocation,actor,owner_id,host,identity_hash,binding,phase,pending)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'preparing',$1)",
                &[
                    &token,
                    &binding.cell_id,
                    &binding.name,
                    &binding.allocation,
                    &e.runner,
                    &e.owner,
                    &e.host,
                    &e.identity_hash,
                    &encoded,
                ],
            )
            .map_err(err)?;
            Ok(())
        };
        claim_bound(
            &mut db,
            token,
            &e.runner,
            quota,
            "run",
            Some(&e.host),
            Some(&binding.cell_id),
            Some(launch),
            cost,
            Some(&attach),
        )?;
        Ok(Record {
            launch_key: token.to_owned(),
            binding: binding.clone(),
            phase: "preparing".into(),
            pending: Some(token.to_owned()),
            removal: None,
            actor: e.runner.clone(),
            owner_id: e.owner.clone(),
            host: e.host.clone(),
            identity_hash: e.identity_hash.clone(),
        })
    }

    pub fn confirm_container_launch(
        &self,
        e: &Enrollment,
        token: &str,
        binding: &Binding,
    ) -> Result<Record, Value> {
        self.finish_container_op(e, token, "run", &binding.cell_id, binding, "running", None)
    }

    pub fn mark_container_uncertain(&self, token: &str) -> Result<(), Value> {
        let mut db = self.0.lock().map_err(|_| unavailable(Some(token)))?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        db.execute(
            "UPDATE operations SET state='unconfirmed', finished_at=clock_timestamp()
             WHERE request_id=$1 AND state='dispatched'",
            &[&token],
        )
        .map_err(|_| unavailable(Some(token)))?;
        Ok(())
    }

    /// Begin a lifecycle or interactive operation on an enrolled container Cell.
    /// Fences ownership, enrollment identity, exact generation, and valid state.
    pub fn begin_container_op(
        &self,
        e: &Enrollment,
        token: &str,
        verb: &str,
        cid: &str,
        generation: u64,
    ) -> Result<Record, Value> {
        if !e.valid() || !id(token) || !cell_id(cid) {
            return Err(json!({"error":"invalid request","request_id":token}));
        }
        let mut db = self.0.lock().map_err(|_| unavailable(Some(token)))?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(|_| unavailable(Some(token)))?;
        lock_both(&mut tx).map_err(|_| unavailable(Some(token)))?;
        let Some(row) = tx
            .query_opt(
                &format!("{SELECT_COLS} WHERE cell_id=$1 FOR UPDATE"),
                &[&cid],
            )
            .map_err(|_| unavailable(Some(token)))?
        else {
            return Err(json!({"error":"cell not found","request_id":token}));
        };
        let mut rec = decode_row(&row)?;
        if rec.actor != e.runner
            || rec.owner_id != e.owner
            || rec.host != e.host
            || rec.identity_hash != e.identity_hash
            || rec.binding.provider != e.provider
        {
            return Err(json!({"error":"forbidden","request_id":token}));
        }
        if rec.phase == "released" {
            return Err(json!({"error":"cell already deleted","request_id":token}));
        }
        if rec.binding.generation != generation {
            return Err(json!({"error":"stale Cell generation","request_id":token}));
        }
        let lifecycle = matches!(verb, "stop" | "start" | "delete");
        if rec.pending.is_some() && verb != "delete" {
            return Err(json!({"error":"outcome unconfirmed","request_id":token}));
        }
        let allowed = match verb {
            "stop" | "exec" | "put" | "get" | "tty" => rec.phase == "running",
            "start" => rec.phase == "stopped",
            "delete" => matches!(rec.phase.as_str(), "preparing" | "running" | "stopped"),
            _ => false,
        };
        if !allowed {
            return Err(json!({"error":"invalid Cell state","request_id":token}));
        }
        let inserted = tx
            .execute(
                "INSERT INTO operations(request_id,verb,host,cell_id,state,actor,network)
                 VALUES ($1,$2,$3,$4,'dispatched',$5,'container') ON CONFLICT DO NOTHING",
                &[&token, &verb, &e.host, &cid, &e.runner],
            )
            .map_err(|_| unavailable(Some(token)))?;
        if inserted != 1 {
            return Err(
                json!({"error":"request already recorded; check events","request_id":token}),
            );
        }
        if lifecycle {
            tx.execute(
                "UPDATE container_cells SET pending=$2 WHERE cell_id=$1",
                &[&cid, &token],
            )
            .map_err(|_| unavailable(Some(token)))?;
            rec.pending = Some(token.to_owned());
        }
        tx.commit().map_err(|_| unavailable(Some(token)))?;
        Ok(rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_container_op(
        &self,
        e: &Enrollment,
        token: &str,
        verb: &str,
        cid: &str,
        binding: &Binding,
        state: &str,
        removal: Option<&Removal>,
    ) -> Result<Record, Value> {
        let mut db = self.0.lock().map_err(|_| unavailable(Some(token)))?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(|_| unavailable(Some(token)))?;
        lock_both(&mut tx).map_err(|_| unavailable(Some(token)))?;
        let Some(row) = tx
            .query_opt(
                &format!("{SELECT_COLS} WHERE cell_id=$1 FOR UPDATE"),
                &[&cid],
            )
            .map_err(|_| unavailable(Some(token)))?
        else {
            return Err(unavailable(Some(token)));
        };
        let mut rec = decode_row(&row)?;
        if rec.actor != e.runner
            || rec.owner_id != e.owner
            || rec.host != e.host
            || rec.identity_hash != e.identity_hash
        {
            return Err(unavailable(Some(token)));
        }
        let is_start = verb == "start";
        if !binding.follows(&rec.binding, is_start) {
            return Err(unavailable(Some(token)));
        }
        let expected_phase = match verb {
            "run" | "start" | "exec" | "put" | "get" | "tty" => "running",
            "stop" => "stopped",
            "delete" => "released",
            _ => return Err(unavailable(Some(token))),
        };
        if state != expected_phase {
            return Err(unavailable(Some(token)));
        }
        let encoded_binding =
            serde_json::to_string(binding).map_err(|_| unavailable(Some(token)))?;
        if expected_phase == "released" {
            let Some(proof) = removal.filter(|r| r.proves(binding)) else {
                return Err(unavailable(Some(token)));
            };
            let encoded_removal =
                serde_json::to_string(proof).map_err(|_| unavailable(Some(token)))?;
            tx.execute(
                "UPDATE container_cells SET binding=$2, phase='released', pending=NULL, removal=$3
                 WHERE cell_id=$1",
                &[&cid, &encoded_binding, &encoded_removal],
            )
            .map_err(|_| unavailable(Some(token)))?;
            tx.execute(
                "UPDATE ownership SET released_at=clock_timestamp()
                 WHERE request_id=$1 AND released_at IS NULL",
                &[&rec.launch_key],
            )
            .map_err(|_| unavailable(Some(token)))?;
            tx.execute(
                "DELETE FROM assignments WHERE id=$1 AND host=$2",
                &[&cid, &e.host],
            )
            .map_err(|_| unavailable(Some(token)))?;
            rec.removal = Some(proof.clone());
        } else if matches!(verb, "run" | "start" | "stop") {
            tx.execute(
                "UPDATE container_cells SET binding=$2, phase=$3, pending=NULL WHERE cell_id=$1",
                &[&cid, &encoded_binding, &expected_phase],
            )
            .map_err(|_| unavailable(Some(token)))?;
        }
        tx.execute(
            "UPDATE operations SET state='ok', finished_at=clock_timestamp()
             WHERE request_id=$1",
            &[&token],
        )
        .map_err(|_| unavailable(Some(token)))?;
        tx.commit().map_err(|_| unavailable(Some(token)))?;
        rec.binding = binding.clone();
        rec.phase = expected_phase.to_owned();
        if matches!(verb, "run" | "start" | "stop" | "delete") {
            rec.pending = None;
        }
        Ok(rec)
    }

    /// Reconcile local ledger state from a verified worker `status` response,
    /// including recovering a lost `run`, `start`, `stop`, or `delete` reply.
    pub fn reconcile_container(
        &self,
        e: &Enrollment,
        cid: &str,
        binding: &Binding,
        state: &str,
        removal: Option<&Removal>,
    ) -> Result<Record, Value> {
        if !matches!(state, "running" | "stopped" | "released") {
            return Err(unavailable(None));
        }
        let mut db = self.0.lock().map_err(|_| unavailable(None))?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()
            .map_err(|_| unavailable(None))?;
        lock_both(&mut tx).map_err(|_| unavailable(None))?;
        let Some(row) = tx
            .query_opt(
                &format!("{SELECT_COLS} WHERE cell_id=$1 FOR UPDATE"),
                &[&cid],
            )
            .map_err(|_| unavailable(None))?
        else {
            return Err(json!({"error":"cell not found"}));
        };
        let mut rec = decode_row(&row)?;
        if rec.actor != e.runner
            || rec.owner_id != e.owner
            || rec.host != e.host
            || rec.identity_hash != e.identity_hash
        {
            return Err(json!({"error":"forbidden"}));
        }
        if rec.phase == "released" {
            return Ok(rec);
        }
        let same_gen = binding.follows(&rec.binding, false);
        let next_gen = binding.follows(&rec.binding, true);
        if !same_gen && !next_gen {
            return Err(unavailable(None));
        }
        let encoded_binding = serde_json::to_string(binding).map_err(|_| unavailable(None))?;
        if state == "released" {
            let Some(proof) = removal.filter(|r| r.proves(binding)) else {
                return Err(unavailable(None));
            };
            let encoded_removal = serde_json::to_string(proof).map_err(|_| unavailable(None))?;
            tx.execute(
                "UPDATE container_cells SET binding=$2, phase='released', pending=NULL, removal=$3
                 WHERE cell_id=$1",
                &[&cid, &encoded_binding, &encoded_removal],
            )
            .map_err(|_| unavailable(None))?;
            tx.execute(
                "UPDATE ownership SET released_at=clock_timestamp()
                 WHERE request_id=$1 AND released_at IS NULL",
                &[&rec.launch_key],
            )
            .map_err(|_| unavailable(None))?;
            tx.execute(
                "DELETE FROM assignments WHERE id=$1 AND host=$2",
                &[&cid, &e.host],
            )
            .map_err(|_| unavailable(None))?;
            rec.removal = Some(proof.clone());
        } else {
            tx.execute(
                "UPDATE container_cells SET binding=$2, phase=$3, pending=NULL WHERE cell_id=$1",
                &[&cid, &encoded_binding, &state],
            )
            .map_err(|_| unavailable(None))?;
        }
        if let Some(pending) = rec.pending.take() {
            tx.execute(
                "UPDATE operations SET state='ok', finished_at=clock_timestamp()
                 WHERE request_id=$1 AND state<>'ok'",
                &[&pending],
            )
            .map_err(|_| unavailable(None))?;
        }
        tx.commit().map_err(|_| unavailable(None))?;
        rec.binding = binding.clone();
        rec.phase = state.to_owned();
        Ok(rec)
    }

    pub fn container_record(&self, actor: &str, cid: &str) -> Result<Option<Record>, Value> {
        if !cell_id(cid) {
            return Ok(None);
        }
        self.1
            .snapshot(|tx| {
                let Some(row) =
                    tx.query_opt(&format!("{SELECT_COLS} WHERE cell_id=$1"), &[&cid])?
                else {
                    return Ok(None);
                };
                let rec = decode_row(&row).map_err(|_| super::tasks::Error::Unavailable)?;
                if actor != "operator" && rec.actor != actor {
                    return Err(super::tasks::Error::Denied);
                }
                Ok(Some(rec))
            })
            .map_err(|e| match e {
                super::tasks::Error::Denied => json!({"error":"forbidden"}),
                _ => unavailable(None),
            })
    }

    pub fn container_exists(&self, cid: &str) -> Result<bool, Value> {
        if !cell_id(cid) {
            return Ok(false);
        }
        self.1
            .snapshot(|tx| {
                Ok(tx
                    .query_opt("SELECT 1 FROM container_cells WHERE cell_id=$1", &[&cid])?
                    .is_some())
            })
            .map_err(|_| unavailable(None))
    }

    pub fn container_sandboxes(&self, actor: &str) -> Result<Vec<Value>, Value> {
        self.1
            .snapshot(|tx| {
                let rows = tx.query(
                    &format!(
                        "{SELECT_COLS} WHERE actor=$1 AND phase <> 'released' ORDER BY cell_id"
                    ),
                    &[&actor],
                )?;
                let mut out = Vec::with_capacity(rows.len());
                for row in rows {
                    let rec = decode_row(&row).map_err(|_| super::tasks::Error::Unavailable)?;
                    out.push(json!({
                        "id": rec.binding.cell_id,
                        "name": rec.binding.name,
                        "request_id": rec.launch_key,
                    }));
                }
                Ok(out)
            })
            .map_err(|_| unavailable(None))
    }
}
