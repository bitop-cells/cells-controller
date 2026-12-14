//! Explicit one-way pairing for an isolated controller. No wire endpoint or
//! automatic pairing. Only trusted controller code can issue a permit. The
//! caller supplies fresh source observations from an authenticated worker,
//! never identity fields from DNS, HTTP or a task submitter.
use super::{Error, Grant, Result, Writer, cell_id, hash, id, label, service};
use cells_core::service as policy;
use postgres::{Client, IsolationLevel, Transaction};
use serde_json::Value;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

/// Two exact tasks covered by separate, current grant records. Sharing an
/// owner, project or archive is never sufficient to grant access.
pub struct Approval<'a> {
    pub source: (&'a Grant, &'a str),
    pub destination: (&'a Grant, &'a str),
    pub name: &'a str,
    pub expires_at: i64,
}

#[derive(PartialEq)]
struct Binding {
    host: String,
    cell: String,
    end: i64,
}

pub struct Permit<'a> {
    rule: Approval<'a>,
    source: Binding,
    destination: Binding,
    digest: String,
    issued: u64,
    until: u64,
    revoked: AtomicBool,
    deadline: Instant,
}

/// The trusted worker must identify the TAP and boot that originated a
/// request. A forwarded IP, HTTP Host or cell name cannot identify a TAP.
#[derive(Clone, Copy)]
pub struct Runtime<'a> {
    pub host: &'a str,
    pub cell: &'a str,
    pub generation: u64,
    pub state: cells_core::State,
    pub network: &'a str,
    pub expires_at: u64,
}

struct Pair {
    now: i64,
    source: Binding,
    destination: Binding,
    spent: bool,
}

impl Approval<'_> {
    fn resolve(&self, tx: &mut Transaction) -> Result<Option<Pair>> {
        let mut lookup = |(g, task): (&Grant, &str)| -> Result<Option<Binding>> {
            if !g.active() {
                return Ok(None);
            }
            let row =
                tx.query_opt(
                    &format!(
                    "SELECT a.host, a.id, floor(extract(epoch FROM least(t.expires_at,t.deadline,
                       p.started_at+((t.resources->>'ttl')::int * interval '1 second'))))::bigint
                     {} WHERE t.task_id=$1 AND t.owner_id=$2 AND t.agent=$3 AND t.runner=$4
                     AND t.plan_sha256=$5 AND t.project=$6 AND t.revision=$7 AND {}",
                    service::TARGET,service::FENCE),
                    &[
                        &task,
                        &g.owner,
                        &g.agent,
                        &g.plan.runner,
                        &g.plan.plan_sha256,
                        &g.plan.project,
                        &g.plan.revision,
                    ],
                )?;
            Ok(row
                .map(|r| Binding {
                    host: r.get(0),
                    cell: r.get(1),
                    end: g.expires_at.min(r.get(2)),
                })
                .filter(|b| label(&b.host) && cell_id(&b.cell)))
        };
        let (Some(source), Some(destination)) = (lookup(self.source)?, lookup(self.destination)?)
        else {
            return Ok(None);
        };
        let spent = tx
            .query_opt(
                "SELECT 1 FROM operations WHERE request_id=$1",
                &[&service::key(self.destination.1)],
            )?
            .is_some();
        // Sample time last. A slow lookup may cross either lease deadline.
        let now: i64 = tx
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                &[],
            )?
            .get(0);
        if now >= self.expires_at.min(source.end).min(destination.end) {
            return Ok(None);
        }
        Ok(Some(Pair {
            now,
            source,
            destination,
            spent,
        }))
    }
}

impl<'a> Approval<'a> {
    pub fn issue(self, writer: &Writer) -> Result<Permit<'a>> {
        let started = Instant::now();
        let (a, src) = self.source;
        let (b, dst) = self.destination;
        if !a.valid()
            || !b.valid()
            || a.plan.service().is_none()
            || b.plan.service().is_none()
            || a.owner != b.owner
            || a.agent == b.agent
            || a.plan.runner == b.plan.runner
            || a.plan.project != b.plan.project
            || a.plan.revision != b.plan.revision
            || a.plan.sha256 != b.plan.sha256
            || !id(src)
            || !id(dst)
            || src == dst
            || !label(self.name)
        {
            return Err(Error::Denied);
        }
        let mut db = writer.0.lock().map_err(|_| Error::Unavailable)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .start()?;
        let Pair {
            now,
            source,
            destination,
            spent,
        } = self.resolve(&mut tx)?.ok_or(Error::Unknown)?;
        if spent || self.expires_at > now + 300 || source.cell == destination.cell {
            return Err(Error::Denied);
        }
        let until = self.expires_at.min(source.end).min(destination.end) as u64;
        // The common network policy is a distinct digest of BOTH reviewed
        // execution plans in direction order. Never substitute it for either
        // task digest when checking the ledger.
        let digest = hash(
            &serde_json::to_vec(&(
                "cells/peer/v1",
                &a.owner,
                &a.plan.project,
                &a.agent,
                src,
                &a.plan.plan_sha256,
                &b.agent,
                dst,
                &b.plan.plan_sha256,
                self.name,
                until,
            ))
            .map_err(|_| Error::Invalid)?,
        );
        let count = tx.execute(
            "INSERT INTO peer_approvals(destination,source,digest,service,request_id,expires_at)
             SELECT $1,$2,$3,$4,$5,to_timestamp($6::bigint)
             WHERE clock_timestamp()<to_timestamp($6::bigint) ON CONFLICT DO NOTHING",
            &[
                &dst,
                &src,
                &digest,
                &self.name,
                &service::key(dst),
                &(until as i64),
            ],
        )?;
        if count != 1 {
            return Err(Error::Conflict);
        }
        tx.commit()?;
        Ok(Permit {
            rule: self,
            source,
            destination,
            digest,
            issued: now as u64,
            until,
            revoked: AtomicBool::new(false),
            deadline: started + Duration::from_secs(until - now as u64),
        })
    }
}

impl Permit<'_> {
    pub fn revoke(&self, writer: &Writer) -> Result<()> {
        self.revoked.store(true, Ordering::Release);
        // A busy writer can delay the receipt, never local withdrawal.
        let mut db = writer.0.try_lock().map_err(|_| Error::Unavailable)?;
        let count = db.execute(
            "UPDATE peer_approvals SET revoked_at=coalesce(revoked_at,clock_timestamp()) WHERE digest=$1",
            &[&self.digest],
        )?;
        if count != 1 {
            return Err(Error::Unknown);
        }
        Ok(())
    }
    pub(super) fn agent(&self) -> &str {
        &self.rule.source.0.agent
    }

    fn valid(&self, tx: &mut Transaction, unused: bool) -> Result<bool> {
        if self.revoked.load(Ordering::Acquire) || Instant::now() >= self.deadline {
            return Ok(false);
        }
        let approval = tx.query_opt(
            "SELECT 1 FROM peer_approvals WHERE digest=$1 AND source=$2 AND destination=$3
             AND service=$4 AND request_id=$5 AND revoked_at IS NULL AND expires_at>clock_timestamp()",
            &[&self.digest,&self.rule.source.1,&self.rule.destination.1,&self.rule.name,&service::key(self.rule.destination.1)],
        )?;
        if approval.is_none() {
            return Ok(false);
        }
        let Some(pair) = self.rule.resolve(tx)? else {
            return Ok(false);
        };
        Ok(Instant::now() < self.deadline
            && !self.revoked.load(Ordering::Acquire)
            && (!unused || !pair.spent)
            && self.source == pair.source
            && self.destination == pair.destination
            && (self.issued..self.until).contains(&(pair.now as u64)))
    }
    pub(super) fn current(&self, db: &mut Client, host: &str, cell: &str) -> Result<bool> {
        if self.destination.host != host || self.destination.cell != cell {
            return Ok(false);
        }
        // Already under the writer lock. Never wait on the shared reader pool here.
        let mut tx = db
            .build_transaction()
            .read_only(true)
            .isolation_level(IsolationLevel::RepeatableRead)
            .start()?;
        let allowed = self.valid(&mut tx, false)?;
        tx.commit()?;
        Ok(allowed)
    }
    fn check(&self, writer: &Writer, live: Option<[Runtime<'_>; 2]>, unused: bool) -> bool {
        let Some([src, dst]) = live else { return false };
        src.matches(&self.source, self.until)
            && dst.matches(&self.destination, self.until)
            && writer
                .1
                .snapshot(|tx| self.valid(tx, unused))
                .unwrap_or(false)
    }

    /// A query is advisory. Observations are in source, destination order.
    pub fn dns(
        &self,
        writer: &Writer,
        live: Option<[Runtime<'_>; 2]>,
        packet: &[u8],
    ) -> Option<Vec<u8>> {
        policy::dns_for(
            packet,
            self.check(writer, live, true).then_some(self.rule.name),
        )
    }

    /// The originating TAP and target must be observed again after dispatch.
    /// Observation and send run outside the writer lock. A lost observation burns
    /// the destination's single read and suppresses the entire response.
    pub fn fetch<'b>(
        &self,
        writer: &Writer,
        observe: impl Fn() -> Option<[Runtime<'b>; 2]>,
        listener: u16,
        request: &[u8],
        idle: impl FnOnce(&str) -> bool,
        send: impl FnOnce(&str, &[&str]) -> std::result::Result<Value, Value>,
    ) -> Result<String> {
        let port = self
            .rule
            .destination
            .0
            .plan
            .service()
            .ok_or(Error::Denied)?;
        if !policy::matches_root(self.rule.name, port, listener, request) {
            return Err(Error::Denied);
        }
        if !self.check(writer, observe(), true) {
            return Err(Error::Unknown);
        }
        let (g, task) = self.rule.destination;
        let result = writer.service_read(g, task, Some(self), idle, |host, args| {
            let recheck = || {
                self.check(writer, observe(), false)
                    .then_some(())
                    .ok_or(Value::Null)
            };
            recheck()?;
            let result = send(host, args)?;
            recheck()?;
            Ok(result)
        })?;
        result["untrusted_text"]
            .as_str()
            .map(str::to_owned)
            .ok_or(Error::Unavailable)
    }
}

impl Runtime<'_> {
    // The worker supplies actual runtime facts only. Execution plan, owner
    // and task identity are independently checked by the two SQL joins.
    fn matches(self, expected: &Binding, end: u64) -> bool {
        self.host == expected.host
            && self.cell == expected.cell
            && self.generation == 1
            && self.network == "private"
            && self.state == cells_core::State::Running
            && self.expires_at >= end
    }
}
