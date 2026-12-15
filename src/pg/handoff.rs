//! One live allocation, two separately enrolled principals. Authority
//! changes and command admission use the same short transaction. No DB
//! lock crosses worker I/O, even when the command outcome is uncertain.
use super::{Approval, Writer, cell_id, live};
#[cfg(test)]
mod tests;
use cells_core::{
    compute::label,
    handoff::{Action, Outcome, Receipt, Role, State, Status, key},
};
use postgres::{IsolationLevel, Transaction};
use serde::{Deserialize, Serialize};
#[cfg(test)]
pub(super) use tests::test_handoff;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    pub version: u32,
    pub owner: String,
    pub runner: String,
    pub host: String,
    pub sender: String,
    pub recipient: String,
}

pub fn fingerprint(s: &str) -> bool {
    s.len() == 64
        && s.as_bytes()
            .iter()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
impl Pair {
    pub fn valid(&self) -> bool {
        self.version == 1
            && label(&self.owner)
            && label(&self.runner)
            && label(&self.host)
            && self.owner != self.runner
            && self.sender != self.recipient
            && fingerprint(&self.sender)
            && fingerprint(&self.recipient)
    }
    pub fn agent(&self, leaf: &str) -> Option<Role> {
        if leaf == self.sender {
            Some(Role::Sender)
        } else if leaf == self.recipient {
            Some(Role::Recipient)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    cell: String,
    launch: live::Target,
}
impl Target {
    pub fn cell(&self) -> &str {
        &self.cell
    }
    pub fn name(&self) -> &str {
        &self.launch.name
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operation {
    Offer { until: u64 },
    Cancel { offer_id: String },
    Accept { offer_id: String },
    Revoke,
    Exec { command_sha256: String },
}
#[derive(Clone, Debug)]
pub struct Change {
    pub role: Role,
    pub binding_id: String,
    pub revision: u64,
    pub request_id: String,
    pub operation: Operation,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    Unknown,
    Conflict,
    Unavailable,
}
impl From<postgres::Error> for Error {
    fn from(_: postgres::Error) -> Self {
        Self::Unavailable
    }
}
type Result<T> = std::result::Result<T, Error>;

fn clock(tx: &mut Transaction<'_>) -> Result<u64> {
    let t: i64 = tx
        .query_one(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
            &[],
        )?
        .try_get(0)?;
    t.try_into().map_err(|_| Error::Unavailable)
}

fn single(n: u64) -> Result<()> {
    if n == 1 { Ok(()) } else { Err(Error::Conflict) }
}

fn participant(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Sender => "sender",
        Role::Recipient => "recipient",
    }
}
fn holder(state: State) -> &'static str {
    match state {
        State::Sender => "sender",
        State::Offered => "offered",
        State::Recipient => "recipient",
        State::Revoked => "revoked",
    }
}

fn target(tx: &mut Transaction<'_>, p: &Pair, cid: &str) -> Result<Target> {
    if !cell_id(cid) {
        return Err(Error::Denied);
    }
    let launch = live::resolve_in(tx, &p.runner, cid, 1, Approval::NONE, true)
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)?;
    if launch.host != p.host
        || launch.network != "none"
        || !key(&launch.launch_key)
        || launch.name != format!("sandbox-{}", &launch.launch_key[..12])
    {
        return Err(Error::Denied);
    }
    // Require the original running allocation, never an inherited name
    // or the first start of a stopped creation. Lock the actual assignment.
    tx.query_opt(
        "SELECT 1 FROM operations l JOIN ownership b USING(request_id)
        JOIN assignments a ON a.id=b.cell_id AND a.host=b.host
        WHERE l.request_id=$1 AND l.verb='run' AND l.network='none'
        AND l.actor=$2 AND l.cell_id=$3 AND l.host=$4 AND b.released_at IS NULL
        AND NOT EXISTS (SELECT FROM operations o WHERE o.cell_id=$3
           AND o.verb IN ('start','stop','delete','member-delete'))
        FOR SHARE OF b,a",
        &[&launch.launch_key, &p.runner, &cid, &p.host],
    )?
    .ok_or(Error::Denied)?;
    Ok(Target {
        cell: cid.into(),
        launch,
    })
}

struct Binding {
    status: Status,
    launch_key: String,
    pending: Option<String>,
}

fn binding(tx: &mut Transaction<'_>, p: &Pair, role: Role) -> Result<Binding> {
    let row = tx
        .query_opt(
            "SELECT binding_id,cell_id,expires_at,revision,holder,offer_id,
         offer_until,launch_key,pending FROM agent_handoffs WHERE sender=$1 AND recipient=$2
         AND runner=$3 AND owner=$4 AND host=$5 FOR UPDATE",
            &[&p.sender, &p.recipient, &p.runner, &p.owner, &p.host],
        )?
        .ok_or(Error::Unknown)?;
    let state = match row.try_get::<_, &str>(4)? {
        "sender" => State::Sender,
        "offered" => State::Offered,
        "recipient" => State::Recipient,
        "revoked" => State::Revoked,
        _ => return Err(Error::Unavailable),
    };
    let pending: Option<String> = row.try_get(8)?;
    let status = Status {
        binding_id: row.try_get(0)?,
        cell_id: row.try_get(1)?,
        generation: 1,
        expires_at: row.try_get::<_, i64>(2)? as u64,
        revision: row.try_get::<_, i64>(3)? as u64,
        role,
        state,
        offer_id: row.try_get(5)?,
        offer_until: row.try_get::<_, Option<i64>>(6)?.map(|v| v as u64),
        blocked: pending.is_some(),
    };
    let launch_key: String = row.try_get(7)?;
    if !status.valid() || !key(&launch_key) || pending.as_deref().is_some_and(|k| !key(k)) {
        return Err(Error::Unavailable);
    }
    Ok(Binding {
        status,
        launch_key,
        pending,
    })
}

fn record(tx: &mut Transaction<'_>, p: &Pair, r: &Receipt) -> Result<()> {
    if !r.valid() {
        return Err(Error::Denied);
    }
    let actor = match r.role {
        Role::Owner => &p.owner,
        Role::Sender => "handoff-sender",
        Role::Recipient => "handoff-recipient",
    };
    let verb = match r.action {
        Action::Offer => "handoff-offer",
        Action::Cancel => "handoff-cancel",
        Action::Accept => "handoff-accept",
        Action::Revoke => "handoff-revoke",
        Action::Bind => "handoff-bind",
        Action::Exec => "handoff-exec",
    };
    let state = if r.action == Action::Exec {
        "dispatched"
    } else {
        "ok"
    };
    single(tx.execute("INSERT INTO operations(request_id,actor,verb,state,host,cell_id,finished_at)
     VALUES ($1,$2,$3,$4,$5,$6,CASE WHEN $4='ok' THEN clock_timestamp() END) ON CONFLICT DO NOTHING",
     &[&r.request_id,&actor,&verb,&state,&p.host,&r.cell_id])?)
}
fn store(tx: &mut Transaction<'_>, r: &Receipt) -> Result<()> {
    let body = serde_json::to_string(r).map_err(|_| Error::Unavailable)?;
    single(tx.execute(
        "INSERT INTO handoff_receipts(request_id,binding_id,participant,body)
      VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",
        &[&r.request_id, &r.binding_id, &participant(r.role), &body],
    )?)
}
fn result(tx: &mut Transaction<'_>, status: &Status, request: &str) -> Result<Receipt> {
    let row = tx
        .query_opt(
            "SELECT body FROM handoff_receipts
       WHERE request_id=$1 AND binding_id=$2 AND participant=$3",
            &[&request, &status.binding_id, &participant(status.role)],
        )?
        .ok_or(Error::Unknown)?;
    let receipt =
        Receipt::parse(row.try_get::<_, &str>(0)?.as_bytes()).ok_or(Error::Unavailable)?;
    if receipt.role != status.role
        || receipt.binding_id != status.binding_id
        || receipt.request_id != request
        || receipt.cell_id != status.cell_id
        || receipt.expires_at != status.expires_at
        || receipt.revision > status.revision
    {
        return Err(Error::Unavailable);
    }
    Ok(receipt)
}
fn receipt(s: &Status, request: &str, action: Action) -> Receipt {
    Receipt {
        binding_id: s.binding_id.clone(),
        cell_id: s.cell_id.clone(),
        generation: 1,
        expires_at: s.expires_at,
        revision: s.revision,
        role: s.role,
        request_id: request.into(),
        action,
        outcome: Outcome::Confirmed,
        offer_id: None,
        offer_until: None,
        command_sha256: None,
        exit_code: None,
    }
}

impl Writer {
    fn handoff_transaction<T>(
        &self,
        p: &Pair,
        run: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        if !p.valid() {
            return Err(Error::Denied);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])?;
        let value = run(&mut tx)?;
        tx.commit()?;
        Ok(value)
    }

    pub fn handoff_target(&self, p: &Pair, cid: &str) -> Result<Target> {
        if !p.valid() || !cell_id(cid) {
            return Err(Error::Denied);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let launch = live::power(&mut db, &p.runner, cid, 1, Approval::NONE, true)
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Denied)?;
        if launch.host != p.host || launch.network != "none" {
            return Err(Error::Denied);
        }
        Ok(Target {
            cell: cid.into(),
            launch,
        })
    }

    pub fn bind_handoff(
        &self,
        p: &Pair,
        request: &str,
        t: &Target,
        expires: u64,
    ) -> Result<Receipt> {
        self.handoff_transaction(p, |tx| {
            if !key(request) || target(tx, p, t.cell())? != *t {
                return Err(Error::Denied);
            }
            let s = Status {
                binding_id: request.into(),
                cell_id: t.cell.clone(),
                generation: 1,
                expires_at: expires,
                revision: 1,
                role: Role::Owner,
                state: State::Sender,
                offer_id: None,
                offer_until: None,
                blocked: false,
            };
            if !s.active(clock(tx)?) {
                return Err(Error::Denied);
            }
            // Enrollment is one-use even if a future file switches the roles.
            if tx
                .query_opt(
                    "SELECT 1 FROM agent_handoffs WHERE sender IN ($1,$2)
                 OR recipient IN ($1,$2) LIMIT 1",
                    &[&p.sender, &p.recipient],
                )?
                .is_some()
            {
                return Err(Error::Conflict);
            }
            let r = receipt(&s, request, Action::Bind);
            record(tx, p, &r)?;
            single(tx.execute(
                "INSERT INTO agent_handoffs(binding_id,launch_key,cell_id,runner,owner,
                host,sender,recipient,expires_at,revision,holder)
                VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,1,'sender') ON CONFLICT DO NOTHING",
                &[
                    &request,
                    &t.launch.launch_key,
                    &t.cell,
                    &p.runner,
                    &p.owner,
                    &p.host,
                    &p.sender,
                    &p.recipient,
                    &(expires as i64),
                ],
            )?)?;
            store(tx, &r)?;
            if !s.active(clock(tx)?) {
                return Err(Error::Denied);
            }
            Ok(r)
        })
    }

    pub fn handoff_status(&self, p: &Pair, role: Role) -> Result<Status> {
        self.handoff_transaction(p, |tx| {
            let mut b = binding(tx, p, role)?;
            let s = &mut b.status;
            if !s.blocked && s.active(clock(tx)?) {
                s.blocked = match target(tx, p, &s.cell_id) {
                    Ok(current) => current.launch.launch_key != b.launch_key,
                    Err(Error::Denied) => true,
                    Err(e) => return Err(e),
                };
            }
            Ok(b.status)
        })
    }
    pub fn handoff_result(&self, p: &Pair, role: Role, request: &str) -> Result<Receipt> {
        self.handoff_transaction(p, |tx| {
            let b = binding(tx, p, role)?;
            result(tx, &b.status, request)
        })
    }

    /// The command claim and handoff transitions serialize here. A pending
    /// command stays blocked across restart, until a verified response
    /// commits. The owner can still terminate the delegation.
    pub fn handoff_apply(&self, p: &Pair, c: &Change, t: Option<&Target>) -> Result<Receipt> {
        self.handoff_transaction(p, |tx| {
            let mut b = binding(tx, p, c.role)?;
            let s = &b.status;
            if !key(&c.request_id) || c.binding_id != s.binding_id || c.revision != s.revision {
                return Err(Error::Conflict);
            }
            let action = match c.operation {
                Operation::Offer { .. } => Action::Offer,
                Operation::Cancel { .. } => Action::Cancel,
                Operation::Accept { .. } => Action::Accept,
                Operation::Revoke => Action::Revoke,
                Operation::Exec { .. } => Action::Exec,
            };
            if action != Action::Revoke {
                let expected = t.ok_or(Error::Denied)?;
                if expected.cell != s.cell_id
                    || b.launch_key != expected.launch.launch_key
                    || target(tx, p, &s.cell_id)? != *expected
                {
                    return Err(Error::Denied);
                }
            }
            let now = clock(tx)?;
            if !s.allows(action, now) {
                return Err(Error::Denied);
            }
            let mut r = receipt(s, &c.request_id, action);
            let mut next = s.clone();
            if action != Action::Exec {
                next.revision += 1;
                r.revision = next.revision;
                next.offer_id = None;
                next.offer_until = None;
            }
            match &c.operation {
                Operation::Offer { until } => {
                    if *until <= now || *until > now + 120 || *until > s.expires_at {
                        return Err(Error::Denied);
                    }
                    next.offer_id = Some(c.request_id.clone());
                    next.offer_until = Some(*until);
                    next.state = State::Offered;
                    r.offer_id = next.offer_id.clone();
                    r.offer_until = next.offer_until;
                }
                Operation::Cancel { offer_id } | Operation::Accept { offer_id } => {
                    if s.offer_id.as_ref() != Some(offer_id) {
                        return Err(Error::Conflict);
                    }
                    r.offer_id = Some(offer_id.clone());
                    r.offer_until = s.offer_until;
                    next.state = if action == Action::Cancel {
                        State::Sender
                    } else {
                        State::Recipient
                    };
                }
                Operation::Revoke => next.state = State::Revoked,
                Operation::Exec { command_sha256 } => {
                    r.command_sha256 = Some(command_sha256.clone());
                    r.outcome = Outcome::Unconfirmed;
                    b.pending = Some(c.request_id.clone());
                }
            }
            if !next.valid() {
                return Err(Error::Denied);
            }
            record(tx, p, &r)?;
            single(tx.execute(
                "UPDATE agent_handoffs SET revision=$2,holder=$3,offer_id=$4,offer_until=$5,
                    pending=$6 WHERE binding_id=$1 AND revision=$7",
                &[
                    &s.binding_id,
                    &(next.revision as i64),
                    &holder(next.state),
                    &next.offer_id,
                    &next.offer_until.map(|n| n as i64),
                    &b.pending,
                    &(s.revision as i64),
                ],
            )?)?;
            store(tx, &r)?;
            let end = clock(tx)?;
            if end < now
                || !s.allows(action, end)
                || (action == Action::Offer && next.offer_until.is_none_or(|d| d <= end))
            {
                return Err(Error::Denied);
            }
            Ok(r)
        })
    }

    pub fn confirm_handoff(&self, p: &Pair, claim: &Receipt, code: u8) -> Result<Receipt> {
        self.complete_command(p, claim, Some(code))
            .inspect_err(|e| {
                // The worker has replied. A rolled-back completion must keep the
                // fence. A lost commit acknowledgement must not undo a real commit.
                if *e == Error::Unavailable {
                    let _ = self.uncertain_handoff(p, &claim.request_id);
                }
            })
    }

    /// Called only by the serial worker queue before any request bytes have
    /// been sent. A missing or malformed worker response can never use this.
    pub fn cancel_unsent_handoff(&self, p: &Pair, claim: &Receipt) -> Result<Receipt> {
        self.complete_command(p, claim, None)
    }

    fn complete_command(&self, p: &Pair, claim: &Receipt, code: Option<u8>) -> Result<Receipt> {
        self.handoff_transaction(p, |tx| {
            let b = binding(tx, p, claim.role)?;
            let request = &claim.request_id;
            if b.pending.as_ref() != Some(request)
                || claim.outcome != Outcome::Unconfirmed
                || result(tx, &b.status, request)? != *claim
            {
                return Err(Error::Conflict);
            }
            let mut r = claim.clone();
            r.outcome = if code.is_some() {
                Outcome::Confirmed
            } else {
                Outcome::NotSent
            };
            r.exit_code = code.map(Into::into);
            if !r.valid() {
                return Err(Error::Unavailable);
            }
            let body = serde_json::to_string(&r).map_err(|_| Error::Unavailable)?;
            single(tx.execute(
                "UPDATE operations SET state='ok',finished_at=clock_timestamp(),
                    verb=CASE WHEN $4 THEN 'handoff-exec' ELSE 'handoff-exec-refused' END
                    WHERE request_id=$1 AND state='dispatched' AND verb='handoff-exec'
                    AND host=$2 AND cell_id=$3",
                &[&request, &p.host, &claim.cell_id, &code.is_some()],
            )?)?;
            single(tx.execute(
                "UPDATE handoff_receipts SET body=$2 WHERE request_id=$1",
                &[&request, &body],
            )?)?;
            single(tx.execute(
                "UPDATE agent_handoffs SET pending=NULL WHERE binding_id=$1 AND pending=$2",
                &[&b.status.binding_id, &request],
            )?)?;
            Ok(r)
        })
    }

    /// Keep the pending fence and private unconfirmed receipt. A server
    /// restart also treats any remaining dispatched operation as uncertain.
    pub fn uncertain_handoff(&self, p: &Pair, request: &str) -> Result<()> {
        self.handoff_transaction(p,|tx|{
            single(tx.execute("UPDATE operations o SET state='unconfirmed',finished_at=clock_timestamp()
              FROM agent_handoffs b WHERE b.pending=$1 AND b.sender=$2 AND b.recipient=$3
              AND b.runner=$4 AND b.owner=$5 AND b.host=$6 AND o.request_id=$1 AND o.state='dispatched'
              AND o.verb='handoff-exec'", &[&request,&p.sender,&p.recipient,&p.runner,&p.owner,&p.host])?)
        })
    }
}
