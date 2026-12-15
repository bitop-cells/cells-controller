//! The final check and the unique operation claim share the cancellation
//! lock. Once admitted, an occurrence can only settle, never become due again.
use super::*;

fn audit(tx: &mut Transaction<'_>, b: &Binding, request: &str, verb: &str) -> Result<()> {
    if !key(request) || request == b.plan.schedule_id {
        return Err(Error::Invalid);
    }
    let state = if verb == "exec" { "dispatched" } else { "ok" };
    check(
        tx.execute(
            "INSERT INTO operations(request_id,actor,verb,host,cell_id,state,finished_at)
         VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $6='ok' THEN clock_timestamp() END)
         ON CONFLICT DO NOTHING",
            &[&request, &b.runner, &verb, &b.host, &b.plan.cell_id, &state],
        )? == 1,
    )
}

fn finish_if_done(s: &mut Status) {
    if s.state == State::Active
        && s.runs.iter().all(|r| {
            matches!(
                r.state,
                RunState::Passed | RunState::Failed | RunState::Missed
            )
        })
    {
        s.state = State::Completed;
    }
}

fn cancel_pending(s: &mut Status) {
    for r in &mut s.runs {
        if r.state == RunState::Pending {
            r.state = RunState::Cancelled;
        }
    }
}

fn pending(s: &Status) -> Option<usize> {
    if s.state != State::Active || s.runs.iter().any(|r| r.state == RunState::Running) {
        return None;
    }
    s.runs.iter().position(|r| r.state == RunState::Pending)
}

pub(super) fn block_pending(s: &mut Status) -> Result<()> {
    let i = pending(s).ok_or(Error::Conflict)?;
    s.runs[i].state = RunState::Blocked;
    s.state = State::Blocked;
    cancel_pending(s);
    Ok(())
}

fn window(s: &Status, i: usize) -> std::ops::Range<u64> {
    let due = s.runs[i].due_at;
    due..(due + s.plan.interval_seconds.min(15)).min(s.plan.expires_at)
}

// Never infer an outcome from guest state or try a second execution.
pub(super) fn settle(
    tx: &mut Transaction<'_>,
    s: &mut Status,
    request: &str,
    exit: Option<u8>,
) -> Result<()> {
    let run = s
        .runs
        .iter_mut()
        .find(|r| r.operation_id.as_deref() == Some(request) && r.state == RunState::Running)
        .ok_or(Error::Conflict)?;
    let state = if exit.is_some() { "ok" } else { "unconfirmed" };
    check(
        tx.execute(
            "UPDATE operations o SET state=$4,finished_at=clock_timestamp()
         FROM scheduled_checks c JOIN runner_schedules s USING(schedule_id)
         WHERE c.schedule_id=$1 AND c.number=$2 AND c.request_id=$3
           AND o.request_id=c.request_id AND o.state='dispatched' AND o.verb='exec'
           AND o.actor=s.actor AND o.host=s.host AND o.cell_id=$5 AND s.retired_at IS NULL",
            &[
                &s.plan.schedule_id,
                &(run.number as i16),
                &request,
                &state,
                &s.plan.cell_id,
            ],
        )? == 1,
    )?;
    run.exit_code = exit;
    run.state = match exit {
        Some(0) => RunState::Passed,
        Some(_) => RunState::Failed,
        None => RunState::Unconfirmed,
    };
    if exit.is_none() && s.state == State::Active {
        s.state = State::Blocked;
        cancel_pending(s);
    }
    finish_if_done(s);
    save(tx, s)
}

impl Writer {
    pub fn start_schedule(&self, b: &Binding, request: &str) -> Result<Status> {
        self.schedule_tx(|tx| {
            let (mut s, launch) = load(tx, b)?;
            check(s.state == State::Approved && target(tx, b)?.launch_key == launch)?;
            audit(tx, b, request, "schedule-start")?;
            let now = clock(tx)?;
            check(s.can_start(now))?;
            s.start_request_id = Some(request.into());
            s.started_at = Some(now);
            s.state = State::Active;
            for number in 1..=s.plan.count {
                s.runs.push(Run {
                    number,
                    due_at: now + number * s.plan.interval_seconds,
                    state: RunState::Pending,
                    operation_id: None,
                    admitted_at: None,
                    exit_code: None,
                });
            }
            save(tx, &s)?;
            check(clock(tx)? < s.runs[0].due_at)?;
            Ok(s)
        })
    }

    pub fn cancel_schedule(&self, b: &Binding, start: &str, request: &str) -> Result<Status> {
        self.schedule_tx(|tx| {
            let (mut s, _) = load(tx, b)?;
            check(s.state == State::Active && s.start_request_id.as_deref() == Some(start))?;
            audit(tx, b, request, "schedule-cancel")?;
            s.state = State::Cancelled;
            s.cancel_request_id = Some(request.into());
            cancel_pending(&mut s);
            save(tx, &s)?;
            Ok(s)
        })
    }

    /// Skip elapsed windows even across a long outage. Only the current
    /// window can lead to a worker probe, never a backlog of old checks.
    pub fn schedule_due(&self, b: &Binding) -> Result<Option<Run>> {
        self.schedule_tx(|tx| {
            let (mut s, _) = load(tx, b)?;
            let now = clock(tx)?;
            let mut changed = false;
            while let Some(i) = pending(&s) {
                if now < window(&s, i).end {
                    break;
                }
                s.runs[i].state = RunState::Missed;
                changed = true;
            }
            if changed {
                finish_if_done(&mut s);
                save(tx, &s)?;
            }
            Ok(pending(&s)
                .filter(|&i| window(&s, i).contains(&now))
                .map(|i| s.runs[i].clone()))
        })
    }

    pub fn block_schedule(&self, b: &Binding, number: u64) -> Result<()> {
        self.schedule_tx(|tx| {
            let (mut s, _) = load(tx, b)?;
            check(pending(&s).is_some_and(|i| s.runs[i].number == number))?;
            block_pending(&mut s)?;
            save(tx, &s)
        })
    }

    /// Called only at authenticated worker dequeue. Failures before commit
    /// roll back both the exec intent and the durable slot reservation.
    pub fn admit_schedule(
        &self,
        b: &Binding,
        number: u64,
        fresh: impl FnOnce() -> bool,
    ) -> Result<String> {
        self.schedule_tx(|tx| {
            let (mut s, launch) = load(tx, b)?;
            let i = pending(&s).ok_or(Error::Conflict)?;
            check(s.runs[i].number == number && target(tx, b)?.launch_key == launch)?;
            let open = window(&s, i);
            check(open.contains(&clock(tx)?))?;
            let request: String = tx
                .query_one("SELECT replace(gen_random_uuid()::text,'-','')", &[])?
                .try_get(0)?;
            audit(tx, b, &request, "exec")?;
            check(
                tx.execute(
                    "INSERT INTO scheduled_checks(schedule_id,number,request_id)
                 VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
                    &[&b.plan.schedule_id, &(number as i16), &request],
                )? == 1,
            )?;
            let now = clock(tx)?;
            check(open.contains(&now))?;
            let r = &mut s.runs[i];
            r.operation_id = Some(request.clone());
            r.admitted_at = Some(now);
            r.state = RunState::Running;
            save(tx, &s)?;
            check((now..open.end).contains(&clock(tx)?) && fresh())?;
            Ok(request)
        })
    }

    pub fn finish_schedule(&self, b: &Binding, request: &str, exit: Option<u8>) -> Result<()> {
        self.schedule_tx(|tx| {
            let (mut s, _) = load(tx, b)?;
            settle(tx, &mut s, request, exit)
        })
    }
}
