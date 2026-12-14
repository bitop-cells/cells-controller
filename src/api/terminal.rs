//! Optional agent PTYs. The worker already fences tty by generation. Never
//! pass the caller's argument vector or a legacy operator session key.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

// Limit both ledger growth and pressure on the serial control link. Only
// authenticated roster entries reach this table. One runner cannot consume
// another's allowance, even across simultaneous requests from fresh clients.
const PER_SECOND: usize = 32;
#[derive(Default)]
struct Budget(HashMap<String, VecDeque<Instant>>);
impl Budget {
    fn allow(&mut self, actor: &str, now: Instant) -> bool {
        let times = self.0.entry(actor.to_owned()).or_default();
        while times
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(1))
        {
            times.pop_front();
        }
        if times.len() >= PER_SECOND {
            return false;
        }
        times.push_back(now);
        true
    }
}
static BUDGET: LazyLock<Mutex<Budget>> = LazyLock::new(Mutex::default);

const MAX: u64 = (1 << 53) - 1;
const INPUT: usize = 4096;
const OUTPUT: usize = 16 * 1024;

#[derive(Deserialize)]
struct Request {
    generation: u64,
    terminal_id: String,
    #[serde(flatten)]
    action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
enum Action {
    Open { rows: u16, cols: u16 },
    Read { cursor: u64 },
    Input { sequence: u64, data: String },
    Resize { sequence: u64, rows: u16, cols: u16 },
    Close { sequence: u64 },
}

fn size(rows: u16, cols: u16) -> bool {
    (2..=200).contains(&rows) && (10..=400).contains(&cols)
}

fn chunk(data: &str, limit: usize) -> Option<usize> {
    if data.len() > 4 * limit.div_ceil(3) {
        return None;
    }
    let bytes = STANDARD.decode(data).ok()?;
    (bytes.len() <= limit && STANDARD.encode(&bytes) == data).then_some(bytes.len())
}

pub(super) fn target(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/cells/")?
        .strip_suffix("/terminal")
        .filter(|s| valid_id(s))
}

impl Request {
    fn parse(body: &[u8], key: &str) -> Option<Self> {
        let r: Self = serde_json::from_slice(body).ok()?;
        if !valid_hex(key)
            || !valid_hex(&r.terminal_id)
            || !(1..=MAX).contains(&r.generation)
            || (key == r.terminal_id) != matches!(r.action, Action::Open { .. })
        {
            return None;
        }
        let valid = match &r.action {
            Action::Open { rows, cols } => size(*rows, *cols),
            Action::Read { cursor } => *cursor <= MAX,
            Action::Input { sequence, data } => {
                (1..=MAX).contains(sequence) && chunk(data, INPUT).is_some_and(|n| n > 0)
            }
            Action::Resize {
                sequence,
                rows,
                cols,
            } => (1..=MAX).contains(sequence) && size(*rows, *cols),
            Action::Close { sequence } => (1..=MAX).contains(sequence),
        };
        valid.then_some(r)
    }

    fn command(&self, actor: &str, owner: &str, id: &str) -> Vec<String> {
        let reference = format!("{id}@{}", self.generation);
        // Keep the terminal namespace bound to the original member, not
        // just the service account. None of these fields come from argv.
        let binding = format!(
            "cells/agent-tty/v1/{actor}/{owner}/{reference}/{}",
            self.terminal_id
        );
        let session: String = Sha256::digest(binding)[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let (op, tail) = match &self.action {
            Action::Open { rows, cols } => ("agent-open", vec![rows.to_string(), cols.to_string()]),
            Action::Read { cursor } => ("agent-read", vec![cursor.to_string()]),
            Action::Input { sequence, data } => {
                ("agent-input", vec![sequence.to_string(), data.clone()])
            }
            Action::Resize {
                sequence,
                rows,
                cols,
            } => (
                "agent-resize",
                vec![sequence.to_string(), rows.to_string(), cols.to_string()],
            ),
            Action::Close { sequence } => ("agent-close", vec![sequence.to_string()]),
        };
        let mut args = vec!["tty".to_owned(), reference, op.to_owned(), session];
        args.extend(tail);
        args
    }

    // Decode untrusted worker data before marking the intent confirmed.
    fn validated(&self, id: &str, v: Value) -> Option<Value> {
        let len = v.as_object()?.len();
        let seq = v["sequence"].as_u64()?;
        if seq > MAX || v["id"] != id {
            return None;
        }
        match self.action {
            Action::Read { cursor } => {
                let bytes = chunk(v["data"].as_str()?, OUTPUT)? as u64;
                let next = cursor.checked_add(bytes)?;
                if len != 6
                    || next > MAX
                    || v["cursor"] != cursor
                    || v["next_cursor"] != next
                    || (v["done"].as_bool()? && bytes != 0)
                {
                    return None;
                }
            }
            Action::Open { .. } if len == 2 && seq == 0 => (),
            Action::Input { sequence, .. }
            | Action::Resize { sequence, .. }
            | Action::Close { sequence }
                if len == 2 && seq == sequence => {}
            _ => return None,
        }
        Some(v)
    }
}

fn clock() -> Option<u64> {
    Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())
}

fn lease(status: &Value, reference: &str, name: &str, network: &str, now: u64) -> Option<u64> {
    let (id, generation) = reference.split_once('@')?;
    let end = status["expires_at"].as_u64()?;
    (status["id"] == id
        && status["name"] == name
        && status["image"] == "ubuntu:24.04"
        && status["state"] == "running"
        && status["network"] == network
        && matches!(network, "none" | "internet" | "project")
        && status["generation"] == generation.parse::<u64>().ok()?
        && end > now
        && end <= now.checked_add(3605)?)
    .then_some(end)
}

// Bind the status and terminal jobs to one authenticated worker session.
// Never let a job migrate onto a replacement link between these two reads.
fn send(hub: &Hub, host: &str, epoch: &Arc<()>, args: &[&str]) -> Option<Value> {
    let (tx, rx) = mpsc::sync_channel(1);
    let (mut job, _) = Job::new(args, false, tx, Instant::now());
    job.until = Instant::now() + Duration::from_secs(2);
    {
        let mut sessions = hub.sessions.lock().ok()?;
        let s = sessions.get_mut(host)?;
        if !Arc::ptr_eq(epoch, &s.stream_epoch) {
            return None;
        }
        s.submit(job).ok()?;
    }
    // The caller times out before the link's own read deadline. A slow
    // exchange can still finish on that link, so never resubmit it here.
    let v = rx.recv_timeout(Duration::from_secs(9)).ok()?.ok()?;
    Arc::ptr_eq(epoch, &hub.sessions.lock().ok()?.get(host)?.stream_epoch).then_some(v)
}

fn perform(
    hub: &Hub,
    request: &Request,
    host: &str,
    args: &[&str],
    name: &str,
    network: &str,
) -> Option<Value> {
    let epoch = hub.sessions.lock().ok()?.get(host)?.stream_epoch.clone();
    let id = args.get(1)?.split_once('@')?.0;
    let status = send(hub, host, &epoch, &["status", id])?;
    let end = lease(&status, args[1], name, network, clock()?)?;
    let result = send(hub, host, &epoch, args)?;
    if clock()? >= end {
        return None;
    }
    request.validated(id, result)
}

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    account: &Account,
    id: &str,
    method: &str,
    key: Option<&str>,
    body: &[u8],
) -> Answer {
    let Some(owner) = account.project_owner(actor) else {
        return denied();
    };
    if method != "POST" || !valid_id(id) {
        return denied();
    }
    let Some(key) = key else { return bad() };
    let Some(request) = Request::parse(body, key) else {
        return bad();
    };
    let Some(writer) = &hub.writer else {
        return failed();
    };
    if !BUDGET
        .lock()
        .is_ok_and(|mut budget| budget.allow(actor, Instant::now()))
    {
        return error(429, "terminal request rate exceeded");
    }
    let command = request.command(actor, owner, id);
    let args = command.iter().map(String::as_str).collect::<Vec<_>>();
    let result = writer.terminal(
        actor,
        key,
        &args,
        account.approval(),
        |host, cmd, name, network| {
            perform(hub, &request, host, cmd, name, network)
                .ok_or_else(|| json!({"error":"terminal unavailable"}))
        },
    );
    match result {
        Ok(Some(mut v)) => {
            v["request_id"] = json!(key);
            reply(200, v)
        }
        Ok(None) => denied(),
        Err(_) => error(
            409,
            "terminal outcome unconfirmed; read the same cursor with a fresh request ID",
        ),
    }
}

#[cfg(test)]
mod tests;
