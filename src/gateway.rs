//! Trial-only second protocol on the existing authenticated worker gateway.
//! No guest may select an address, outside host, or arbitrary worker verb.
#[cfg(feature = "long-services")]
pub(crate) mod ingress;
use super::*;
use cells_controller::{
    pg::projects::Error,
    relay::{Grant, Registry},
};
use cells_core::project::network::{Endpoint, Policy};
use std::{
    io::{Read, Write},
    sync::LazyLock,
    time::SystemTime,
};

struct Binding {
    policy: Policy,
    grant: Grant,
    source: Endpoint,
    destination: Endpoint,
}
static ACTIVE: LazyLock<Mutex<HashMap<String, Arc<Binding>>>> = LazyLock::new(Default::default);
static REGISTRY: LazyLock<Registry> = LazyLock::new(Default::default);

pub(super) fn enabled() -> Option<String> {
    let actor = env::var("CELLS_RELAY_RUNNER").ok()?;
    (cells_core::compute::label(&actor) && actor != "operator").then_some(actor)
}
pub(super) fn worker_lost(host: &str) {
    if let Ok(mut active) = ACTIVE.lock() {
        active.retain(|_, b| {
            if b.source.host == host || b.destination.host == host {
                b.grant.revoke();
                false
            } else {
                true
            }
        });
    }
}

// A split receipt can outlive its in-memory binding after session loss.
pub(super) fn installed(key: &str, policy: &Policy) -> bool {
    enabled().as_deref() == Some(policy.runner.as_str())
        && ACTIVE.lock().is_ok_and(|active| {
            active
                .get(key)
                .is_some_and(|b| &b.policy == policy && b.grant.active())
        })
}

pub(super) fn remove(key: &str) -> Result<(), Error> {
    if let Some(b) = ACTIVE.lock().map_err(|_| Error::Unavailable)?.remove(key) {
        b.grant.revoke();
    }
    Ok(())
}

fn endpoints(p: &Policy) -> Option<(Endpoint, Endpoint)> {
    if p.endpoints.len() != 2 || p.rules.len() != 1 || !p.valid() {
        return None;
    }
    let named = |n: &str| {
        let id = &p.project.members.iter().find(|m| m.name == n)?.cell_id;
        p.endpoints.iter().find(|e| &e.cell_id == id).cloned()
    };
    let a = named(&p.rules[0].from)?;
    let b = named(&p.rules[0].to)?;
    (a.host != b.host).then_some((a, b))
}

pub(super) fn install(hub: &Hub, key: &str, p: &Policy) -> Result<(), Error> {
    if enabled().as_deref() != Some(&p.runner) {
        return Err(Error::Denied);
    }
    let (source, destination) = endpoints(p).ok_or(Error::Invalid)?;
    let writer = hub.writer.as_ref().ok_or(Error::Unavailable)?;
    let grant = Grant::install(p.clone(), |policy| {
        writer.relay_policy_current(&p.runner, &p.owner, policy) == Ok(true)
    })
    .map_err(|_| Error::Unavailable)?;
    let sessions = hub.sessions.lock().map_err(|_| Error::Unavailable)?;
    for e in &p.endpoints {
        sessions
            .get(&e.host)
            .and_then(|s| s.control.as_ref())
            .ok_or(Error::Unavailable)?;
    }
    let mut map = ACTIVE.lock().map_err(|_| Error::Unavailable)?;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    map.retain(|_, b| b.policy.expires_at > now);
    if !map.is_empty() {
        return Err(Error::Conflict);
    }
    map.insert(
        key.into(),
        Arc::new(Binding {
            policy: p.clone(),
            grant,
            source,
            destination,
        }),
    );
    Ok(())
}

// A peer cannot extend the introductory deadline by trickling single bytes.
fn receive<const N: usize>(c: &mut Server, start: Instant) -> io::Result<[u8; N]> {
    let mut data = [0; N];
    let mut buf = &mut data[..];
    while !buf.is_empty() {
        let left = Duration::from_secs(2)
            .checked_sub(start.elapsed())
            .ok_or_else(|| fail("relay timeout"))?;
        c.sock.set_read_timeout(Some(left))?;
        let n = c.read(buf)?;
        if n == 0 {
            return Err(fail("short relay request"));
        }
        buf = &mut buf[n..];
    }
    Ok(data)
}

pub(super) fn data(hub: &Hub, mut peer: Server, cert: &[u8]) -> io::Result<()> {
    let no = || fail("relay unavailable");
    let start = Instant::now();
    let pins = link::PinSet::load(&hub.credentials)?;
    let mut names = hub
        .hosts
        .iter()
        .zip(&hub.pins)
        .filter(|(host, pin)| pins.matches(host, pin, cert));
    let (Some((host, _)), None) = (names.next(), names.next()) else {
        return Err(no());
    };
    match receive::<1>(&mut peer, start)?[0] {
        b'D' => return REGISTRY.route(receive(&mut peer, start)?, peer),
        b'S' => (),
        _ => return Err(no()),
    }
    let key = String::from_utf8(receive::<32>(&mut peer, start)?.to_vec()).map_err(|_| no())?;
    let binding = ACTIVE
        .lock()
        .map_err(|_| no())?
        .get(&key)
        .cloned()
        .ok_or_else(no)?;
    let p = &binding.policy;
    if host != &binding.source.host
        || enabled().as_deref() != Some(&p.runner)
        || hub
            .writer
            .as_ref()
            .ok_or_else(no)?
            .relay_policy_current(&p.runner, &p.owner, p)
            != Ok(true)
    {
        return Err(no());
    }
    let target = &binding.destination.host;
    let mut pending = {
        let sessions = hub.sessions.lock().map_err(|_| no())?;
        let a = sessions
            .get(host)
            .and_then(|s| s.control.as_ref())
            .ok_or_else(no)?;
        let b = sessions
            .get(target)
            .and_then(|s| s.control.as_ref())
            .ok_or_else(no)?;
        binding.grant.reserve(
            (a, &binding.source),
            (b, &binding.destination),
            p.rules[0].port,
        )?
    };
    let expected = pending.tickets()[0];
    peer.sock.set_write_timeout(Some(Duration::from_secs(1)))?;
    peer.write_all(&expected)?;
    peer.flush()?;
    let echoed = receive(&mut peer, start)?;
    if expected != echoed {
        return Err(no());
    }
    pending.join(echoed, peer)?;
    REGISTRY.serve(pending, |tickets| {
        let ticket = tickets[1]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let (tx, _rx) = mpsc::sync_channel(1);
        let (mut job, _) = Job::new(
            &["project-accept", &key, &ticket],
            false,
            tx,
            Instant::now(),
        );
        job.until = Instant::now() + Duration::from_secs(1);
        job.read_timeout = Duration::from_secs(3);
        hub.sessions
            .lock()
            .map_err(|_| no())?
            .get_mut(target)
            .ok_or_else(no)?
            .submit(job)
            .map_err(|_| no())
    })
}
