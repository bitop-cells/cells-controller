//! Isolated cross-worker relay. No production listener or dispatch path.
//! The controller owns the policy and checks the ledger before issuing a
//! grant. A worker receives only its own one-use ticket over its control
//! session. Workers remain responsible for verifying local VM attachments.
use cells_core::{
    link::{self, Server},
    project::network::{Endpoint, Policy},
};
use std::{
    io::{self, ErrorKind, Read, Write},
    path::Path,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

mod registry;
pub use registry::Registry;

// Leave one second for the destination guest inside the 3 s handshake.
const JOIN: Duration = Duration::from_secs(2);
const IDLE: Duration = Duration::from_secs(45);
const TICK: Duration = Duration::from_millis(4);
const LIMIT: usize = 16;
static STREAMS: AtomicUsize = AtomicUsize::new(0);
pub type Ticket = [u8; 32];

fn denied() -> io::Error {
    ErrorKind::PermissionDenied.into()
}

fn clock() -> io::Result<Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| denied())
}

fn leaf<'a>(stream: &'a Server, protocol: &[u8]) -> io::Result<&'a [u8]> {
    if stream.conn.is_handshaking() || stream.conn.alpn_protocol() != Some(protocol) {
        return Err(denied());
    }
    stream
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|v| v.as_ref())
        .ok_or_else(denied)
}

struct Identity {
    host: String,
    cert: Vec<u8>,
}

/// One handle per registered, pinned control connection. Its owner must
/// drop it on session loss. Reconnecting with the same leaf gets a new epoch.
pub struct Control(Arc<Identity>);
impl Control {
    pub fn bind(dir: &Path, host: &str, initial: &[u8], control: &Server) -> io::Result<Self> {
        let cert = leaf(control, link::PROTOCOL)?;
        if !cells_core::compute::label(host) || !link::pinned(dir, host, initial, cert)? {
            return Err(denied());
        }
        Ok(Self(Arc::new(Identity {
            host: host.into(),
            cert: cert.into(),
        })))
    }
}

/// A single installation of a controller-validated grant. Removal or drop
/// terminates all pending joins and active streams from that installation.
pub struct Grant {
    policy: Policy,
    deadline: Instant,
    alive: Arc<AtomicBool>,
}

impl Grant {
    /// The verifier must check the exact policy in the primary ledger and
    /// against fresh worker observations. It runs before any tickets exist.
    pub fn install(policy: Policy, verify: impl FnOnce(&Policy) -> bool) -> io::Result<Self> {
        let start = Instant::now();
        let now = clock()?;
        if !policy.valid() || now.as_secs() < policy.issued_at || now.as_secs() >= policy.expires_at
        {
            return Err(denied());
        }
        if !verify(&policy) {
            return Err(denied());
        }
        let deadline = start + (Duration::from_secs(policy.expires_at) - now);
        Ok(Self {
            policy,
            deadline,
            alive: Arc::new(AtomicBool::new(true)),
        })
    }
    /// Advisory liveness only. Opening a stream still requires both controls.
    pub fn active(&self) -> bool {
        self.alive.load(Ordering::Acquire)
            && Instant::now() < self.deadline
            && clock().is_ok_and(|now| {
                (self.policy.issued_at..self.policy.expires_at).contains(&now.as_secs())
            })
    }
    pub fn revoke(&self) {
        self.alive.store(false, Ordering::Release);
    }
    /// The controller selects the source and destination from trusted
    /// observations. Ticket possession cannot change either endpoint.
    pub fn reserve(
        &self,
        from: (&Control, &Endpoint),
        to: (&Control, &Endpoint),
        port: u16,
    ) -> io::Result<Pending> {
        let ((a, source), (b, destination)) = (from, to);
        if a.0.host != source.host
            || b.0.host != destination.host
            || source.host == destination.host
            || a.0.cert == b.0.cert
            || !self
                .policy
                .permits(clock()?.as_secs(), source, destination, port)
        {
            return Err(denied());
        }
        let lease = Lease {
            alive: Arc::clone(&self.alive),
            controls: [Arc::downgrade(&a.0), Arc::downgrade(&b.0)],
            deadline: self.deadline,
            issued: self.policy.issued_at,
            expiry: self.policy.expires_at,
            _slot: Slot::take()?,
        };
        lease.check()?;
        let mut tickets = [[0; 32]; 2];
        for ticket in &mut tickets {
            rustls::crypto::aws_lc_rs::default_provider()
                .secure_random
                .fill(ticket)
                .map_err(|_| denied())?;
        }
        if tickets[0] == tickets[1] {
            return Err(denied());
        }
        Ok(Pending {
            lease,
            tickets,
            until: Instant::now() + JOIN,
            peers: [None, None],
        })
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        self.revoke();
    }
}

struct Slot;
impl Slot {
    fn take() -> io::Result<Self> {
        STREAMS
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |n| {
                (n < LIMIT).then_some(n + 1)
            })
            .map(|_| Self)
            .map_err(|_| denied())
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        STREAMS.fetch_sub(1, Ordering::Release);
    }
}

struct Lease {
    alive: Arc<AtomicBool>,
    controls: [Weak<Identity>; 2],
    deadline: Instant,
    issued: u64,
    expiry: u64,
    _slot: Slot,
}

impl Lease {
    fn check(&self) -> io::Result<()> {
        if Instant::now() >= self.deadline
            || !(self.issued..self.expiry).contains(&clock()?.as_secs())
            || !self.alive.load(Ordering::Acquire)
            || self.controls.iter().any(|c| c.strong_count() == 0)
        {
            return Err(denied());
        }
        Ok(())
    }
}

pub struct Pending {
    lease: Lease,
    tickets: [Ticket; 2],
    until: Instant,
    peers: [Option<Server>; 2],
}

impl Pending {
    /// Deliver each ticket to the corresponding control stream only.
    pub fn tickets(&self) -> &[Ticket; 2] {
        &self.tickets
    }
    fn check(&self) -> io::Result<()> {
        if Instant::now() >= self.until {
            return Err(ErrorKind::TimedOut.into());
        }
        self.lease.check()
    }
    /// The dispatcher reads exactly 32 bytes from the authenticated data
    /// stream before routing it here. Never wait for a peer under a lock.
    pub fn join(&mut self, ticket: Ticket, peer: Server) -> io::Result<()> {
        self.check()?;
        let cert = leaf(&peer, link::DATA_PROTOCOL)?;
        let index = self
            .tickets
            .iter()
            .position(|t| *t == ticket)
            .ok_or_else(denied)?;
        let expected = self.lease.controls[index].upgrade().ok_or_else(denied)?;
        if self.peers[index].is_some() || cert != expected.cert {
            return Err(denied());
        }
        peer.sock.set_nonblocking(true)?;
        self.peers[index] = Some(peer);
        Ok(())
    }

    /// Own both TLS connections in one bounded loop. Each direction has
    /// backpressure independently. Guest FIN frames pass through unchanged.
    pub fn run(self) -> io::Result<()> {
        self.check()?;
        let [Some(mut a), Some(mut b)] = self.peers else {
            return Err(denied());
        };
        let mut up = Direction::new(32 << 20);
        let mut down = Direction::new(128 << 20);
        let mut activity = Instant::now();
        loop {
            self.lease.check()?;
            let sent = pump(&mut a, &mut b, &mut up)?;
            self.lease.check()?;
            let received = pump(&mut b, &mut a, &mut down)?;
            if up.closed && down.closed && !a.conn.wants_write() && !b.conn.wants_write() {
                return Ok(());
            }
            if sent || received {
                activity = Instant::now();
            } else if activity.elapsed() >= IDLE {
                return Err(ErrorKind::TimedOut.into());
            } else {
                thread::sleep(TICK);
            }
        }
    }
}

struct Direction {
    remaining: usize,
    closed: bool,
}
impl Direction {
    fn new(remaining: usize) -> Self {
        Self {
            remaining,
            closed: false,
        }
    }
    fn charge(&mut self, n: usize) -> io::Result<()> {
        self.remaining = self.remaining.checked_sub(n).ok_or_else(denied)?;
        Ok(())
    }
}

fn pump(src: &mut Server, dst: &mut Server, direction: &mut Direction) -> io::Result<bool> {
    if dst.conn.wants_write() {
        match dst.conn.write_tls(&mut dst.sock) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(_) => return Ok(true),
        }
    }
    if direction.closed {
        return Ok(false);
    }
    let mut buf = [0; 16384];
    let n = match src.conn.reader().read(&mut buf) {
        Err(e) if e.kind() == ErrorKind::WouldBlock => match src.conn.read_tls(&mut src.sock) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(_) => {
                let state = src.conn.process_new_packets().map_err(io::Error::other)?;
                if state.plaintext_bytes_to_read() == 0 && !state.peer_has_closed() {
                    return Ok(false);
                }
                src.conn.reader().read(&mut buf)?
            }
        },
        result => result?,
    };
    if n == 0 {
        // Authenticated TLS close_notify follows all plaintext in this
        // direction. Drain the opposite direction independently. A bare
        // transport EOF above is still an abort, as is policy withdrawal.
        direction.closed = true;
        dst.conn.send_close_notify();
        return Ok(true);
    }
    direction.charge(n)?;
    dst.conn.writer().write_all(&buf[..n])?;
    Ok(true)
}

#[test]
fn byte_limits_are_independent_and_include_framing() {
    for cap in [32 << 20, 128 << 20] {
        let mut direction = Direction::new(cap);
        direction.charge(cap - 2).unwrap();
        assert!(direction.charge(3).is_err());
        direction.charge(2).unwrap();
        assert!(direction.charge(1).is_err());
    }
}
