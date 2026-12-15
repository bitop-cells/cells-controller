//! Run with python3 -B tests/relay.py. Real hybrid TLS, disposable pins,
//! loopback only. The two controller session lifetimes are driven here.
#![cfg(feature = "pg")]
#[path = "relay/support.rs"]
mod support;
use cells_controller::relay::{Grant, Pending, Registry, Ticket};
use cells_core::link::{self, Client};
use std::sync::{Arc, mpsc};
use std::{
    io::{self, ErrorKind, Read, Write},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use support::*;
fn worker(name: &str, ticket: Ticket, pending: &mut Pending) -> io::Result<Client> {
    let (worker, ctrl) = pair(name, true, true);
    let mut worker = worker?;
    let mut ctrl = ctrl?;
    worker.write_all(&ticket)?;
    worker.flush()?;
    let mut received = [0; 32];
    ctrl.read_exact(&mut received)?;
    pending.join(received, ctrl)?;
    Ok(worker)
}

fn closed(c: &mut Client) {
    match c.read(&mut [0]) {
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionAborted
            ) => {}
        other => panic!("connection survived or received data {other:?}"),
    }
}

#[test]
#[ignore = "use tests/relay.py for disposable identities"]
fn encrypted_project_relay() {
    for data in [false, true] {
        let (client, server) = pair("alpha", data, !data);
        assert!(client.is_err() && server.is_err());
    }
    let (a, mut ac, mut a_server) = control("alpha");
    let (mut b, mut bc, mut b_server) = control("beta");
    let p = policy();
    let source = &p.endpoints[0];
    let dest = &p.endpoints[1];
    assert!(p.resolve(now(), source, "db.shop.cells.internal").is_some());
    assert!(p.resolve(now(), dest, "api.shop.cells.internal").is_none());
    assert!(Grant::install(p.clone(), |_| false).is_err());
    let grant = Grant::install(p.clone(), |candidate| candidate == &p).unwrap();
    let mut stale = dest.clone();
    stale.generation += 1;
    assert!(grant.reserve((&a, source), (&b, &stale), 5432).is_err());
    assert!(grant.reserve((&b, dest), (&a, source), 5432).is_err());
    assert!(grant.reserve((&b, source), (&a, dest), 5432).is_err());
    assert!(grant.reserve((&a, source), (&b, dest), 5433).is_err());
    let full: Vec<_> = (0..16)
        .map(|_| grant.reserve((&a, source), (&b, dest), 5432).unwrap())
        .collect();
    assert!(grant.reserve((&a, source), (&b, dest), 5432).is_err());
    drop(full);

    let mut pending = grant.reserve((&a, source), (&b, dest), 5432).unwrap();
    let [first, second] = *pending.tickets();
    assert!(worker("gamma", first, &mut pending).is_err());
    assert!(worker("beta", first, &mut pending).is_err());
    assert!(worker("alpha", [0; 32], &mut pending).is_err());
    let mut waiting = worker("alpha", first, &mut pending).unwrap();
    assert!(worker("alpha", first, &mut pending).is_err());
    drop((b, bc, b_server));
    (b, bc, b_server) = control("beta");
    assert!(worker("beta", second, &mut pending).is_err());
    drop(pending);
    closed(&mut waiting);

    // No second worker joins. Without any manual removal, the orphaned
    // connection must be cut inside the worker handshake deadline.
    let registry = Arc::new(Registry::default());
    let inbox = Arc::clone(&registry);
    let pair_to_run = grant.reserve((&a, source), (&b, dest), 5432).unwrap();
    let (send, recv) = mpsc::channel();
    let waiter = thread::spawn(move || {
        inbox.serve(pair_to_run, |keys| {
            send.send(keys).unwrap();
            Ok(())
        })
    });
    let [ka, kb] = recv.recv_timeout(Duration::from_secs(1)).unwrap();
    let (_, other) = pair("gamma", true, true);
    assert!(registry.route(ka, other.unwrap()).is_err());
    let (client, server) = pair("alpha", true, true);
    let mut orphan = client.unwrap();
    registry.route(ka, server.unwrap()).unwrap();
    closed(&mut orphan);
    assert_eq!(
        waiter.join().unwrap().unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    let (_, late) = pair("beta", true, true);
    assert!(registry.route(kb, late.unwrap()).is_err());

    let mut broken = grant.reserve((&a, source), (&b, dest), 5432).unwrap();
    let [ka, kb] = *broken.tickets();
    let mut writer = worker("alpha", ka, &mut broken).unwrap();
    let mut reader = worker("beta", kb, &mut broken).unwrap();
    let relay = thread::spawn(move || broken.run());
    writer.write_all(b"\0\x08part").unwrap();
    writer.flush().unwrap();
    let mut start = [0; 6];
    reader.read_exact(&mut start).unwrap();
    assert_eq!(&start, b"\0\x08part");
    drop(writer);
    closed(&mut reader);
    assert_eq!(
        relay.join().unwrap().unwrap_err().kind(),
        ErrorKind::UnexpectedEof
    );

    for end in ["graceful", "withdraw", "control loss", "expiry"] {
        let mut current = p.clone();
        if end == "expiry" {
            current.expires_at = now() + 5;
        }
        let installed_after = Instant::now();
        let grant = Grant::install(current.clone(), |candidate| candidate == &current).unwrap();
        // Production closes on the first of two clocks. Bracket installation
        // to obtain a lower bound on its private monotonic deadline, even
        // when the wall clock slews during the five-second expiry case.
        let expires = UNIX_EPOCH + Duration::from_secs(current.expires_at);
        let minimum = expires.duration_since(SystemTime::now()).unwrap();
        let mut stream = grant.reserve((&a, source), (&b, dest), 5432).unwrap();
        assert!(worker("alpha", first, &mut stream).is_err());
        let [ka, kb] = *stream.tickets();
        let ka = deliver(&mut a_server, &mut ac, ka);
        let kb = deliver(&mut b_server, &mut bc, kb);
        let mut db = worker("beta", kb, &mut stream).unwrap();
        let mut api = worker("alpha", ka, &mut stream).unwrap();
        let relay = thread::spawn(move || stream.run());
        // A complete framed request and FIN, followed by a multi-record
        // response with a FIN. Both channels stay open for revocation.
        api.write_all(b"\0\x04ping\0\0").unwrap();
        if end == "graceful" {
            api.conn.send_close_notify();
        }
        api.flush().unwrap();
        let mut request = [0; 8];
        db.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"\0\x04ping\0\0");
        let mut response = Vec::new();
        for n in 1..=9 {
            response.extend(16384u16.to_be_bytes());
            response.extend([n; 16384]);
        }
        response.extend([0, 0]);
        db.write_all(&response).unwrap();
        if end == "graceful" {
            db.conn.send_close_notify();
        }
        db.flush().unwrap();
        let mut result = vec![0; response.len()];
        api.read_exact(&mut result).unwrap();
        assert_eq!(result, response);
        if end == "graceful" {
            assert_eq!(api.read(&mut [0]).unwrap(), 0);
            assert_eq!(db.read(&mut [0]).unwrap(), 0);
            relay.join().unwrap().unwrap();
            continue;
        }
        if end == "expiry" {
            api.sock
                .set_read_timeout(Some(Duration::from_secs(7)))
                .unwrap();
        }

        // Control exchanges still work during a data relay.
        link::send(&mut a_server, &"ping").unwrap();
        assert_eq!(link::read::<String>(&mut ac, 32).unwrap(), "ping");
        let start = Instant::now();
        match end {
            "withdraw" => grant.revoke(),
            "control loss" => {
                drop((b, bc, b_server));
                (b, bc, b_server) = control("beta");
            }
            _ => {}
        }
        closed(&mut api);
        closed(&mut db);
        assert_eq!(
            relay.join().unwrap().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        if end == "expiry" {
            assert!(SystemTime::now() >= expires || installed_after.elapsed() >= minimum);
            assert!(!grant.active());
        } else {
            assert!(start.elapsed() < Duration::from_secs(1));
        }
        if end != "control loss" {
            assert!(grant.reserve((&a, source), (&b, dest), 5432).is_err());
        }
    }
}
