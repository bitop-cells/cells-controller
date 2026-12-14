//! Opt-in handshakes with the installed cells-link on one worker. Run only via
//! tests/link_worker.py, which owns the SSH control connection, the loopback
//! reverse forward, the worker's temporary HOME and the disposable CA.
//!
//! This test is the disposable controller. Like the gateway, it authenticates
//! the CA during the handshake, authorizes the leaf against the "worker" pin and
//! only then sends the hello (sequence 1, no arguments). It never sends a
//! command, so cells-link never opens its agent socket.
use cells_core::link;
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{ErrorKind, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

#[derive(Debug, PartialEq)]
enum Outcome {
    /// Fresh handshake, pin accepted, authenticated hello answered.
    Pong,
    /// Fresh handshake, CA-valid leaf, refused by the controller pin.
    Unpinned,
    /// Fresh handshake, then cells-link dropped the session before replying.
    Dropped,
    /// cells-link never completed a handshake with this controller.
    NoSession,
}

struct Worker {
    alias: String,
    control: PathBuf,
    remote: String,
}

impl Worker {
    fn ssh(&self, script: &str) -> Command {
        let mut command = Command::new("ssh");
        command
            .arg("-S")
            .arg(&self.control)
            .args(["-T", "-o", "ControlMaster=no", "-o", "BatchMode=yes"])
            .args(["-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no"])
            .args(["-o", "ForwardX11=no", "-o", "PermitLocalCommand=no", "--"])
            .args([&self.alias, script]);
        command
    }
    fn run(&self, script: &str, input: &[u8]) {
        let mut child = self
            .ssh(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        assert!(child.wait().unwrap().success(), "worker step failed");
    }
    fn link(&self) -> String {
        format!("{}/home/.config/bitop-cells/link", self.remote)
    }
    fn put(&self, name: &str, bytes: &[u8]) {
        assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b == b'.'));
        self.run(&format!("umask 077; cat > {}/{name}", self.link()), bytes);
    }
    fn clear_calendar(&self) {
        self.run(&format!("rm -f {}/rotation.json", self.link()), &[]);
    }
    /// Select one of the private keys generated on the worker. It is copied in
    /// place on the worker and never read back.
    fn key(&self, name: &str) {
        assert!(["old", "new", "unrelated"].contains(&name));
        self.run(
            &format!(
                "cp {0}/keys/{name}.key.der {1}/key.der",
                self.remote,
                self.link()
            ),
            &[],
        );
    }
    /// One cells-link process with the temporary HOME. Closing stdin stops it;
    /// the remote timeout is only a backstop.
    fn start(&self) -> Child {
        let script = format!(
            "cd {} || exit 1; HOME=\"$PWD/home\" timeout 60 ./cells-link 2>link.err </dev/null & p=$!; \
             read -r _; kill $p 2>/dev/null; wait $p; cat {0}/link.err; rm -f {0}/link.err",
            self.remote
        );
        self.ssh(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn calendar(dir: &Path, name: &str, at: u64, leaf: &[u8]) {
    fs::write(
        dir.join("rotation.json"),
        json!({name: [[at, leaf]]}).to_string(),
    )
    .unwrap();
}

/// A controller credentials directory: ca.der, cert.der, key.der, rotation.json.
fn controller(fixture: &Path, role: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (source, dest) in [
        ("ca.der".to_owned(), "ca.der"),
        (format!("{role}.der"), "cert.der"),
        (format!("{role}.key.der"), "key.der"),
    ] {
        fs::copy(fixture.join(source), dir.path().join(dest)).unwrap();
    }
    dir
}

struct Gateway {
    listener: TcpListener,
}

impl Gateway {
    fn drain(&self) {
        while self.listener.accept().is_ok() {}
    }
    /// Start cells-link once and judge its first connection, which is always a
    /// fresh full handshake against a newly loaded server configuration.
    fn attempt(&self, worker: &Worker, dir: &Path, initial: &[u8]) -> (Outcome, String) {
        self.drain();
        let mut child = worker.start();
        let deadline = Instant::now() + Duration::from_secs(12);
        let socket = loop {
            match self.listener.accept() {
                Ok((socket, _)) => break Some(socket),
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(50))
                }
                Err(_) => break None,
            }
        };
        let outcome = match socket {
            None => Outcome::NoSession,
            Some(socket) => {
                socket.set_nonblocking(false).unwrap();
                match link::server(dir).and_then(|config| link::accept(config, socket)) {
                    Err(_) => Outcome::NoSession,
                    Ok((mut conn, peer)) => {
                        if !link::pinned(dir, "worker", initial, &peer).unwrap() {
                            Outcome::Unpinned
                        } else {
                            let hello = link::send(&mut conn, &(1u64, Vec::<String>::new()))
                                .and_then(|_| link::read::<(u64, Value)>(&mut conn, 4096));
                            match hello {
                                Ok(reply) if reply == (1, json!({"ok": "pong"})) => Outcome::Pong,
                                Ok(reply) => panic!("unexpected hello reply {reply:?}"),
                                Err(_) => Outcome::Dropped,
                            }
                        }
                    }
                }
            }
        };
        drop(child.stdin.take());
        let output = child.wait_with_output().unwrap();
        let log = String::from_utf8_lossy(&output.stdout).into_owned();
        eprintln!("  {outcome:?}: {}", log.trim().replace('\n', " | "));
        (outcome, log)
    }
}

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} is set by tests/link_worker.py"))
}

#[test]
#[ignore = "tests/link_worker.py opts in with a worker alias and a pinned cells-link digest"]
fn installed_link_across_fresh_handshakes() {
    let fixture = PathBuf::from(var("CELLS_LINK_FIXTURE"));
    let worker = Worker {
        alias: var("CELLS_LINK_WORKER"),
        control: var("CELLS_LINK_CONTROL").into(),
        remote: var("CELLS_LINK_REMOTE"),
    };
    assert!(
        worker.remote.starts_with('/')
            && !worker.remote.contains("..")
            && worker
                .remote
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
    );
    let listen = var("CELLS_LINK_LISTEN");
    let endpoint = var("CELLS_LINK_ENDPOINT");
    assert!(listen.starts_with("127.0.0.1:") && endpoint.starts_with("127.0.0.1:"));
    let gateway = Gateway {
        listener: TcpListener::bind(&listen).unwrap(),
    };
    gateway.listener.set_nonblocking(true).unwrap();
    let read = |name: &str| fs::read(fixture.join(name)).unwrap();
    let (initial, replacement, unrelated) =
        (read("old.der"), read("new.der"), read("unrelated.der"));
    let ctrl = controller(&fixture, "controller");
    let rogue = controller(&fixture, "rogue");

    worker.put("ca.der", &read("ca.der"));
    worker.put("server.der", &read("controller.der"));
    worker.put("endpoint", endpoint.as_bytes());
    let present = |key: &str, leaf: &[u8]| {
        worker.key(key);
        worker.put("cert.der", leaf);
    };
    let probe = |dir: &Path| gateway.attempt(&worker, dir, &initial).0;
    let at = now();

    eprintln!("before the switch");
    calendar(ctrl.path(), "worker", at + 3600, &replacement);
    present("old", &initial);
    assert_eq!(probe(ctrl.path()), Outcome::Pong);
    present("new", &replacement);
    assert_eq!(probe(ctrl.path()), Outcome::Unpinned);

    // The worker binary refuses a controller whose CA-valid leaf is not pinned.
    present("old", &initial);
    calendar(rogue.path(), "worker", at + 3600, &replacement);
    let (outcome, log) = gateway.attempt(&worker, rogue.path(), &initial);
    assert_eq!(outcome, Outcome::Dropped);
    assert!(log.contains("link closed"));

    // A scheduled public leaf alone cannot rotate the signing key.
    worker.put(
        "rotation.json",
        &json!({"cert": [[at, replacement]]})
            .to_string()
            .into_bytes(),
    );
    let (outcome, log) = gateway.attempt(&worker, ctrl.path(), &initial);
    assert_eq!(outcome, Outcome::NoSession);
    assert!(log.contains("link closed"));
    worker.clear_calendar();

    eprintln!("during the overlap");
    calendar(ctrl.path(), "worker", at, &replacement);
    present("old", &initial);
    assert_eq!(probe(ctrl.path()), Outcome::Pong);
    present("new", &replacement);
    assert_eq!(probe(ctrl.path()), Outcome::Pong);
    present("unrelated", &unrelated);
    assert_eq!(probe(ctrl.path()), Outcome::Unpinned);

    // Backdate activation to exhaust the one-hour overlap without sleeping.
    eprintln!("after the overlap");
    calendar(ctrl.path(), "worker", at - 3600, &replacement);
    present("old", &initial);
    assert_eq!(probe(ctrl.path()), Outcome::Unpinned);
    present("new", &replacement);
    let (outcome, log) = gateway.attempt(&worker, ctrl.path(), &initial);
    assert_eq!(outcome, Outcome::Pong);
    assert!(log.contains("X25519MLKEM768"));
    present("unrelated", &unrelated);
    assert_eq!(probe(ctrl.path()), Outcome::Unpinned);
}
