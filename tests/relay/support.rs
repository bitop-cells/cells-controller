//! Shared by the isolated transport and worker application tests.
use cells_controller::relay::{Control, Ticket};
use cells_core::{
    link::{self, Client, Server},
    project::{
        Member, Project,
        network::{Endpoint, Policy, Rule},
    },
};
use std::{
    env, fs, io,
    net::TcpListener,
    path::PathBuf,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
fn root() -> PathBuf {
    PathBuf::from(env::var_os("CELLS_RELAY_TEST_ROOT").unwrap())
}
pub fn pair(name: &str, sender: bool, listener: bool) -> (io::Result<Client>, io::Result<Server>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let path = root().join(name);
    fs::write(path.join("endpoint"), l.local_addr().unwrap().to_string()).unwrap();
    let cfg = if listener {
        link::data_server
    } else {
        link::server
    }(&root().join("controller"))
    .unwrap();
    let t = thread::spawn(move || {
        let (s, peer) = l.accept().unwrap();
        assert!(peer.ip().is_loopback());
        let accept = if listener {
            link::data_accept
        } else {
            link::accept
        };
        accept(cfg, s).map(|(s, _)| s)
    });
    let c = if sender {
        link::data_connect
    } else {
        link::connect
    }(&path);
    if let Ok(c) = &c {
        c.sock
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    (c, t.join().unwrap())
}

pub fn control(host: &str) -> (Control, Client, Server) {
    let (worker, ctrl) = pair(host, false, false);
    let ctrl = ctrl.unwrap();
    let dir = root().join("controller");
    let cert = fs::read(root().join(host).join("cert.der")).unwrap();
    assert!(Control::bind(&dir, host, &[0; 32], &ctrl).is_err());
    let id = Control::bind(&dir, host, &cert, &ctrl).unwrap();
    (id, worker.unwrap(), ctrl)
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
pub fn policy() -> Policy {
    let t = now();
    let endpoints: Vec<_> = ["alpha", "beta"]
        .iter()
        .enumerate()
        .map(|(i, h)| Endpoint {
            host: h.to_string(),
            cell_id: format!("c-{i:032x}"),
            generation: 3,
            expires_at: t + 240,
        })
        .collect();
    let members = ["api", "db"]
        .iter()
        .zip(&endpoints)
        .map(|(name, e)| Member {
            name: name.to_string(),
            cell_id: e.cell_id.clone(),
        })
        .collect();
    Policy {
        runner: "builder".into(),
        owner: "alice".into(),
        project: Project {
            name: "shop".into(),
            revision: 7,
            members,
        },
        issued_at: t - 1,
        expires_at: t + 180,
        endpoints,
        rules: vec![Rule {
            from: "api".into(),
            to: "db".into(),
            port: 5432,
        }],
    }
}

pub fn deliver(server: &mut Server, client: &mut Client, ticket: Ticket) -> Ticket {
    link::send(server, &ticket).unwrap();
    link::read(client, 256).unwrap()
}
