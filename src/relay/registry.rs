//! Rendezvous between already authenticated channels. No I/O under the
//! registry lock. A registration lives only while its owner waits to join.
use super::{Identity, Pending, Server, TICK, Ticket, denied, leaf};
use cells_core::link;
use std::{
    collections::HashMap,
    io,
    sync::{
        Mutex, Weak,
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
};

struct Target {
    control: Weak<Identity>,
    sender: SyncSender<(Ticket, Server)>,
}

#[derive(Default)]
pub struct Registry(Mutex<HashMap<Ticket, Target>>);

struct Registration<'a>(&'a Registry, [Ticket; 2]);
impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.0.0.lock() {
            for key in &self.1 {
                map.remove(key);
            }
        }
    }
}

impl Registry {
    /// Accept a completed data handshake and its fixed-size first message.
    /// An unrelated worker cannot consume another worker's ticket.
    pub fn route(&self, ticket: Ticket, stream: Server) -> io::Result<()> {
        let cert = leaf(&stream, link::DATA_PROTOCOL)?;
        let mut map = self.0.lock().map_err(|_| denied())?;
        let target = map.get(&ticket).ok_or_else(denied)?;
        let control = target.control.upgrade().ok_or_else(denied)?;
        if control.cert != cert {
            return Err(denied());
        }
        target
            .sender
            .try_send((ticket, stream))
            .map_err(|_| denied())?;
        map.remove(&ticket);
        Ok(())
    }

    /// Publish tickets only after registration. notify must enqueue the
    /// invitations without waiting for control replies or doing network I/O.
    /// Timeouts, cancellation and errors remove both routes and all sockets.
    pub fn serve(
        &self,
        mut pair: Pending,
        notify: impl FnOnce([Ticket; 2]) -> io::Result<()>,
    ) -> io::Result<()> {
        pair.check()?;
        let (sender, rx) = mpsc::sync_channel(2);
        {
            let mut map = self.0.lock().map_err(|_| denied())?;
            if pair.tickets.iter().any(|k| map.contains_key(k)) {
                return Err(denied());
            }
            for (ticket, control) in pair.tickets.iter().zip(&pair.lease.controls) {
                map.insert(
                    *ticket,
                    Target {
                        control: control.clone(),
                        sender: sender.clone(),
                    },
                );
            }
        }
        let guard = Registration(self, pair.tickets);
        drop(sender);
        notify(pair.tickets)?;
        while pair.peers.iter().any(Option::is_none) {
            pair.check()?;
            match rx.recv_timeout(TICK) {
                Ok((ticket, stream)) => pair.join(ticket, stream)?,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Err(denied()),
            }
        }
        drop(guard);
        pair.run()
    }
}
