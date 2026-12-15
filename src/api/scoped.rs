//! Scoped credentials never resolve to ordinary API accounts.
use super::*;
use sha2::{Digest, Sha256};

pub(super) fn digest(der: &[u8]) -> String {
    use std::fmt::Write;
    Sha256::digest(der)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            write!(out, "{byte:02x}").expect("writing to String");
            out
        })
}

#[derive(Clone)]
pub(super) enum Peer {
    Account(String),
    #[cfg(feature = "project-reader")]
    Reader(pg::readers::Binding),
    #[cfg(feature = "handoff")]
    Agent(cells_core::handoff::Role),
}

pub(super) fn authenticate(hub: &Hub, identities: &Accounts, cert: &[u8]) -> io::Result<Peer> {
    let leaf = digest(cert);
    #[cfg(feature = "handoff")]
    if let Some(role) = identities.handoff.as_ref().and_then(|p| p.agent(&leaf)) {
        return Ok(Peer::Agent(role));
    }
    #[cfg(feature = "project-reader")]
    if let Some(b) = identities.readers.get(&leaf) {
        return Ok(Peer::Reader(b.clone()));
    }
    super::authenticate(hub, identities, cert).map(Peer::Account)
}

pub(super) async fn serve<B>(
    hub: Arc<Hub>,
    peer: Peer,
    accounts: Arc<Accounts>,
    request: Request<B>,
) -> Result<Answer, Infallible>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    #[cfg(feature = "handoff")]
    if matches!(peer, Peer::Agent(_)) || handoff::route(request.uri().path()) {
        return handoff::serve(hub, peer, accounts, request).await;
    }
    #[cfg(feature = "project-reader")]
    return readers::serve(hub, peer, accounts, request).await;
    #[cfg(not(feature = "project-reader"))]
    if let Peer::Account(actor) = peer {
        super::handle(hub, actor, accounts.roster.clone(), request).await
    } else {
        Ok(denied())
    }
}
