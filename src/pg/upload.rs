//! Resolve a lost upload reply without ever dispatching a second guest write.
use super::{Writer, db_error};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io;

pub(super) struct Receipt {
    pub digest: Vec<u8>,
    offset: u64,
    complete: bool,
}

impl Receipt {
    // The HTTPS parser already checked the base64 payload and chunk length.
    pub fn for_command(key: &str, cmd: &[&str]) -> Option<Self> {
        let ["put", _, _, offset, size, _, _] = cmd else {
            return None;
        };
        let size: u64 = size.parse().ok()?;
        let offset = offset
            .parse::<u64>()
            .ok()?
            .checked_add(super::TRANSFER_CHUNK as u64)?
            .min(size);
        let bytes = serde_json::to_vec(&("cells/put/v1", key, cmd)).ok()?;
        Some(Self {
            digest: Sha256::digest(bytes).to_vec(),
            offset,
            complete: offset == size,
        })
    }

    pub fn matches(&self, reply: &Value) -> bool {
        reply["offset"] == self.offset && reply["complete"] == self.complete
    }
}

impl Writer {
    pub fn put_receipt(&self, actor: &str, key: &str, cmd: &[&str]) -> io::Result<Option<Value>> {
        let Some(r) = Receipt::for_command(key, cmd) else {
            return Ok(None);
        };
        let Some((cid, _)) = cmd[1].split_once('@') else {
            return Ok(None);
        };
        let row = self
            .0
            .lock()
            .map_err(|_| io::Error::other("writer unavailable"))?
            .query_one(
                "SELECT NOT pg_is_in_recovery(), EXISTS (SELECT 1 FROM operations p JOIN assignments a ON a.id=p.cell_id AND a.host=p.host
                WHERE p.request_id=$1 AND p.actor=$2 AND p.cell_id=$3 AND p.verb='put'
                AND p.state='ok' AND p.put_digest=$4
                AND ($2='operator' OR EXISTS (SELECT 1 FROM ownership o
                WHERE o.cell_id=a.id AND o.host=a.host AND o.actor=$2 AND o.released_at IS NULL)))",
                &[&key, &actor, &cid, &r.digest],
            )
            .map_err(db_error)?;
        if !row.get::<_, bool>(0) {
            return Err(io::Error::other("primary unavailable"));
        }
        Ok(row
            .get::<_, bool>(1)
            .then(|| json!({"id":cid,"request_id":key,"offset":r.offset,"complete":r.complete})))
    }
}
