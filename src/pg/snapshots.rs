//! Scratch copies have their own audit intents. Cloning goes through the
//! ordinary run reservation, so there is only one charge and one launch row.
use super::{Approval, Writer, live};
use cells_core::snapshot::{Policy, Save, Select, Slot, key};

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(super) use tests::test_snapshots;

pub struct Source(live::Target);

impl Source {
    pub fn name(&self) -> &str {
        &self.0.name
    }
}

pub enum Mutation<'a> {
    Save(&'a Source, &'a Save),
    Delete(&'a Select),
}

impl Writer {
    pub fn snapshot_source(&self, p: &Policy, save: &Save) -> Option<Source> {
        if !p.valid() || !save.valid() || p.snapshot_id != save.snapshot_id {
            return None;
        }
        let mut db = self.0.lock().ok()?;
        let source = live::power(
            &mut db,
            &p.runner,
            &save.cell_id,
            save.generation,
            Approval::NONE,
            false,
        )
        .ok()??;
        (source.host == p.host && source.network == "none").then_some(Source(source))
    }

    /// Spend a key before dispatch. A save must still refer to exactly the
    /// launch checked before asking the worker for stopped-state evidence.
    /// Deletion intentionally works after the source allocation has gone.
    pub fn change_snapshot(
        &self,
        p: &Policy,
        change: Mutation<'_>,
        request: &str,
        perform: impl FnOnce() -> Option<Slot>,
    ) -> Option<Slot> {
        if !p.valid() || !key(request) {
            return None;
        }
        let (verb, cid) = match &change {
            Mutation::Save(t, c)
                if c.valid()
                    && c.snapshot_id == p.snapshot_id
                    && t.0.host == p.host
                    && t.0.network == "none" =>
            {
                ("snapshot-save", Some(c.cell_id.as_str()))
            }
            Mutation::Delete(c) if c.valid() && c.snapshot_id == p.snapshot_id => {
                ("snapshot-delete", None)
            }
            _ => return None,
        };
        {
            let mut db = self.0.lock().ok()?;
            Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
            let mut tx = db
                .build_transaction()
                .isolation_level(postgres::IsolationLevel::ReadCommitted)
                .start()
                .ok()?;
            tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
                .ok()?;
            if let Mutation::Save(t, c) = &change
                && live::resolve_in(
                    &mut tx,
                    &p.runner,
                    &c.cell_id,
                    c.generation,
                    Approval::NONE,
                    false,
                )
                .ok()??
                    != t.0
            {
                return None;
            }
            if tx
                .execute(
                    "INSERT INTO operations(request_id,verb,host,cell_id,state,actor)
                     VALUES ($1,$2,$3,$4,'dispatched',$5) ON CONFLICT DO NOTHING",
                    &[&request, &verb, &p.host, &cid, &p.runner],
                )
                .ok()?
                != 1
            {
                return None;
            }
            tx.commit().ok()?;
        }
        let result = perform().filter(|slot| match change {
            Mutation::Save(_, c) => slot.confirms_save(c, request),
            Mutation::Delete(c) => slot.confirms_delete(c, request),
        });
        let status = if result.is_some() {
            "ok"
        } else {
            "unconfirmed"
        };
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let mut tx = db.transaction().ok()?;
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])
            .ok()?;
        if let Some(slot) = &result {
            let origin = match change {
                Mutation::Save(t, _) => Some(t.0.launch_key.as_str()),
                Mutation::Delete(_) => None,
            };
            let receipt = serde_json::to_string(slot).ok()?;
            if tx.execute(
                "INSERT INTO snapshot_receipts(request_id,snapshot_id,revision,runner,member_id,
                    host,source_launch,receipt) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
                &[&request,&p.snapshot_id,&(slot.revision as i64),&p.runner,&p.owner,&p.host,&origin,&receipt],
            ).ok()? != 1 {return None;}
        }
        if tx
            .execute(
                "UPDATE operations SET state=$2, finished_at=clock_timestamp()
            WHERE request_id=$1 AND state='dispatched' AND actor=$3 AND verb=$4 AND host=$5",
                &[&request, &status, &p.runner, &verb, &p.host],
            )
            .ok()?
            != 1
        {
            return None;
        }
        tx.commit().ok()?;
        result
    }

    /// Only the original confirmed image can back a new allocation, including
    /// when its source has been deleted. Persist provenance before dispatch.
    pub fn bind_snapshot_launch(&self, p: &Policy, slot: &Slot, key_id: &str) -> bool {
        if !p.valid() || !slot.valid() || !key(key_id) || slot.snapshot_id != p.snapshot_id {
            return false;
        }
        let (Some(source), Some(save)) = (&slot.source, &slot.last_request_id) else {
            return false;
        };
        let Ok(receipt) = serde_json::to_string(slot) else {
            return false;
        };
        let Ok(mut db) = self.0.lock() else {
            return false;
        };
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        db.execute(
            "INSERT INTO snapshot_launches(request_id,saved_by)
           SELECT l.request_id, s.request_id FROM snapshot_receipts s
           JOIN operations a ON a.request_id=s.request_id AND a.verb='snapshot-save'
             AND a.state='ok' AND a.actor=s.runner AND a.host=s.host AND a.cell_id=$7
           JOIN operations l ON l.request_id=$1 AND l.actor=s.runner AND l.host=s.host
             AND l.state='dispatched' AND l.verb='run' AND l.network='none'
             AND l.launch_name='sandbox-' || left(l.request_id,12) AND l.cell_id IS NULL
           JOIN ownership o ON o.request_id=l.request_id AND o.actor=l.actor
             AND o.released_at IS NULL AND o.cell_id IS NULL
           WHERE s.request_id=$2 AND s.runner=$3 AND s.member_id=$4 AND s.host=$5
             AND s.receipt=$6 AND s.snapshot_id=$8 AND s.source_launch IS NOT NULL
             AND NOT EXISTS(SELECT FROM snapshot_receipts newer WHERE
               newer.snapshot_id=s.snapshot_id AND newer.revision>s.revision)
           ON CONFLICT DO NOTHING",
            &[
                &key_id,
                save,
                &p.runner,
                &p.owner,
                &p.host,
                &receipt,
                &source.cell_id,
                &p.snapshot_id,
            ],
        )
        .is_ok_and(|n| n == 1)
    }
}
