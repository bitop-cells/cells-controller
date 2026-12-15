//! Ownership and audit records for one-use, member-bound previews.
//! Only metadata crosses this boundary. A restart invalidates every grant.
use super::{Approval, Writer, cell_id, claim, finish, id, live};
use cells_core::compute::label;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    actor: String,
    cell: String,
    generation: u64,
    binding: live::Target,
}

impl Target {
    pub fn host(&self) -> &str {
        &self.binding.host
    }
    pub fn name(&self) -> &str {
        &self.binding.name
    }
    pub fn runner(&self) -> &str {
        &self.actor
    }
    pub fn cell(&self) -> &str {
        &self.cell
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Share,
    Open,
    Revoke,
}

impl Writer {
    /// Only a confirmed isolated launch qualifies, even if the runner is
    /// approved for other network profiles. The worker checks its own record.
    pub fn preview_target(&self, actor: &str, cell: &str, generation: u64) -> Option<Target> {
        if !label(actor)
            || actor == "operator"
            || !cell_id(cell)
            || !(1..=9_007_199_254_740_991).contains(&generation)
        {
            return None;
        }
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        let binding = live::resolve(&mut db, actor, cell, generation, Approval::NONE).ok()??;
        Some(Target {
            actor: actor.into(),
            cell: cell.into(),
            generation,
            binding,
        })
    }

    /// Recheck the exact assignment around guest I/O without holding a lock
    /// across it. Cancellation must still work after the Cell has stopped.
    pub fn preview_event<T>(
        &self,
        target: &Target,
        action: Action,
        key: &str,
        perform: impl FnOnce() -> Option<T>,
    ) -> Option<T> {
        let current = || {
            action == Action::Revoke
                || self
                    .preview_target(target.runner(), target.cell(), target.generation())
                    .as_ref()
                    == Some(target)
        };
        if !id(key) || !current() {
            return None;
        }
        let verb = match action {
            Action::Share => "preview-share",
            Action::Open => "preview-open",
            Action::Revoke => "preview-revoke",
        };
        let host = Some(target.host());
        let cell = Some(target.cell());
        {
            let mut db = self.0.lock().ok()?;
            Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
            claim(&mut db, key, target.runner(), 0, verb, host, cell, None).ok()?;
        }
        let result = perform().filter(|_| current());
        let state = if result.is_some() {
            "ok"
        } else {
            "unconfirmed"
        };
        let mut db = self.0.lock().ok()?;
        Self::primary(db.query_one("SELECT NOT pg_is_in_recovery()", &[]).ok());
        finish(&mut db, key, host, cell, state, false, None).ok()?;
        result
    }
}

#[cfg(test)]
pub(super) fn test_previews(writer: &Writer) {
    let runner = "pv-runner";
    let host = "pv-worker";
    let cell = |i: u32| format!("c-{:032x}", 0x98000 + i);
    let key = |i: u32| format!("{:012x}{}", 0x98000 + i, "7".repeat(20));
    let base = cell(0);
    for (i, network) in ["none", "internet", "project", "private", "packages"]
        .into_iter()
        .enumerate()
    {
        let k = key(i as u32);
        let c = cell(i as u32);
        let name = format!("sandbox-{}", &k[..12]);
        let mut db = writer.0.lock().unwrap();
        let record = super::Launch {
            network,
            name: &name,
        };
        claim(&mut db, &k, runner, 8, "run", None, None, Some(record)).unwrap();
        db.execute(
            "INSERT INTO assignments(name,host,id) VALUES ($1,$2,$3)",
            &[&name, &host, &c],
        )
        .unwrap();
        finish(&mut db, &k, Some(host), Some(&c), "ok", false, None).unwrap();
    }
    let get = |actor: &str, n, g| writer.preview_target(actor, &cell(n), g);
    for i in 1..5 {
        assert_eq!(get(runner, i, 1), None);
    }
    for actor in ["operator", "other", ""] {
        assert_eq!(get(actor, 0, 1), None);
    }
    assert_eq!(get(runner, 0, 0), None);
    assert_eq!(get(runner, 0, 2), None);
    let live = get(runner, 0, 1).unwrap();
    assert_eq!(live.host(), host);
    assert_eq!(live.cell(), base);
    let perform = || {
        assert!(writer.0.try_lock().is_ok());
        Some("ephemeral")
    };
    assert_eq!(
        writer.preview_event(&live, Action::Share, &key(30), perform),
        Some("ephemeral")
    );
    assert_eq!(
        writer.preview_event(&live, Action::Share, &key(30), || panic!("replay")),
        None::<()>
    );
    let transition = |k: u32, verb: &str| {
        let mut db = writer.0.lock().unwrap();
        claim(
            &mut db,
            &key(k),
            runner,
            0,
            verb,
            Some(host),
            Some(&base),
            None,
        )
        .unwrap();
        finish(&mut db, &key(k), Some(host), Some(&base), "ok", false, None).unwrap();
    };
    assert_eq!(
        writer.preview_event(&live, Action::Open, &key(31), || {
            transition(100, "stop");
            Some("never deliver")
        }),
        None
    );
    assert_eq!(
        writer.preview_event(&live, Action::Revoke, &key(32), perform),
        Some("ephemeral")
    );
    assert!(get(runner, 0, 1).is_none());
    transition(101, "start");
    assert_eq!(
        writer.preview_event(&live, Action::Open, &key(33), || panic!("stale")),
        None::<()>
    );
    let new = get(runner, 0, 2).unwrap();
    assert_eq!(
        writer.preview_event(&new, Action::Open, &key(34), perform),
        Some("ephemeral")
    );
    let mut db = writer.0.lock().unwrap();
    let rows=db.query("SELECT verb, state FROM operations WHERE actor=$1 AND verb LIKE 'preview-%' ORDER BY seq",&[&runner]).unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| (r.get::<_, &str>(0), r.get::<_, &str>(1)))
            .collect::<Vec<_>>(),
        [
            ("preview-share", "ok"),
            ("preview-open", "unconfirmed"),
            ("preview-revoke", "ok"),
            ("preview-open", "ok")
        ]
    );
    assert_eq!(
        db.query_one(
            "SELECT count(*) FROM ownership WHERE actor=$1 AND released_at IS NULL",
            &[&runner]
        )
        .unwrap()
        .get::<_, i64>(0),
        5
    );
}
