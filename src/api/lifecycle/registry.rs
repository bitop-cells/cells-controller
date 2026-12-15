//! Ephemeral authority. No lock spans a worker exchange. When both locks
//! are needed, take the approvals lock before the worker session lock.
use super::*;

#[derive(Default)]
pub(crate) struct Registry {
    pub(super) proof: Option<PortalKey>,
    book: Mutex<Book>,
}

#[derive(Default)]
struct Book {
    grants: BTreeMap<String, Entry>,
    seen: HashMap<String, Instant>,
    signed_out: HashMap<String, Instant>,
    issues: HashMap<String, Vec<Instant>>,
}
enum Phase {
    Reserving,
    Ready,
    Checking { login: String, request: String },
}
struct Entry {
    grant: Arc<Grant>,
    phase: Phase,
}
impl Book {
    fn prune(&mut self, hub: &Hub, now: u64, tick: Instant) {
        self.grants.retain(|_, e| e.grant.current(hub, now, tick));
    }
    fn checking(&self, d: &Dispatch) -> bool {
        self.grants.get(&d.grant.id).is_some_and(|e| {
            Arc::ptr_eq(&e.grant, &d.grant)
                && matches!(&e.phase, Phase::Checking{login,request}
                    if *login==d.login && *request==d.request)
        })
    }
}

impl Registry {
    pub(crate) fn load(dir: &Path) -> io::Result<Self> {
        let path = dir.canonicalize()?.join("lifecycle-portal.key");
        let proof = match path.symlink_metadata() {
            Ok(_) => Some(PortalKey::load(&path)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(Self {
            proof,
            ..Self::default()
        })
    }

    pub(super) fn issuing(&self, runner: &str) -> Option<()> {
        let mut book = self.book.lock().ok()?;
        let attempts = book.issues.entry(runner.into()).or_default();
        let tick = Instant::now();
        attempts.retain(|end| tick < *end);
        if attempts.len() >= 8 {
            return None;
        }
        attempts.push(tick + Duration::from_secs(10));
        Some(())
    }

    // Replaying a recent signed list or confirmation is never necessary.
    // Logout must still cancel queued work if the ordinary cache is full.
    pub(super) fn accept(&self, c: &Claim) -> Option<()> {
        let mut book = self.book.lock().ok()?;
        let tick = Instant::now();
        book.seen.retain(|_, end| tick < *end);
        book.signed_out.retain(|_, end| tick < *end);
        if !c.timely(clock()?) {
            return None;
        }
        if matches!(c.command, Command::Logout {}) {
            book.grants.retain(|_, e| {
                !matches!(&e.phase,Phase::Checking{login,..}
                if *login==c.login && e.grant.owner==c.owner)
            });
            book.signed_out
                .insert(c.login.clone(), tick + Duration::from_secs(WINDOW + 6));
        } else {
            if book.signed_out.contains_key(&c.login)
                || book.seen.contains_key(&c.request_id)
                || book.seen.len() >= 16384
            {
                return None;
            }
            book.seen
                .insert(c.request_id.clone(), tick + Duration::from_secs(12));
        }
        Some(())
    }

    pub(super) fn active_login(&self, c: &Claim) -> bool {
        self.book
            .lock()
            .is_ok_and(|b| !b.signed_out.contains_key(&c.login))
    }

    pub(super) fn reserve(&self, hub: &Hub, g: &Arc<Grant>) -> Option<()> {
        let mut book = self.book.lock().ok()?;
        let now = clock()?;
        let tick = Instant::now();
        book.prune(hub, now, tick);
        let all = &mut book.grants;
        if !g.current(hub, now, tick)
            || all.len() >= 64
            || all.contains_key(&g.id)
            || all
                .values()
                .any(|e| e.grant.target.cell() == g.target.cell())
            || all.values().filter(|e| e.grant.owner == g.owner).count() >= MAX_OFFERS
        {
            return None;
        }
        all.insert(
            g.id.clone(),
            Entry {
                grant: g.clone(),
                phase: Phase::Reserving,
            },
        );
        Some(())
    }

    pub(super) fn activate(&self, hub: &Hub, g: &Arc<Grant>) -> Option<()> {
        let mut book = self.book.lock().ok()?;
        let e = book.grants.get_mut(&g.id)?;
        if !Arc::ptr_eq(g, &e.grant)
            || !matches!(e.phase, Phase::Reserving)
            || !g.current(hub, clock()?, Instant::now())
        {
            return None;
        }
        e.phase = Phase::Ready;
        Some(())
    }

    pub(super) fn listing(&self, hub: &Hub, c: &Claim, roster: &Roster) -> Option<Vec<Arc<Grant>>> {
        let mut book = self.book.lock().ok()?;
        book.prune(hub, clock()?, Instant::now());
        Some(
            book.grants
                .values()
                .filter(|e| matches!(e.phase, Phase::Ready) && e.grant.linked(&c.owner, roster))
                .map(|e| e.grant.clone())
                .collect(),
        )
    }

    pub(super) fn lookup(&self, id: &str) -> Option<Arc<Grant>> {
        Some(self.book.lock().ok()?.grants.get(id)?.grant.clone())
    }

    pub(super) fn remove(&self, g: &Arc<Grant>) -> Option<()> {
        let mut book = self.book.lock().ok()?;
        if !Arc::ptr_eq(g, &book.grants.get(&g.id)?.grant) {
            return None;
        }
        book.grants.remove(&g.id)?;
        Some(())
    }

    // Only an exact, authenticated confirmation consumes a ready grant.
    // It never becomes ready again, even if status or transport fails.
    pub(super) fn spend(&self, hub: &Hub, c: &Claim, roster: &Roster) -> Option<Arc<Dispatch>> {
        let Command::Confirm {
            approval_id,
            action,
            cell_id,
            generation,
        } = &c.command
        else {
            return None;
        };
        let mut book = self.book.lock().ok()?;
        let now = clock()?;
        let tick = Instant::now();
        if book.signed_out.contains_key(&c.login) || !c.timely(now) {
            return None;
        }
        let e = book.grants.get_mut(approval_id)?;
        let g = &e.grant;
        if !matches!(e.phase, Phase::Ready)
            || !g.linked(&c.owner, roster)
            || g.target.action() != *action
            || g.target.generation() != *generation
            || g.target.cell() != cell_id
            || !g.current(hub, now, tick)
        {
            return None;
        }
        let expires = g.expires.min(c.ends_at);
        let deadline = g
            .deadline
            .min(tick + Duration::from_secs(expires.checked_sub(now)?));
        e.phase = Phase::Checking {
            login: c.login.clone(),
            request: c.request_id.clone(),
        };
        Some(Arc::new(Dispatch {
            grant: g.clone(),
            request: c.request_id.clone(),
            login: c.login.clone(),
            signed_at: c.issued_at,
            expires,
            deadline,
        }))
    }

    // Cancellation wins until this point. Once committed to the serial
    // worker exchange, no caller can withdraw or repeat the operation.
    pub(super) fn dispatch(&self, hub: &Hub, d: &Dispatch, until: Instant) -> bool {
        let Ok(mut b) = self.book.lock() else {
            return false;
        };
        let Some(now) = clock() else { return false };
        let tick = Instant::now();
        if !b.checking(d)
            || b.signed_out.contains_key(&d.login)
            || tick >= until
            || tick >= d.deadline
            || now >= d.expires
            || now.abs_diff(d.signed_at) > 5
            || !d.grant.current(hub, now, tick)
        {
            return false;
        }
        b.grants.remove(&d.grant.id);
        true
    }
}
