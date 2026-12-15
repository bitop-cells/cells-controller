//! One binding per grant, one outstanding browser operation per binding.
//! Lock order is registry then sessions. Neither lock crosses a network
//! exchange, a database operation or guest cleanup.
use super::*;
use std::path::Path;

#[derive(Default)]
pub(crate) struct Registry {
    pub(super) proof: Option<PortalKey>,
    state: Mutex<Book>,
}

#[derive(Default)]
struct Book {
    entries: BTreeMap<String, Entry>,
    shares: HashMap<String, Vec<Instant>>,
    seen: HashMap<String, Instant>,
    signed_out: HashMap<String, Instant>,
}

struct Entry {
    grant: Arc<Grant>,
    ready: bool,
    bound: Option<Binding>,
}

struct Binding {
    login: String,
    attachment: String,
    expires: u64,
    deadline: Instant,
    pending: Option<String>,
    dispatched: bool,
    // A lost read can be retried at its starting byte. Only the previous
    // reply's exact end may advance the guest acknowledgement.
    cursor: u64,
    next: u64,
    calls: Vec<Instant>,
    count: u32,
}

impl Entry {
    fn offer(&self) -> Offer {
        let g = &self.grant;
        Offer {
            access_id: g.key.clone(),
            agent: g.target.runner().into(),
            cell_id: g.target.cell().into(),
            generation: g.target.generation(),
            access: g.access,
            expires_at: self.bound.as_ref().map_or(g.expires, |b| b.expires),
            attached: self.bound.is_some(),
        }
    }
    fn current(&self, hub: &Hub, now: u64, tick: Instant) -> bool {
        self.grant.current(hub, now, tick)
            && self
                .bound
                .as_ref()
                .is_none_or(|b| now < b.expires && tick < b.deadline)
    }
    fn visible(&self, c: &Claim, roster: &Roster) -> bool {
        self.ready
            && self.grant.linked(&c.owner, roster)
            && self.bound.as_ref().is_none_or(|b| b.login == c.login)
    }
}

pub(crate) struct Dispatch {
    pub(super) grant: Arc<Grant>,
    request: String,
    pub(super) expires: u64,
    pub(super) deadline: Instant,
    pub(super) cursor: u64,
}

impl Dispatch {
    fn bound(&self, e: &Entry) -> bool {
        Arc::ptr_eq(&self.grant, &e.grant)
            && e.bound.as_ref().and_then(|b| b.pending.as_ref()) == Some(&self.request)
    }

    pub(super) fn current(&self, hub: &Hub, host: &str) -> bool {
        hub.member_access
            .state
            .lock()
            .is_ok_and(|book| self.valid(hub, host, &book))
    }

    // This is the last gate before the serial link exchange. A failed
    // status preflight cannot strand a login binding. After this point a
    // lost reply may hide a live shell, so only resume is safe.
    pub(crate) fn dispatch(&self, hub: &Hub, host: &str) -> bool {
        let Ok(mut book) = hub.member_access.state.lock() else {
            return false;
        };
        if !self.valid(hub, host, &book) {
            return false;
        }
        let Some(b) = book
            .entries
            .get_mut(&self.grant.key)
            .and_then(|e| e.bound.as_mut())
        else {
            return false;
        };
        !std::mem::replace(&mut b.dispatched, true)
    }

    fn valid(&self, hub: &Hub, host: &str, book: &Book) -> bool {
        host == self.grant.target.host()
            && book.entries.get(&self.grant.key).is_some_and(|e| {
                self.bound(e)
                    && e.bound
                        .as_ref()
                        .is_some_and(|b| !book.signed_out.contains_key(&b.login))
                    && clock().is_some_and(|now| {
                        now < self.expires
                            && Instant::now() < self.deadline
                            && e.current(hub, now, Instant::now())
                    })
            })
    }
}

fn rate(history: &mut Vec<Instant>, tick: Instant, window: Duration, count: usize) -> bool {
    history.retain(|at| tick.saturating_duration_since(*at) < window);
    if history.len() >= count {
        return false;
    }
    history.push(tick);
    true
}

impl Registry {
    pub(crate) fn load(dir: &Path) -> io::Result<Self> {
        let path = dir.canonicalize()?.join("member-portal.key");
        let proof = match path.symlink_metadata() {
            Ok(_) => Some(PortalKey::load(&path)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(Self {
            proof,
            ..Default::default()
        })
    }

    pub(super) fn allow_share(&self, runner: &str) -> bool {
        let Ok(mut book) = self.state.lock() else {
            return false;
        };
        rate(
            book.shares.entry(runner.into()).or_default(),
            Instant::now(),
            Duration::from_secs(10),
            8,
        )
    }

    // Signed messages have a five-second clock tolerance in each direction.
    // Remember them beyond that window. Operations also claim a durable key.
    pub(super) fn accept(&self, c: &Claim) -> Option<()> {
        let mut book = self.state.lock().ok()?;
        let tick = Instant::now();
        book.seen.retain(|_, end| tick < *end);
        book.signed_out.retain(|_, end| tick < *end);
        if !c.timely(clock()?)
            || book.signed_out.contains_key(&c.login)
            || book.seen.contains_key(&c.request_id)
        {
            return None;
        }
        if matches!(c.command, Command::Logout {}) {
            // Sign-out always wins, even if the ordinary replay cache is full.
            book.signed_out
                .insert(c.login.clone(), tick + Duration::from_secs(12));
        } else {
            if book.seen.len() >= 16384 {
                return None;
            }
            book.seen
                .insert(c.request_id.clone(), tick + Duration::from_secs(12));
        }
        Some(())
    }

    pub(super) fn install(&self, hub: &Hub, g: Arc<Grant>) -> Option<()> {
        let mut book = self.state.lock().ok()?;
        let all = &mut book.entries;
        let now = clock()?;
        let tick = Instant::now();
        all.retain(|_, e| e.current(hub, now, tick));
        if !g.current(hub, now, tick)
            || all.len() >= 64
            || all.contains_key(&g.key)
            || all.values().filter(|e| e.grant.owner == g.owner).count() >= MAX_OFFERS
            || all
                .values()
                .any(|e| e.grant.target.cell() == g.target.cell())
        {
            return None;
        }
        all.insert(
            g.key.clone(),
            Entry {
                grant: g,
                ready: false,
                bound: None,
            },
        );
        Some(())
    }
    pub(super) fn activate(&self, hub: &Hub, g: &Arc<Grant>) -> Option<()> {
        let mut book = self.state.lock().ok()?;
        let e = book.entries.get_mut(&g.key)?;
        if !Arc::ptr_eq(&e.grant, g) || e.ready || !e.current(hub, clock()?, Instant::now()) {
            return None;
        }
        e.ready = true;
        Some(())
    }

    pub(super) fn get(&self, key: &str) -> Option<Arc<Grant>> {
        let book = self.state.lock().ok()?;
        let e = book.entries.get(key)?;
        e.ready.then(|| e.grant.clone())
    }

    pub(super) fn remove(&self, g: &Arc<Grant>) -> Option<()> {
        let mut book = self.state.lock().ok()?;
        if !Arc::ptr_eq(g, &book.entries.get(&g.key)?.grant) {
            return None;
        }
        book.entries.remove(&g.key);
        Some(())
    }

    pub(super) fn logout(&self, c: &Claim) -> Option<Vec<Arc<Grant>>> {
        let mut book = self.state.lock().ok()?;
        let mut dropped = vec![];
        book.entries.retain(|_, e| {
            if e.grant.owner == c.owner && e.bound.as_ref().is_some_and(|b| b.login == c.login) {
                dropped.push(e.grant.clone());
                false
            } else {
                true
            }
        });
        Some(dropped)
    }

    pub(super) fn offers(
        &self,
        hub: &Hub,
        writer: &pg::Writer,
        c: &Claim,
        roster: &Roster,
    ) -> Option<Value> {
        let mut candidates: Vec<_> = self
            .state
            .lock()
            .ok()?
            .entries
            .values()
            .filter(|e| e.visible(c, roster))
            .map(|e| e.grant.clone())
            .collect();
        candidates.retain(|g| {
            if g.assigned(writer) {
                return true;
            }
            // Suppress the grant permanently on observed assignment drift.
            // Listing never calls a worker or mutates the ledger.
            self.remove(g);
            false
        });
        let book = self.state.lock().ok()?;
        let now = clock()?;
        if !c.timely(now) || book.signed_out.contains_key(&c.login) {
            return None;
        }
        let offers: Vec<_> = candidates
            .iter()
            .filter_map(|g| {
                let e = book.entries.get(&g.key)?;
                (Arc::ptr_eq(g, &e.grant)
                    && e.visible(c, roster)
                    && e.current(hub, now, Instant::now()))
                .then(|| e.offer())
            })
            .collect();
        Some(
            json!({"task_owner":c.owner,"request_id":c.request_id,"observed_at":now,"offers":offers}),
        )
    }

    pub(super) fn begin(&self, hub: &Hub, c: &Claim, roster: &Roster) -> Option<Arc<Dispatch>> {
        use Command::*;
        let (key, tab) = c.command.target()?;
        let mut book = self.state.lock().ok()?;
        let now = clock()?;
        let tick = Instant::now();
        if !c.timely(now) || book.signed_out.contains_key(&c.login) {
            return None;
        }
        let e = book.entries.get_mut(key)?;
        if !e.visible(c, roster) || !e.current(hub, now, tick) || !c.command.allowed(e.grant.access)
        {
            return None;
        }
        match &c.command {
            ConnectFiles { .. } | ConnectTerminal { .. } if e.bound.is_none() => {
                let expires = e.grant.expires.min(c.ends_at);
                e.bound = Some(Binding {
                    login: c.login.clone(),
                    attachment: tab.into(),
                    expires,
                    deadline: e
                        .grant
                        .deadline
                        .min(tick + Duration::from_secs(expires.checked_sub(now)?)),
                    pending: None,
                    dispatched: false,
                    cursor: 0,
                    next: 0,
                    calls: vec![],
                    count: 0,
                });
            }
            ConnectFiles { .. } | ConnectTerminal { .. } | Logout {} | Offers {} | Close { .. } => {
                return None;
            }
            _ => {}
        }
        let b = e.bound.as_mut()?;
        if b.pending.is_some() || b.count >= 1800 || b.expires > c.ends_at {
            return None;
        }
        match &c.command {
            // The previous tab retains the binding until a successful read
            // from the new one. The pending slot excludes simultaneous I/O.
            Resume { .. } if b.attachment != tab => {}
            Resume { .. } => return None,
            _ if b.attachment != tab => return None,
            Read { cursor, .. } if *cursor != b.cursor && *cursor != b.next => return None,
            _ => {}
        }
        if !rate(&mut b.calls, tick, Duration::from_secs(1), 32) {
            return None;
        }
        if let Read { cursor, .. } = &c.command {
            b.cursor = *cursor;
        }
        b.dispatched = false;
        b.count += 1;
        b.pending = Some(c.request_id.clone());
        Some(Arc::new(Dispatch {
            grant: e.grant.clone(),
            request: c.request_id.clone(),
            expires: b.expires,
            deadline: b.deadline,
            cursor: b.cursor,
        }))
    }

    // Always release the slot on failure. Never roll back a login binding
    // after an ambiguous operation or reopen a terminal on resume.
    pub(super) fn finish(
        &self,
        hub: &Hub,
        d: &Dispatch,
        c: &Claim,
        result: Option<Value>,
    ) -> Option<Value> {
        let mut book = self.state.lock().ok()?;
        let signed_out = book.signed_out.contains_key(&c.login);
        let e = book.entries.get_mut(&d.grant.key)?;
        if !d.bound(e) {
            return None;
        }
        let b = e.bound.as_mut()?;
        b.pending = None;
        if result.is_none()
            && !b.dispatched
            && matches!(
                c.command,
                Command::ConnectTerminal { .. } | Command::ConnectFiles { .. }
            )
        {
            e.bound = None;
            return None;
        }
        let v = result?;
        if matches!(c.command, Command::Read { .. } | Command::Resume { .. })
            && d.grant.access == Access::Terminal
        {
            if v["cursor"] != b.cursor {
                return None;
            }
            b.next = v["next_cursor"].as_u64()?;
        }
        let now = clock()?;
        if signed_out || now >= c.ends_at || !e.current(hub, now, Instant::now()) {
            return None;
        }
        if let Command::Resume { attachment, .. } = &c.command {
            e.bound.as_mut()?.attachment.clone_from(attachment);
        }
        Some(
            json!({"task_owner":c.owner,"request_id":c.request_id,"observed_at":now,
            "offer":e.offer(),"result":v}),
        )
    }

    pub(super) fn close(
        &self,
        hub: &Hub,
        c: &Claim,
        roster: &Roster,
        g: &Arc<Grant>,
    ) -> Option<Offer> {
        let (key, tab) = c.command.target()?;
        let mut book = self.state.lock().ok()?;
        let e = book.entries.get(key)?;
        if !Arc::ptr_eq(g, &e.grant)
            || !e.visible(c, roster)
            || e.bound.as_ref()?.attachment != tab
            || e.bound.as_ref()?.expires > c.ends_at
            || !c.timely(clock()?)
            || book.signed_out.contains_key(&c.login)
            || !e.current(hub, clock()?, Instant::now())
        {
            return None;
        }
        let offer = e.offer();
        book.entries.remove(key);
        Some(offer)
    }
}
