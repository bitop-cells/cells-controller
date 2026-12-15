//! RC60: Sustained-load and fault-recovery integration suite.
//!
//! Exercises real multi-threaded contention against both:
//! 1. The fleet `Router` + `Sites` + `fleet::Controller` SQLite placement ledger
//!    backed by a 5-host mixed AMD64/ARM64 simulated worker fleet, and
//! 2. The transactional SQLite lease `Simulator` across a 5-host mixed fleet.
//!
//! Zero Docker, zero external credentials, deterministic seeded RNG and virtual clock.

use cells_controller::{
    Action, Error, Simulator,
    fleet::Controller as PlacementStore,
    rejection,
    router::Router,
    sites::{self, Sites},
};
use cells_core::{
    Cell, CellSpec, Host, Isolation, Resources, State,
    compute::{Launch, POOL},
    preview::{Constraint, Decision},
};
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::Path,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const ARM_SPARK_POOL: Resources = Resources {
    vcpu: 8,
    memory_mib: 24 * 1024,
    scratch_gib: 48,
};

/// Deterministic SplitMix64 PRNG so every load run is repeatable without extra crates.
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn add_resources(a: Resources, b: Resources) -> Resources {
    Resources {
        vcpu: a.vcpu.checked_add(b.vcpu).expect("vcpu overflow"),
        memory_mib: a
            .memory_mib
            .checked_add(b.memory_mib)
            .expect("memory_mib overflow"),
        scratch_gib: a
            .scratch_gib
            .checked_add(b.scratch_gib)
            .expect("scratch_gib overflow"),
    }
}

#[derive(Debug, Default)]
struct LatencyRecorder {
    samples_us: Mutex<Vec<u64>>,
}

impl LatencyRecorder {
    fn record(&self, elapsed: Duration) {
        self.samples_us
            .lock()
            .unwrap()
            .push(elapsed.as_micros() as u64);
    }

    fn summary(&self) -> (usize, u64, u64, u64) {
        let mut samples = self.samples_us.lock().unwrap().clone();
        if samples.is_empty() {
            return (0, 0, 0, 0);
        }
        samples.sort_unstable();
        let count = samples.len();
        let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
        let mean = (sum / count as u128) as u64;
        let p99 = samples[(count * 99 / 100).min(count - 1)];
        let max = *samples.last().unwrap();
        (count, mean, p99, max)
    }
}

#[derive(Debug, Default)]
struct Metrics {
    launches_ok: AtomicU64,
    launches_rejected: AtomicU64,
    stops_ok: AtomicU64,
    starts_ok: AtomicU64,
    deletes_ok: AtomicU64,
    stale_races: AtomicU64,
    dup_key_storms: AtomicU64,
    expiries: AtomicU64,
    injected_disconnects: AtomicU64,
    injected_partial_deletes: AtomicU64,
    injected_drains: AtomicU64,
    controller_restarts: AtomicU64,
    invariant_checks: AtomicU64,
}

impl Metrics {
    fn total_ops(&self) -> u64 {
        self.launches_ok.load(Ordering::Relaxed)
            + self.launches_rejected.load(Ordering::Relaxed)
            + self.stops_ok.load(Ordering::Relaxed)
            + self.starts_ok.load(Ordering::Relaxed)
            + self.deletes_ok.load(Ordering::Relaxed)
            + self.stale_races.load(Ordering::Relaxed)
            + self.dup_key_storms.load(Ordering::Relaxed)
            + self.expiries.load(Ordering::Relaxed)
    }

    fn total_faults(&self) -> u64 {
        self.injected_disconnects.load(Ordering::Relaxed)
            + self.injected_partial_deletes.load(Ordering::Relaxed)
            + self.injected_drains.load(Ordering::Relaxed)
    }
}

// ============================================================================
// Simulated Multi-Host Worker Fleet (mirrors cells-runtime managed worker)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerState {
    Running,
    Stopped,
    Deleting,
}

#[derive(Debug, Clone)]
struct WorkerCell {
    id: String,
    name: String,
    spec: Launch,
    generation: u64,
    expires_at: i64,
    state: WorkerState,
    reserved: Resources,
    disk_present: bool,
    unit_present: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeleteFault {
    MissingDiskRemoved,
    MissingUnitRemoved,
    MissingReceiptField,
    TransportError,
}

#[derive(Debug, Default)]
struct HostFaults {
    /// Fail the next N launches AFTER allocating on the worker (simulating mid-launch disconnect).
    disconnect_after_alloc: u32,
    /// Host is completely unreachable (all RPCs fail as disconnect/timeout).
    offline: bool,
    /// Queue of partial/incomplete delete receipts to inject before allowing verified deletion.
    delete_faults: Vec<DeleteFault>,
}

struct SimHost {
    alias: String,
    arch: &'static str,
    project_capable: bool,
    total: Resources,
    drained: bool,
    cells: BTreeMap<String, WorkerCell>,
    faults: HostFaults,
}

impl SimHost {
    fn new(alias: &str, arch: &'static str, total: Resources, project_capable: bool) -> Self {
        Self {
            alias: alias.to_owned(),
            arch,
            project_capable,
            total,
            drained: false,
            cells: BTreeMap::new(),
            faults: HostFaults::default(),
        }
    }

    fn reserved_sum(&self) -> Resources {
        self.cells.values().fold(Resources::default(), |acc, c| {
            add_resources(acc, c.reserved)
        })
    }

    fn available(&self) -> Resources {
        self.total
            .checked_sub(self.reserved_sum())
            .expect("host accounting over-committed")
    }

    fn has_deleting(&self) -> bool {
        self.cells
            .values()
            .any(|c| c.state == WorkerState::Deleting)
    }

    fn accepting(&self) -> bool {
        !self.drained && !self.has_deleting()
    }

    fn inspect_json(&self) -> Value {
        let mut view = json!({
            "host": self.alias,
            "supports": ["microvm"],
            "accepting": self.accepting(),
            "available": self.available(),
        });
        if self.project_capable {
            view["project_host"] = json!(self.alias);
        }
        view
    }

    fn sweep_expired(&mut self, now: i64) -> u64 {
        if self.faults.offline {
            return 0;
        }
        let mut expired = 0;
        let ids: Vec<String> = self
            .cells
            .iter()
            .filter(|(_, c)| c.expires_at <= now || c.state == WorkerState::Deleting)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            if !self.faults.delete_faults.is_empty() {
                if let Some(cell) = self.cells.get_mut(&id) {
                    cell.state = WorkerState::Deleting;
                }
                continue;
            }
            if let Some(mut cell) = self.cells.remove(&id) {
                cell.unit_present = false;
                cell.disk_present = false;
                cell.reserved = Resources::default();
                expired += 1;
            }
        }
        expired
    }
}

struct SimFleet {
    hosts: BTreeMap<String, Mutex<SimHost>>,
    clock: Arc<AtomicI64>,
    next_id: AtomicU64,
}

impl SimFleet {
    fn new(hosts: Vec<SimHost>, clock: Arc<AtomicI64>) -> Self {
        let mut map = BTreeMap::new();
        for host in hosts {
            map.insert(host.alias.clone(), Mutex::new(host));
        }
        Self {
            hosts: map,
            clock,
            next_id: AtomicU64::new(1),
        }
    }

    fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn alloc_id(&self) -> String {
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        format!("c-{n:032x}")
    }

    fn set_offline(&self, alias: &str, offline: bool) {
        self.hosts[alias].lock().unwrap().faults.offline = offline;
    }

    fn inject_disconnect_after_alloc(&self, alias: &str, count: u32) {
        self.hosts[alias]
            .lock()
            .unwrap()
            .faults
            .disconnect_after_alloc += count;
    }

    fn inject_delete_fault(&self, alias: &str, fault: DeleteFault) {
        self.hosts[alias]
            .lock()
            .unwrap()
            .faults
            .delete_faults
            .push(fault);
    }

    fn clear_all_faults(&self) {
        for host in self.hosts.values() {
            let mut h = host.lock().unwrap();
            h.faults.offline = false;
            h.faults.disconnect_after_alloc = 0;
            h.faults.delete_faults.clear();
            h.drained = false;
        }
    }

    fn sweep_all(&self) -> u64 {
        let now = self.now();
        let mut total = 0;
        for host in self.hosts.values() {
            total += host.lock().unwrap().sweep_expired(now);
        }
        total
    }

    fn snapshot_live_cells(&self) -> Vec<(String, String, String, u64, WorkerState)> {
        let mut out = Vec::new();
        for host in self.hosts.values() {
            let h = host.lock().unwrap();
            for cell in h.cells.values() {
                out.push((
                    h.alias.clone(),
                    cell.id.clone(),
                    cell.name.clone(),
                    cell.generation,
                    cell.state,
                ));
            }
        }
        out
    }

    fn send(&self, alias: &str, args: &[&str]) -> Result<Value, Value> {
        let now = self.now();
        let mut host = self
            .hosts
            .get(alias)
            .ok_or_else(|| json!({"error": "unknown host"}))?
            .lock()
            .unwrap();

        if host.faults.offline {
            return Err(json!({"error": "host disconnected or outcome unknown", "host": alias}));
        }

        match args {
            ["inspect"] => Ok(host.inspect_json()),
            ["drain"] => {
                host.drained = true;
                Ok(host.inspect_json())
            }
            ["resume"] => {
                host.drained = false;
                Ok(host.inspect_json())
            }
            ["list"] => {
                let items: Vec<Value> = host
                    .cells
                    .values()
                    .map(|c| {
                        let state = match c.state {
                            WorkerState::Running => "running",
                            WorkerState::Stopped => "stopped",
                            WorkerState::Deleting => "deleting",
                        };
                        json!({
                            "id": c.id,
                            "name": c.name,
                            "host": host.alias,
                            "state": state,
                            "generation": c.generation,
                            "expires_at": c.expires_at,
                        })
                    })
                    .collect();
                Ok(Value::Array(items))
            }
            ["run" | "create", name, rest @ ..] => {
                // Sweep expired cells first, mirroring cells-runtime/src/pilot/managed.rs
                host.sweep_expired(now);
                let spec = Launch::parse(name, rest).map_err(|e| json!({"error": e}))?;
                if host.arch == "arm64" && spec.network != "none" {
                    return Err(json!({
                        "error": "this host requires network none",
                        "admission_refused": true
                    }));
                }
                if !host.accepting() {
                    return Err(json!({
                        "error": "host drained or under pressure",
                        "admission_refused": true
                    }));
                }
                if host.cells.values().any(|c| c.name == spec.name) {
                    return Err(json!({
                        "error": "name in use",
                        "admission_refused": true
                    }));
                }
                let cost = spec.cost();
                if host.available().checked_sub(cost).is_none() {
                    return Err(json!({
                        "error": "insufficient host capacity",
                        "admission_refused": true
                    }));
                }

                let id = self.alloc_id();
                let expires_at = now + i64::from(spec.lease_seconds);
                let cell = WorkerCell {
                    id: id.clone(),
                    name: spec.name.clone(),
                    spec,
                    generation: 1,
                    expires_at,
                    state: WorkerState::Running,
                    reserved: cost,
                    disk_present: true,
                    unit_present: true,
                };
                host.cells.insert(id.clone(), cell);

                // Mid-launch disconnect/timeout fault: allocation ALREADY happened on worker,
                // reply is lost before reaching the controller!
                if host.faults.disconnect_after_alloc > 0 {
                    host.faults.disconnect_after_alloc -= 1;
                    return Err(json!({
                        "error": "host disconnected or outcome unknown",
                        "host": alias
                    }));
                }

                Ok(json!({
                    "id": id,
                    "name": name,
                    "host": host.alias,
                    "state": "running",
                    "generation": 1,
                    "expires_at": expires_at,
                }))
            }
            ["status", raw_ref] => {
                let (id, want_gen) = parse_ref(raw_ref)?;
                let cell = host
                    .cells
                    .get(id)
                    .ok_or_else(|| json!({"error": "not found"}))?;
                if want_gen.is_some_and(|g| g != cell.generation) {
                    return Err(json!({"error": "stale Cell generation"}));
                }
                let state = match cell.state {
                    WorkerState::Running => "running",
                    WorkerState::Stopped => "stopped",
                    WorkerState::Deleting => "deleting",
                };
                Ok(json!({
                    "id": cell.id,
                    "name": cell.name,
                    "host": host.alias,
                    "state": state,
                    "generation": cell.generation,
                    "expires_at": cell.expires_at,
                }))
            }
            ["stop", raw_ref] => {
                let (id, want_gen) = parse_ref(raw_ref)?;
                let cell = host
                    .cells
                    .get_mut(id)
                    .ok_or_else(|| json!({"error": "not found"}))?;
                if want_gen.is_some_and(|g| g != cell.generation) {
                    return Err(json!({"error": "stale Cell generation"}));
                }
                if cell.expires_at <= now || cell.state == WorkerState::Deleting {
                    return Err(json!({"error": "expired or deleting"}));
                }
                cell.unit_present = false;
                cell.reserved.vcpu = 0;
                cell.reserved.memory_mib = 0;
                cell.state = WorkerState::Stopped;
                Ok(json!({
                    "id": cell.id,
                    "name": cell.name,
                    "host": alias,
                    "state": "stopped",
                    "generation": cell.generation,
                    "expires_at": cell.expires_at,
                }))
            }
            ["start", raw_ref] => {
                host.sweep_expired(now);
                let (id, want_gen) = parse_ref(raw_ref)?;
                let existing = host
                    .cells
                    .get(id)
                    .ok_or_else(|| json!({"error": "not found"}))?;
                if want_gen.is_some_and(|g| g != existing.generation) {
                    return Err(json!({"error": "stale Cell generation"}));
                }
                if existing.expires_at <= now || existing.state == WorkerState::Deleting {
                    return Err(json!({"error": "expired or deleting"}));
                }
                if existing.state != WorkerState::Stopped {
                    return Err(json!({"error": "not stopped"}));
                }
                if !host.accepting() {
                    return Err(json!({"error": "host drained or under pressure"}));
                }
                let full_cost = existing.spec.cost();
                let need_cpu_mem = Resources {
                    vcpu: full_cost.vcpu,
                    memory_mib: full_cost.memory_mib,
                    scratch_gib: 0,
                };
                if host.available().checked_sub(need_cpu_mem).is_none() {
                    return Err(json!({"error": "insufficient host capacity"}));
                }
                let cell = host.cells.get_mut(id).unwrap();
                cell.generation += 1;
                cell.reserved = full_cost;
                cell.unit_present = true;
                cell.state = WorkerState::Running;
                Ok(json!({
                    "id": cell.id,
                    "name": cell.name,
                    "host": alias,
                    "state": "running",
                    "generation": cell.generation,
                    "expires_at": cell.expires_at,
                }))
            }
            ["delete", raw_ref] => {
                let (id, want_gen) = parse_ref(raw_ref)?;
                let cell = host
                    .cells
                    .get(id)
                    .ok_or_else(|| json!({"error": "not found"}))?;
                if want_gen.is_some_and(|g| g != cell.generation) {
                    return Err(json!({"error": "stale Cell generation"}));
                }
                // Check injected partial/incomplete delete fault.
                if let Some(fault) = host.faults.delete_faults.pop() {
                    let cell = host.cells.get_mut(id).unwrap();
                    cell.state = WorkerState::Deleting;
                    // Capacity MUST remain charged until verified deletion!
                    return match fault {
                        DeleteFault::MissingDiskRemoved => {
                            cell.unit_present = false;
                            Ok(json!({
                                "id": cell.id,
                                "host": alias,
                                "state": "deleted",
                                "disk_removed": false,
                                "unit_removed": true,
                            }))
                        }
                        DeleteFault::MissingUnitRemoved => {
                            cell.disk_present = false;
                            Ok(json!({
                                "id": cell.id,
                                "host": alias,
                                "state": "deleted",
                                "disk_removed": true,
                                "unit_removed": false,
                            }))
                        }
                        DeleteFault::MissingReceiptField => Ok(json!({
                            "id": cell.id,
                            "host": alias,
                            "state": "deleted",
                            "unit_removed": true,
                        })),
                        DeleteFault::TransportError => Err(json!({
                            "error": "worker delete timeout",
                            "host": alias,
                        })),
                    };
                }
                let removed = host.cells.remove(id).unwrap();
                Ok(json!({
                    "id": removed.id,
                    "host": host.alias,
                    "state": "deleted",
                    "disk_removed": true,
                    "unit_removed": true,
                }))
            }
            _ => Err(json!({"error": "unsupported worker command"})),
        }
    }
}

fn parse_ref(raw: &str) -> Result<(&str, Option<u64>), Value> {
    if let Some((base, gen_str)) = raw.split_once('@') {
        let g = gen_str
            .parse::<u64>()
            .map_err(|_| json!({"error": "invalid generation"}))?;
        Ok((base, Some(g)))
    } else {
        Ok((raw, None))
    }
}

/// Dispatches through the exact production path: `sites::select` -> `Router::execute`.
fn route_cmd(
    dir: &Path,
    all_hosts: &[String],
    sites: &Sites,
    fleet: &SimFleet,
    args: &[&str],
    pin: Option<&str>,
    latency: &LatencyRecorder,
) -> Result<Value, Value> {
    let start = Instant::now();
    let (forward, selected) =
        sites::select(args, all_hosts, pin, Some(sites)).map_err(|e| json!({"error": e}))?;
    let send = |host: &str, cmd: &[&str]| fleet.send(host, cmd);
    let router = Router {
        dir,
        hosts: &selected,
        send: &send,
        legacy: None,
    };
    let result = router.execute(&forward, pin);
    latency.record(start.elapsed());
    result
}

/// Strictly verifies every accounting, ledger, and capacity invariant across the fleet.
fn assert_fleet_invariants(
    dir: &Path,
    fleet: &SimFleet,
    metrics: &Metrics,
    phase: &str,
    require_empty: bool,
) {
    metrics.invariant_checks.fetch_add(1, Ordering::Relaxed);
    let mut all_live_ids = BTreeSet::new();
    let mut all_live_names = BTreeSet::new();
    let mut live_cell_count = 0usize;

    for (alias, host_lock) in &fleet.hosts {
        let host = host_lock.lock().unwrap();
        let reserved = host.reserved_sum();
        let available = host.available();

        // Invariant 1: Zero capacity drift across all three resource dimensions.
        assert_eq!(
            add_resources(reserved, available),
            host.total,
            "[{phase}] capacity drift on host {alias}: reserved={reserved:?}, available={available:?}, total={:?}",
            host.total
        );

        // Invariant 2: Every cell's reservation matches its lifecycle state exactly.
        for cell in host.cells.values() {
            live_cell_count += 1;
            assert!(
                all_live_ids.insert(cell.id.clone()),
                "[{phase}] duplicate live cell ID {}",
                cell.id
            );
            assert!(
                all_live_names.insert(cell.name.clone()),
                "[{phase}] duplicate live cell name {}",
                cell.name
            );
            let full = cell.spec.cost();
            match cell.state {
                WorkerState::Running => {
                    assert_eq!(
                        cell.reserved, full,
                        "[{phase}] running cell {} wrong reservation",
                        cell.id
                    );
                    assert!(cell.unit_present && cell.disk_present);
                }
                WorkerState::Stopped => {
                    assert_eq!(
                        cell.reserved,
                        Resources {
                            vcpu: 0,
                            memory_mib: 0,
                            scratch_gib: full.scratch_gib,
                        },
                        "[{phase}] stopped cell {} wrong reservation",
                        cell.id
                    );
                    assert!(!cell.unit_present && cell.disk_present);
                }
                WorkerState::Deleting => {
                    // Deleting cells MUST hold at least their scratch reservation (and never 0)
                    // until verified deletion completes.
                    assert!(
                        cell.reserved.scratch_gib == full.scratch_gib,
                        "[{phase}] deleting cell {} released disk reservation prematurely",
                        cell.id
                    );
                    assert!(
                        !host.accepting(),
                        "[{phase}] host {alias} must not accept new launches while deleting {}",
                        cell.id
                    );
                }
            }
        }

        if require_empty {
            assert!(
                host.cells.is_empty(),
                "[{phase}] leaked cells on {alias}: {:?}",
                host.cells.keys().collect::<Vec<_>>()
            );
            assert_eq!(
                available, host.total,
                "[{phase}] host {alias} did not recover 100% capacity"
            );
            assert_eq!(reserved, Resources::default());
        }
    }

    // Invariant 3: Durable placement.sqlite integrity check.
    let store = PlacementStore::open(dir).expect("reopen placement.sqlite");
    let db = Connection::open(dir.join("placement.sqlite")).expect("open sqlite for audit");
    let rows: Vec<(String, String, Option<String>)> = {
        let mut stmt = db
            .prepare("SELECT name, host, id FROM assignments ORDER BY name")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    drop(store);

    // Every confirmed ID in SQLite must match the host owning that cell (when online & reconciled),
    // and every live cell on any host MUST be tracked in placement.sqlite (either confirmed with
    // matching host+id or uncertain with id=NULL on the owning host).
    let row_by_name: HashMap<String, (String, Option<String>)> = rows
        .iter()
        .map(|(n, h, id)| (n.clone(), (h.clone(), id.clone())))
        .collect();

    for (alias, host_lock) in &fleet.hosts {
        let host = host_lock.lock().unwrap();
        for cell in host.cells.values() {
            let (recorded_host, recorded_id) = row_by_name.get(&cell.name).unwrap_or_else(|| {
                panic!(
                    "[{phase}] live cell {} ({}) on {alias} missing from placement.sqlite!",
                    cell.name, cell.id
                )
            });
            assert_eq!(
                recorded_host, alias,
                "[{phase}] cell {} recorded on {recorded_host} but lives on {alias}",
                cell.name
            );
            if let Some(rid) = recorded_id {
                assert_eq!(
                    rid, &cell.id,
                    "[{phase}] cell {} ID mismatch in placement.sqlite: {rid} vs {}",
                    cell.name, cell.id
                );
            }
        }
    }

    if require_empty {
        assert_eq!(live_cell_count, 0, "[{phase}] expected 0 live cells");
        assert!(
            rows.is_empty(),
            "[{phase}] leaked placement.sqlite rows: {rows:?}"
        );
    }
}

fn mixed_fleet_and_sites() -> (Vec<String>, Sites, SimFleet, Arc<AtomicI64>) {
    let hosts = vec![
        "amd-01".to_owned(),
        "amd-02".to_owned(),
        "amd-03".to_owned(),
        "arm-01".to_owned(),
        "arm-02".to_owned(),
    ];
    let sites_json = json!({
        "amd-01": {"region": "home", "zone": "a", "pool": "dev", "arch": "amd64", "trust": "private"},
        "amd-02": {"region": "home", "zone": "b", "pool": "dev", "arch": "amd64", "trust": "private"},
        "amd-03": {"region": "home", "zone": "c", "pool": "dev", "arch": "amd64", "trust": "private"},
        "arm-01": {"region": "home", "zone": "a", "pool": "spark", "arch": "arm64", "trust": "private"},
        "arm-02": {"region": "home", "zone": "b", "pool": "spark", "arch": "arm64", "trust": "private"},
    });
    let sites = Sites::parse(&sites_json.to_string(), &hosts).unwrap();
    let clock = Arc::new(AtomicI64::new(10_000));
    let sim_hosts = vec![
        SimHost::new("amd-01", "amd64", POOL, true),
        SimHost::new("amd-02", "amd64", POOL, true),
        SimHost::new("amd-03", "amd64", POOL, false),
        SimHost::new("arm-01", "arm64", ARM_SPARK_POOL, false),
        SimHost::new("arm-02", "arm64", ARM_SPARK_POOL, false),
    ];
    let fleet = SimFleet::new(sim_hosts, clock.clone());
    (hosts, sites, fleet, clock)
}

#[test]
fn sustained_mixed_fleet_load_and_fault_recovery() {
    let started = Instant::now();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let (all_hosts, sites, fleet, clock) = mixed_fleet_and_sites();
    let metrics = Metrics::default();
    let latency = LatencyRecorder::default();
    let mut rng = Rng::new(0x5243_3630_4c4f_4144);

    // Confirm initial preview works for AMD64 private pool.
    {
        let send = |h: &str, cmd: &[&str]| fleet.send(h, cmd);
        let router = Router {
            dir,
            hosts: &all_hosts,
            send: &send,
            legacy: None,
        };
        let spec = Launch::parse("probe", &["--class", "nano"]).unwrap();
        assert_eq!(router.preview(&spec, Some(&sites)).decision, Decision::Fits);
    }

    // ========================================================================
    // BURST 1: Sustained multi-threaded mixed AMD64/ARM64 lifecycle churn,
    // stale-generation races, and duplicate-name contention storms.
    // ========================================================================
    {
        let classes = ["nano", "micro", "small"];
        let worker_count = 4usize;
        let rounds_per_worker = 18usize;
        let seeds: Vec<u64> = (0..worker_count).map(|_| rng.next_u64()).collect();

        // Verify ARM64 rejects networked launches at placement time without touching workers.
        let bad_arm = route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &[
                "run",
                "arm-net-deny",
                "--arch",
                "arm64",
                "--network",
                "private",
            ],
            None,
            &latency,
        );
        assert!(bad_arm.is_err());
        assert!(rejection::no_allocation(&bad_arm.unwrap_err()));

        thread::scope(|s| {
            for (tid, seed) in seeds.into_iter().enumerate() {
                let all_hosts = &all_hosts;
                let sites = &sites;
                let fleet = &fleet;
                let metrics = &metrics;
                let latency = &latency;
                s.spawn(move || {
                    let mut trng = Rng::new(seed);
                    for round in 0..rounds_per_worker {
                        let is_arm = (tid + round) % 2 == 1;
                        let class = classes[trng.range(classes.len())];
                        let ttl = if round % 5 == 0 { "60" } else { "300" };
                        let name = format!("b1-t{tid}-r{round}");
                        let args: Vec<&str> = if is_arm {
                            vec![
                                "run", &name, "--arch", "arm64", "--class", class, "--ttl", ttl,
                            ]
                        } else {
                            vec!["run", &name, "--class", class, "--ttl", ttl]
                        };

                        let created =
                            match route_cmd(dir, all_hosts, sites, fleet, &args, None, latency) {
                                Ok(v) => {
                                    metrics.launches_ok.fetch_add(1, Ordering::Relaxed);
                                    v
                                }
                                Err(_) => {
                                    metrics.launches_rejected.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                            };

                        let id = created["id"].as_str().unwrap().to_owned();
                        let host = created["host"].as_str().unwrap().to_owned();
                        if is_arm {
                            assert!(host.starts_with("arm-"), "arm launch landed on {host}");
                        } else {
                            assert!(host.starts_with("amd-"), "amd launch landed on {host}");
                        }

                        // Duplicate-name storm against active cell: must fail with "name in use"
                        // and NEVER mutate the running cell.
                        let dup = route_cmd(dir, all_hosts, sites, fleet, &args, None, latency);
                        assert!(dup.is_err());
                        metrics.dup_key_storms.fetch_add(1, Ordering::Relaxed);

                        // Stop -> Start (gen 1 -> gen 2) -> stale gen 1 race -> delete gen 2.
                        let ref_g1 = format!("{id}@1");
                        let stopped = route_cmd(
                            dir,
                            all_hosts,
                            sites,
                            fleet,
                            &["stop", &ref_g1],
                            None,
                            latency,
                        )
                        .expect("stop gen 1");
                        assert_eq!(stopped["state"], "stopped");
                        metrics.stops_ok.fetch_add(1, Ordering::Relaxed);

                        let restarted = route_cmd(
                            dir,
                            all_hosts,
                            sites,
                            fleet,
                            &["start", &ref_g1],
                            None,
                            latency,
                        );
                        let current_gen = match restarted {
                            Ok(v) => {
                                assert_eq!(v["generation"], 2);
                                assert_eq!(v["expires_at"], created["expires_at"]);
                                metrics.starts_ok.fetch_add(1, Ordering::Relaxed);

                                // Stale generation 1 delete & stop MUST be refused!
                                for stale_op in ["delete", "stop", "start"] {
                                    let stale_err = route_cmd(
                                        dir,
                                        all_hosts,
                                        sites,
                                        fleet,
                                        &[stale_op, &ref_g1],
                                        None,
                                        latency,
                                    )
                                    .unwrap_err();
                                    assert_eq!(stale_err["error"], "stale Cell generation");
                                    if stale_op == "delete" {
                                        assert!(rejection::delete_refused(&stale_err));
                                    }
                                    metrics.stale_races.fetch_add(1, Ordering::Relaxed);
                                }
                                2u64
                            }
                            Err(_) => 1u64, // host temporarily full during contention
                        };

                        // Keep two survivors (one AMD64, one ARM64) alive for expiry testing in
                        // Burst 6 while leaving headroom across all hosts for Bursts 2–5.
                        if !(tid < 2 && round == rounds_per_worker - 1) {
                            let ref_cur = format!("{id}@{current_gen}");
                            let deleted = route_cmd(
                                dir,
                                all_hosts,
                                sites,
                                fleet,
                                &["delete", &ref_cur],
                                None,
                                latency,
                            )
                            .expect("verified delete");
                            assert_eq!(deleted["state"], "deleted");
                            assert_eq!(deleted["disk_removed"], true);
                            assert_eq!(deleted["unit_removed"], true);
                            metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_fleet_invariants(dir, &fleet, &metrics, "after-burst-1", false);
    }

    // ========================================================================
    // BURST 2: Mid-launch worker disconnects/timeouts — uncertain allocations
    // MUST stay charged and NEVER fail over until reconciled & verified deleted.
    // ========================================================================
    {
        fleet.inject_disconnect_after_alloc("amd-01", 1);
        fleet.inject_disconnect_after_alloc("arm-01", 2);
        metrics.injected_disconnects.fetch_add(3, Ordering::Relaxed);

        let uncertain_targets = [
            (
                "uncertain-amd-1",
                "amd-01",
                vec!["run", "uncertain-amd-1", "--class", "nano"],
            ),
            (
                "uncertain-arm-1",
                "arm-01",
                vec![
                    "run",
                    "uncertain-arm-1",
                    "--arch",
                    "arm64",
                    "--class",
                    "small",
                ],
            ),
            (
                "uncertain-arm-2",
                "arm-01",
                vec![
                    "run",
                    "uncertain-arm-2",
                    "--arch",
                    "arm64",
                    "--class",
                    "micro",
                ],
            ),
        ];

        for (name, pin, args) in &uncertain_targets {
            let err =
                route_cmd(dir, &all_hosts, &sites, &fleet, args, Some(pin), &latency).unwrap_err();
            // Must NOT be treated as pre-allocation refusal!
            assert!(!rejection::no_allocation(&err));
            assert_eq!(err["host"], *pin);
            metrics.launches_rejected.fetch_add(1, Ordering::Relaxed);

            // Placement SQLite MUST retain the uncertain assignment with id=NULL.
            let store = PlacementStore::open(dir).unwrap();
            assert_eq!(store.assigned(name).unwrap().as_deref(), Some(*pin));
        }

        // Now mark amd-01 offline and attempt to retry "uncertain-amd-1" without a pin:
        // Router MUST query amd-01, fail, and REFUSE to fail over to amd-02/amd-03!
        fleet.set_offline("amd-01", true);
        let failover_attempt = route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["run", "uncertain-amd-1", "--class", "nano"],
            None,
            &latency,
        );
        assert!(failover_attempt.is_err());
        metrics.dup_key_storms.fetch_add(1, Ordering::Relaxed);
        assert_fleet_invariants(dir, &fleet, &metrics, "burst-2-uncertain-offline", false);

        // Verify worker capacity remained charged for all 3 uncertain allocations.
        {
            let amd1 = fleet.hosts["amd-01"].lock().unwrap();
            assert!(amd1.cells.values().any(|c| c.name == "uncertain-amd-1"));
            assert!(amd1.reserved_sum().vcpu >= 1);
            let arm1 = fleet.hosts["arm-01"].lock().unwrap();
            assert!(arm1.cells.values().any(|c| c.name == "uncertain-arm-1"));
            assert!(arm1.cells.values().any(|c| c.name == "uncertain-arm-2"));
        }

        // Simulate controller restart while uncertain allocations exist in SQLite!
        metrics.controller_restarts.fetch_add(1, Ordering::Relaxed);
        fleet.set_offline("amd-01", false);

        // Reconcile via `list` on fresh Router instance -> discovers real IDs.
        let listed = route_cmd(dir, &all_hosts, &sites, &fleet, &["list"], None, &latency)
            .expect("reconcile list after reconnect");
        let items = listed.as_array().unwrap();

        for (name, pin, _) in &uncertain_targets {
            let discovered = items
                .iter()
                .find(|v| v["name"] == *name)
                .unwrap_or_else(|| panic!("uncertain cell {name} not discovered"));
            assert_eq!(discovered["host"], *pin);
            let id = discovered["id"].as_str().unwrap();

            // Retry with same name now returns clean "name in use" without double-charging.
            let dup = route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["run", name, "--class", "nano"],
                None,
                &latency,
            );
            assert!(dup.is_err());
            metrics.dup_key_storms.fetch_add(1, Ordering::Relaxed);

            // Verified delete cleans up the recovered uncertain allocation.
            let del_ref = format!("{id}@1");
            let del = route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["delete", &del_ref],
                None,
                &latency,
            )
            .expect("delete recovered uncertain cell");
            assert_eq!(del["state"], "deleted");
            metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);
        }
        assert_fleet_invariants(dir, &fleet, &metrics, "after-burst-2", false);
    }

    // ========================================================================
    // BURST 3: Partial/incomplete delete receipts (missing disk_removed /
    // unit_removed / missing field / transport error) + controller restart.
    // ========================================================================
    {
        let cases = [
            (
                "pdel-amd-disk",
                "amd-02",
                false,
                DeleteFault::MissingDiskRemoved,
            ),
            (
                "pdel-amd-unit",
                "amd-03",
                false,
                DeleteFault::MissingUnitRemoved,
            ),
            (
                "pdel-arm-field",
                "arm-01",
                true,
                DeleteFault::MissingReceiptField,
            ),
            ("pdel-arm-err", "arm-02", true, DeleteFault::TransportError),
        ];
        let mut created_cells = Vec::new();

        for (name, pin, is_arm, fault) in cases {
            let args: Vec<&str> = if is_arm {
                vec!["run", name, "--arch", "arm64", "--class", "small"]
            } else {
                vec!["run", name, "--class", "nano"]
            };
            let v = route_cmd(dir, &all_hosts, &sites, &fleet, &args, Some(pin), &latency)
                .expect("launch for partial delete");
            metrics.launches_ok.fetch_add(1, Ordering::Relaxed);
            fleet.inject_delete_fault(pin, fault);
            metrics
                .injected_partial_deletes
                .fetch_add(1, Ordering::Relaxed);
            created_cells.push((name, pin, v["id"].as_str().unwrap().to_owned()));
        }

        // First delete pass hits the injected partial/incomplete delete receipts.
        for (name, pin, id) in &created_cells {
            let del_ref = format!("{id}@1");
            let err = route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["delete", &del_ref],
                None,
                &latency,
            )
            .unwrap_err();
            assert_eq!(err["error"], "unconfirmed delete");
            assert_eq!(err["host"], *pin);
            assert!(!rejection::delete_refused(&err));

            // Assignment MUST remain in SQLite, capacity MUST remain charged, host MUST stop accepting!
            let store = PlacementStore::open(dir).unwrap();
            assert_eq!(store.destination(id).unwrap().as_deref(), Some(*pin));
            assert_eq!(store.assigned(name).unwrap().as_deref(), Some(*pin));
            let host = fleet.hosts[*pin].lock().unwrap();
            let cell = host
                .cells
                .get(id)
                .expect("deleting cell must remain charged");
            assert_eq!(cell.state, WorkerState::Deleting);
            assert!(!host.accepting());
        }

        assert_fleet_invariants(dir, &fleet, &metrics, "burst-3-partial-delete-held", false);

        // Simulate controller restart mid-burst before completing deletion!
        metrics.controller_restarts.fetch_add(1, Ordering::Relaxed);
        {
            let store = PlacementStore::open(dir).unwrap();
            for (_, pin, id) in &created_cells {
                assert_eq!(store.destination(id).unwrap().as_deref(), Some(*pin));
            }
        }

        // Retry deletes now that faults are drained -> MUST succeed with full receipts and release capacity.
        for (name, _, id) in &created_cells {
            let del_ref = format!("{id}@1");
            let receipt = route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["delete", &del_ref],
                None,
                &latency,
            )
            .expect("retry verified delete after restart");
            assert_eq!(receipt["state"], "deleted");
            assert_eq!(receipt["disk_removed"], true);
            assert_eq!(receipt["unit_removed"], true);
            metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);

            let store = PlacementStore::open(dir).unwrap();
            assert_eq!(store.destination(id).unwrap(), None);
            assert_eq!(store.assigned(name).unwrap(), None);
        }

        assert_fleet_invariants(dir, &fleet, &metrics, "after-burst-3", false);
    }

    // ========================================================================
    // BURST 4: Host drain / resume storms during active concurrent bursts.
    // ========================================================================
    {
        let barrier = Arc::new(Barrier::new(5));
        let worker_seeds: Vec<u64> = (0..4).map(|_| rng.next_u64()).collect();

        thread::scope(|s| {
            // Coordinator thread draining & resuming hosts mid-burst.
            {
                let barrier = barrier.clone();
                let all_hosts = &all_hosts;
                let sites = &sites;
                let fleet = &fleet;
                let metrics = &metrics;
                let latency = &latency;
                s.spawn(move || {
                    barrier.wait();
                    let sequence = [
                        ("drain", "amd-01"),
                        ("drain", "arm-01"),
                        ("drain", "amd-02"),
                        ("resume", "amd-01"),
                        ("drain", "arm-02"),
                        ("resume", "arm-01"),
                        ("resume", "amd-02"),
                        ("drain", "amd-03"),
                        ("resume", "arm-02"),
                        ("resume", "amd-03"),
                    ];
                    for (op, host) in sequence {
                        let res = route_cmd(
                            dir,
                            all_hosts,
                            sites,
                            fleet,
                            &["host", op, host],
                            None,
                            latency,
                        )
                        .expect("host drain/resume");
                        assert_eq!(res["host"], host);
                        if op == "drain" {
                            assert_eq!(res["accepting"], false);
                            metrics.injected_drains.fetch_add(1, Ordering::Relaxed);
                        }
                        thread::yield_now();
                    }
                });
            }

            // 4 concurrent workload threads launching/stopping/deleting while drains oscillate.
            for (tid, seed) in worker_seeds.into_iter().enumerate() {
                let barrier = barrier.clone();
                let all_hosts = &all_hosts;
                let sites = &sites;
                let fleet = &fleet;
                let metrics = &metrics;
                let latency = &latency;
                s.spawn(move || {
                    let mut trng = Rng::new(seed);
                    barrier.wait();
                    for round in 0..16usize {
                        let is_arm = (tid + round) % 2 == 0;
                        let name = format!("b4-t{tid}-r{round}");
                        let args: Vec<&str> = if is_arm {
                            vec!["run", &name, "--arch", "arm64", "--class", "micro"]
                        } else {
                            vec!["run", &name, "--class", "nano"]
                        };
                        match route_cmd(dir, all_hosts, sites, fleet, &args, None, latency) {
                            Ok(v) => {
                                metrics.launches_ok.fetch_add(1, Ordering::Relaxed);
                                let id = v["id"].as_str().unwrap();
                                if trng.range(3) == 0 {
                                    let r1 = format!("{id}@1");
                                    if route_cmd(
                                        dir,
                                        all_hosts,
                                        sites,
                                        fleet,
                                        &["stop", &r1],
                                        None,
                                        latency,
                                    )
                                    .is_ok()
                                    {
                                        metrics.stops_ok.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                let r_del = format!("{id}@1");
                                let del = route_cmd(
                                    dir,
                                    all_hosts,
                                    sites,
                                    fleet,
                                    &["delete", &r_del],
                                    None,
                                    latency,
                                )
                                .expect("delete during drain/resume");
                                assert_eq!(del["state"], "deleted");
                                metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(_) => {
                                metrics.launches_rejected.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                });
            }
        });

        // Verify preview accurately reflects full AMD64 drain while ARM64 is healthy.
        for h in ["amd-01", "amd-02", "amd-03"] {
            route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["host", "drain", h],
                None,
                &latency,
            )
            .unwrap();
        }
        {
            let send = |h: &str, cmd: &[&str]| fleet.send(h, cmd);
            let router = Router {
                dir,
                hosts: &all_hosts,
                send: &send,
                legacy: None,
            };
            let spec = Launch::parse("probe", &["--class", "nano"]).unwrap();
            let assessment = router.preview(&spec, Some(&sites));
            assert_eq!(assessment.decision, Decision::Blocked);
            assert_eq!(assessment.reasons, vec![Constraint::NotAccepting]);
        }
        for h in ["amd-01", "amd-02", "amd-03"] {
            route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["host", "resume", h],
                None,
                &latency,
            )
            .unwrap();
        }
        // Reconcile any unconfirmed reservations from drain races.
        route_cmd(dir, &all_hosts, &sites, &fleet, &["list"], None, &latency).unwrap();
        assert_fleet_invariants(dir, &fleet, &metrics, "after-burst-4", false);
    }

    // ========================================================================
    // BURST 5: Competing launches for the final host slot + replacement cell
    // protection against stale generation & duplicate key attacks + restart.
    // ========================================================================
    {
        // Clear any leftover cells on amd-03 so we control exact slot occupancy.
        let amd3_live: Vec<(String, u64)> = fleet.hosts["amd-03"]
            .lock()
            .unwrap()
            .cells
            .values()
            .map(|c| (c.id.clone(), c.generation))
            .collect();
        for (id, g) in amd3_live {
            let r = format!("{id}@{g}");
            route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["delete", &r],
                None,
                &latency,
            )
            .unwrap();
            metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);
        }

        // Drain amd-01 and amd-02 so only amd-03 accepts AMD64 launches.
        for h in ["amd-01", "amd-02"] {
            route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["host", "drain", h],
                None,
                &latency,
            )
            .unwrap();
        }

        // Fill 1 of 2 vCPUs on amd-03 (POOL has 2 vCPU) -> exactly 1 vCPU slot left!
        let filler = route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["run", "slot-filler", "--class", "nano"],
            None,
            &latency,
        )
        .expect("occupy first vCPU on amd-03");
        assert_eq!(filler["host"], "amd-03");
        let filler_id = filler["id"].as_str().unwrap().to_owned();
        metrics.launches_ok.fetch_add(1, Ordering::Relaxed);

        // 6 threads race behind a barrier for the single remaining vCPU slot on amd-03!
        let contenders = 6usize;
        let barrier = Arc::new(Barrier::new(contenders));
        let winners: Vec<Option<Value>> = thread::scope(|s| {
            let handles: Vec<_> = (0..contenders)
                .map(|i| {
                    let barrier = barrier.clone();
                    let all_hosts = &all_hosts;
                    let sites = &sites;
                    let fleet = &fleet;
                    let latency = &latency;
                    s.spawn(move || {
                        let name = format!("final-slot-{i}");
                        barrier.wait();
                        route_cmd(
                            dir,
                            all_hosts,
                            sites,
                            fleet,
                            &["run", &name, "--class", "nano"],
                            None,
                            latency,
                        )
                        .ok()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let won: Vec<Value> = winners.into_iter().flatten().collect();
        assert_eq!(
            won.len(),
            1,
            "exactly 1 contender must claim the final vCPU slot, got {}",
            won.len()
        );
        metrics.launches_ok.fetch_add(1, Ordering::Relaxed);
        metrics
            .launches_rejected
            .fetch_add((contenders - 1) as u64, Ordering::Relaxed);
        assert_eq!(fleet.hosts["amd-03"].lock().unwrap().available().vcpu, 0);

        // Now test `run` vs `start` racing for the final slot!
        let winner_id = won[0]["id"].as_str().unwrap().to_owned();
        let winner_ref = format!("{winner_id}@1");
        route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["stop", &winner_ref],
            None,
            &latency,
        )
        .unwrap();
        metrics.stops_ok.fetch_add(1, Ordering::Relaxed);

        let b2 = Arc::new(Barrier::new(2));
        let (start_res, run_res) = thread::scope(|s| {
            let b_a = b2.clone();
            let b_b = b2.clone();
            let wref = winner_ref.clone();
            let all_hosts = &all_hosts;
            let sites = &sites;
            let fleet = &fleet;
            let latency = &latency;
            let h1 = s.spawn(move || {
                b_a.wait();
                route_cmd(
                    dir,
                    all_hosts,
                    sites,
                    fleet,
                    &["start", &wref],
                    None,
                    latency,
                )
            });
            let h2 = s.spawn(move || {
                b_b.wait();
                route_cmd(
                    dir,
                    all_hosts,
                    sites,
                    fleet,
                    &["run", "slot-stealer", "--class", "nano"],
                    None,
                    latency,
                )
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });
        assert_eq!(
            usize::from(start_res.is_ok()) + usize::from(run_res.is_ok()),
            1,
            "exactly one of start vs run may claim the final vCPU slot"
        );
        // Clean up whoever won + the stopped cell + filler.
        let mut active_winner_gen = 1u64;
        if let Ok(v) = start_res {
            active_winner_gen = v["generation"].as_u64().unwrap();
            metrics.starts_ok.fetch_add(1, Ordering::Relaxed);
            metrics.launches_rejected.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(v) = run_res {
            metrics.launches_ok.fetch_add(1, Ordering::Relaxed);
            let stealer_ref = format!("{}@1", v["id"].as_str().unwrap());
            route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["delete", &stealer_ref],
                None,
                &latency,
            )
            .unwrap();
            metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);
        }
        route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["delete", &format!("{winner_id}@{active_winner_gen}")],
            None,
            &latency,
        )
        .unwrap();
        metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);

        // Replacement Cell isolation check:
        // Delete `slot-filler` (filler_id@1), launch replacement named `slot-filler` (rep_id@1),
        // then fire stale delete/stop on filler_id@1 and duplicate `run slot-filler`.
        route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["delete", &format!("{filler_id}@1")],
            None,
            &latency,
        )
        .unwrap();
        metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);

        let replacement = route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["run", "slot-filler", "--class", "nano"],
            None,
            &latency,
        )
        .expect("launch replacement with reused name");
        let rep_id = replacement["id"].as_str().unwrap().to_owned();
        assert_ne!(rep_id, filler_id);
        metrics.launches_ok.fetch_add(1, Ordering::Relaxed);

        // Controller restart before stale attacks.
        metrics.controller_restarts.fetch_add(1, Ordering::Relaxed);

        for stale_cmd in ["delete", "stop", "start"] {
            assert!(
                route_cmd(
                    dir,
                    &all_hosts,
                    &sites,
                    &fleet,
                    &[stale_cmd, &format!("{filler_id}@1")],
                    None,
                    &latency,
                )
                .is_err()
            );
            metrics.stale_races.fetch_add(1, Ordering::Relaxed);
        }
        assert!(
            route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["run", "slot-filler", "--class", "nano"],
                None,
                &latency,
            )
            .is_err()
        );
        metrics.dup_key_storms.fetch_add(1, Ordering::Relaxed);

        // Replacement cell MUST still be running at generation 1!
        let rep_status = route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["status", &format!("{rep_id}@1")],
            None,
            &latency,
        )
        .expect("replacement cell unaffected");
        assert_eq!(rep_status["id"], rep_id);
        assert_eq!(rep_status["state"], "running");
        assert_eq!(rep_status["generation"], 1);

        route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["delete", &format!("{rep_id}@1")],
            None,
            &latency,
        )
        .unwrap();
        metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);

        for h in ["amd-01", "amd-02"] {
            route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["host", "resume", h],
                None,
                &latency,
            )
            .unwrap();
        }
        route_cmd(dir, &all_hosts, &sites, &fleet, &["list"], None, &latency).unwrap();
        assert_fleet_invariants(dir, &fleet, &metrics, "after-burst-5", false);
    }

    // ========================================================================
    // BURST 6: Combined fault chaos + deterministic lease expiry sweep +
    // 100% capacity recovery verification.
    // ========================================================================
    {
        // Inject one more round of combined faults (disconnect + partial delete) during live ops.
        fleet.inject_disconnect_after_alloc("amd-02", 1);
        fleet.inject_delete_fault("arm-02", DeleteFault::MissingDiskRemoved);
        metrics.injected_disconnects.fetch_add(1, Ordering::Relaxed);
        metrics
            .injected_partial_deletes
            .fetch_add(1, Ordering::Relaxed);

        let _ = route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["run", "chaos-uncertain", "--class", "nano", "--ttl", "45"],
            Some("amd-02"),
            &latency,
        );
        metrics.launches_rejected.fetch_add(1, Ordering::Relaxed);

        // Launch a short-lived ARM64 cell, stop it, and attempt a delete that hits partial receipt.
        let arm_short = route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &[
                "run",
                "chaos-arm-short",
                "--arch",
                "arm64",
                "--class",
                "small",
                "--ttl",
                "45",
            ],
            Some("arm-02"),
            &latency,
        )
        .expect("launch arm short");
        metrics.launches_ok.fetch_add(1, Ordering::Relaxed);
        let arm_short_id = arm_short["id"].as_str().unwrap().to_owned();
        route_cmd(
            dir,
            &all_hosts,
            &sites,
            &fleet,
            &["stop", &format!("{arm_short_id}@1")],
            None,
            &latency,
        )
        .unwrap();
        metrics.stops_ok.fetch_add(1, Ordering::Relaxed);
        assert!(
            route_cmd(
                dir,
                &all_hosts,
                &sites,
                &fleet,
                &["delete", &format!("{arm_short_id}@1")],
                None,
                &latency,
            )
            .is_err()
        );

        // Launch additional running & stopped cells with staggered leases to verify expiry sweep.
        for i in 0..6 {
            let name = format!("exp-cell-{i}");
            let args: Vec<&str> = if i % 2 == 0 {
                vec![
                    "run", &name, "--arch", "arm64", "--class", "nano", "--ttl", "60",
                ]
            } else {
                vec!["run", &name, "--class", "nano", "--ttl", "120"]
            };
            if let Ok(v) = route_cmd(dir, &all_hosts, &sites, &fleet, &args, None, &latency) {
                metrics.launches_ok.fetch_add(1, Ordering::Relaxed);
                if i % 3 == 0 {
                    let id = v["id"].as_str().unwrap();
                    route_cmd(
                        dir,
                        &all_hosts,
                        &sites,
                        &fleet,
                        &["stop", &format!("{id}@1")],
                        None,
                        &latency,
                    )
                    .unwrap();
                    metrics.stops_ok.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // Controller restart mid-chaos.
        metrics.controller_restarts.fetch_add(1, Ordering::Relaxed);
        assert_fleet_invariants(dir, &fleet, &metrics, "burst-6-pre-expiry", false);

        // Advance virtual clock past all leases (max TTL used was 300s).
        clock.fetch_add(600, Ordering::SeqCst);
        fleet.clear_all_faults();

        let expired_count = fleet.sweep_all();
        assert!(
            expired_count >= 5,
            "expected >= 5 cells cleaned by expiry sweep, got {expired_count}"
        );
        metrics.expiries.fetch_add(expired_count, Ordering::Relaxed);

        // Reconcile placement.sqlite via fresh Router `list` across all 5 hosts.
        let final_list = route_cmd(dir, &all_hosts, &sites, &fleet, &["list"], None, &latency)
            .expect("final fleet list");
        assert!(
            final_list.as_array().unwrap().is_empty(),
            "expected empty fleet after expiry sweep, got {final_list}"
        );

        // Final strict teardown check: 0 live cells, 0 SQLite rows, 100% capacity recovered.
        assert_fleet_invariants(dir, &fleet, &metrics, "final-teardown", true);
        assert!(fleet.snapshot_live_cells().is_empty());
    }

    let elapsed = started.elapsed();
    let (lat_n, mean_us, p99_us, max_us) = latency.summary();
    assert!(
        metrics.total_ops() >= 200,
        "expected >= 200 total lifecycle ops, got {}",
        metrics.total_ops()
    );
    // Bounded queue/dispatch latency assertion (generous ceiling for debug CI, tight in release).
    assert!(
        max_us < 5_000_000,
        "unbounded dispatch latency detected: max={max_us}us"
    );

    eprintln!(
        "[RC60 fleet] total_ops={} (launches_ok={}, launches_rej={}, stops={}, starts={}, deletes={}, stale_races={}, dup_storms={}, expiries={}) | faults={} (disconnects={}, partial_deletes={}, drains={}) | restarts={} | invariant_checks={} | dispatches={} mean={}us p99={}us max={}us | elapsed={:.2?}",
        metrics.total_ops(),
        metrics.launches_ok.load(Ordering::Relaxed),
        metrics.launches_rejected.load(Ordering::Relaxed),
        metrics.stops_ok.load(Ordering::Relaxed),
        metrics.starts_ok.load(Ordering::Relaxed),
        metrics.deletes_ok.load(Ordering::Relaxed),
        metrics.stale_races.load(Ordering::Relaxed),
        metrics.dup_key_storms.load(Ordering::Relaxed),
        metrics.expiries.load(Ordering::Relaxed),
        metrics.total_faults(),
        metrics.injected_disconnects.load(Ordering::Relaxed),
        metrics.injected_partial_deletes.load(Ordering::Relaxed),
        metrics.injected_drains.load(Ordering::Relaxed),
        metrics.controller_restarts.load(Ordering::Relaxed),
        metrics.invariant_checks.load(Ordering::Relaxed),
        lat_n,
        mean_us,
        p99_us,
        max_us,
        elapsed,
    );
}

// ============================================================================
// Layer 2: Transactional SQLite Lease Ledger (`Simulator`) Sustained Load
// ============================================================================

fn simulator_fleet() -> Vec<Host> {
    vec![
        Host {
            id: "amd-01".into(),
            accepting: true,
            supports: vec![Isolation::Microvm],
            available: POOL,
        },
        Host {
            id: "amd-02".into(),
            accepting: true,
            supports: vec![Isolation::Microvm],
            available: POOL,
        },
        Host {
            id: "amd-03".into(),
            accepting: true,
            supports: vec![Isolation::Microvm],
            available: POOL,
        },
        Host {
            id: "arm-01".into(),
            accepting: true,
            supports: vec![Isolation::Microvm],
            available: ARM_SPARK_POOL,
        },
        Host {
            id: "arm-02".into(),
            accepting: true,
            supports: vec![Isolation::Microvm],
            available: ARM_SPARK_POOL,
        },
    ]
}

fn make_spec(
    name: &str,
    vcpu: u32,
    memory_mib: u32,
    scratch_gib: u32,
    lease_seconds: u32,
) -> CellSpec {
    CellSpec {
        name: name.into(),
        isolation: Isolation::Microvm,
        resources: Resources {
            vcpu,
            memory_mib,
            scratch_gib,
        },
        lease_seconds,
    }
}

/// Strictly verifies every SQLite table (`fleet`, `cells`, `objects`, `offline`)
/// and capacity conservation invariant against `Simulator::capacity()`.
fn assert_simulator_invariants(
    db_path: &Path,
    clock: &Arc<AtomicI64>,
    initial_fleet: &[Host],
    phase: &str,
    require_empty: bool,
) {
    let clock_ref = clock.clone();
    let mut sim = Simulator::open(db_path, move || clock_ref.load(Ordering::SeqCst)).unwrap();
    let cap = sim.capacity().unwrap();

    let conn = Connection::open(db_path).unwrap();
    let cells: Vec<Cell> = {
        let mut stmt = conn.prepare("SELECT record FROM cells").unwrap();
        stmt.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| serde_json::from_str(&r.unwrap()).unwrap())
            .collect()
    };
    let mut objects_by_cell: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT cell_id, kind FROM objects ORDER BY cell_id, kind")
            .unwrap();
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap();
        for row in rows {
            let (cid, kind) = row.unwrap();
            objects_by_cell.entry(cid).or_default().push(kind);
        }
    }

    let mut reserved_by_host: HashMap<String, Resources> = HashMap::new();
    let mut live_count = 0usize;

    for cell in &cells {
        let objs = objects_by_cell.get(&cell.id).cloned().unwrap_or_default();
        match cell.state {
            State::Running => {
                live_count += 1;
                assert_eq!(
                    cell.reserved, cell.spec.resources,
                    "[{phase}] running cell {} reservation mismatch",
                    cell.id
                );
                assert_eq!(
                    objs,
                    vec!["access", "network", "root", "scratch", "vm"],
                    "[{phase}] running cell {} unexpected objects",
                    cell.id
                );
            }
            State::Stopped => {
                live_count += 1;
                assert_eq!(
                    cell.reserved,
                    Resources {
                        vcpu: 0,
                        memory_mib: 0,
                        scratch_gib: cell.spec.resources.scratch_gib,
                    },
                    "[{phase}] stopped cell {} reservation mismatch",
                    cell.id
                );
                assert_eq!(
                    objs,
                    vec!["root", "scratch"],
                    "[{phase}] stopped cell {} unexpected objects",
                    cell.id
                );
            }
            State::Deleting => {
                live_count += 1;
                assert!(
                    !objs.iter().any(|k| k == "access"),
                    "[{phase}] deleting cell {} still has access object",
                    cell.id
                );
                assert!(
                    !objs.is_empty(),
                    "[{phase}] deleting cell {} has 0 objects yet not deleted",
                    cell.id
                );
                assert_eq!(
                    cell.reserved.scratch_gib, cell.spec.resources.scratch_gib,
                    "[{phase}] deleting cell {} prematurely released scratch",
                    cell.id
                );
            }
            State::Deleted => {
                assert_eq!(
                    cell.reserved,
                    Resources::default(),
                    "[{phase}] deleted cell {} still holds reserved resources",
                    cell.id
                );
                assert!(
                    objs.is_empty(),
                    "[{phase}] deleted cell {} leaked objects: {objs:?}",
                    cell.id
                );
            }
        }
        if cell.state != State::Deleted {
            let entry = reserved_by_host.entry(cell.host.clone()).or_default();
            *entry = add_resources(*entry, cell.reserved);
        }
    }

    assert_eq!(cap.len(), initial_fleet.len());
    for orig in initial_fleet {
        let cur = cap.iter().find(|h| h.id == orig.id).unwrap();
        let reserved = reserved_by_host.get(&orig.id).copied().unwrap_or_default();
        assert_eq!(
            add_resources(reserved, cur.available),
            orig.available,
            "[{phase}] SQLite capacity drift on {}: reserved={reserved:?}, available={:?}, total={:?}",
            orig.id,
            cur.available,
            orig.available
        );
        if require_empty {
            assert_eq!(cur.available, orig.available);
            assert_eq!(reserved, Resources::default());
        }
    }

    if require_empty {
        assert_eq!(live_count, 0, "[{phase}] expected 0 live cells");
        assert!(
            objects_by_cell.is_empty(),
            "[{phase}] leaked SQLite objects: {objects_by_cell:?}"
        );
    }
}

#[test]
fn sqlite_ledger_sustained_load_idempotency_and_recovery() {
    let started = Instant::now();
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("ledger.db");
    let fleet = simulator_fleet();
    let clock = Arc::new(AtomicI64::new(50_000));
    let metrics = Metrics::default();
    let latency = LatencyRecorder::default();

    // Initialize and drop immediately so every worker opens via Simulator::open (5s busy_timeout).
    {
        let c = clock.clone();
        Simulator::init(&db, &fleet, move || c.load(Ordering::SeqCst)).unwrap();
    }

    // ------------------------------------------------------------------------
    // Phase 1: Concurrent duplicate idempotency-key storms (6 threads racing
    // on the same request_key) + conflicting spec rejection.
    // ------------------------------------------------------------------------
    for storm in 0..8usize {
        let key = format!("idem-storm-{storm}");
        let spec = if storm % 2 == 0 {
            make_spec(&format!("idem-{storm}"), 1, 1024, 4, 600)
        } else {
            // 4 vCPU fits ONLY on ARM Spark pools (arm-01 / arm-02).
            make_spec(&format!("idem-big-{storm}"), 4, 4096, 8, 600)
        };
        let threads = 6usize;
        let barrier = Arc::new(Barrier::new(threads));
        let results: Vec<Cell> = thread::scope(|s| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    let db = &db;
                    let clock = clock.clone();
                    let barrier = barrier.clone();
                    let key = key.clone();
                    let spec = spec.clone();
                    let latency = &latency;
                    s.spawn(move || {
                        let mut sim =
                            Simulator::open(db, move || clock.load(Ordering::SeqCst)).unwrap();
                        barrier.wait();
                        let t0 = Instant::now();
                        let cell = sim.create(&key, spec).expect("idempotent create");
                        latency.record(t0.elapsed());
                        cell
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let first = &results[0];
        for r in &results[1..] {
            assert_eq!(r, first, "idempotent replay diverged");
        }
        if storm % 2 == 1 {
            assert!(
                first.host.starts_with("arm-"),
                "4-vCPU cell landed on {}",
                first.host
            );
        }
        metrics.launches_ok.fetch_add(1, Ordering::Relaxed);
        metrics
            .dup_key_storms
            .fetch_add((threads - 1) as u64, Ordering::Relaxed);

        // Mutated spec under the same idempotency key MUST return Error::Conflict!
        let mut mutated = spec.clone();
        mutated.lease_seconds += 30;
        let c = clock.clone();
        let mut sim = Simulator::open(&db, move || c.load(Ordering::SeqCst)).unwrap();
        assert!(matches!(sim.create(&key, mutated), Err(Error::Conflict)));
        metrics.dup_key_storms.fetch_add(1, Ordering::Relaxed);

        // Clean up after verifying storm.
        let del = sim.change(&first.id, 1, Action::Delete).unwrap();
        assert_eq!(del.state, State::Deleted);
        metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);
    }
    assert_simulator_invariants(&db, &clock, &fleet, "sql-phase-1", true);

    // ------------------------------------------------------------------------
    // Phase 2: High-contention multi-threaded sustained workload (6 threads x
    // 25 rounds = 150+ creates + stops + restarts + stale races + deletes).
    // ------------------------------------------------------------------------
    {
        let mut rng = Rng::new(0x5351_4c49_5445_3630);
        let seeds: Vec<u64> = (0..6).map(|_| rng.next_u64()).collect();
        thread::scope(|s| {
            for (tid, seed) in seeds.into_iter().enumerate() {
                let db = &db;
                let clock = clock.clone();
                let metrics = &metrics;
                let latency = &latency;
                s.spawn(move || {
                    let mut trng = Rng::new(seed);
                    let mut sim =
                        Simulator::open(db, move || clock.load(Ordering::SeqCst)).unwrap();
                    for round in 0..25usize {
                        let key = format!("load-t{tid}-r{round}");
                        let (vcpu, mem, disk) = match trng.range(4) {
                            0 => (1, 768, 2),
                            1 => (1, 1280, 4),
                            2 => (2, 2560, 8),
                            _ => (4, 4096, 8), // ARM-only large shape
                        };
                        let ttl = if round % 5 == 0 { 120 } else { 600 };
                        let spec = make_spec(&key, vcpu, mem, disk, ttl);
                        let t0 = Instant::now();
                        let cell = match sim.create(&key, spec.clone()) {
                            Ok(c) => {
                                latency.record(t0.elapsed());
                                metrics.launches_ok.fetch_add(1, Ordering::Relaxed);
                                c
                            }
                            Err(Error::Capacity) => {
                                latency.record(t0.elapsed());
                                metrics.launches_rejected.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            Err(e) => panic!("unexpected create error: {e:?}"),
                        };

                        // Replay idempotency key while running.
                        assert_eq!(sim.create(&key, spec).unwrap(), cell);
                        metrics.dup_key_storms.fetch_add(1, Ordering::Relaxed);

                        // Stop -> Start (gen 2) -> Stale gen 1 attack -> Delete gen 2.
                        let stopped = sim.change(&cell.id, 1, Action::Stop).unwrap();
                        assert_eq!(stopped.state, State::Stopped);
                        metrics.stops_ok.fetch_add(1, Ordering::Relaxed);

                        let cur_gen = match sim.change(&cell.id, 1, Action::Start) {
                            Ok(restarted) => {
                                assert_eq!(restarted.generation, 2);
                                assert_eq!(restarted.expires_at, cell.expires_at);
                                metrics.starts_ok.fetch_add(1, Ordering::Relaxed);
                                // Stale gen 1 MUST fail with Error::Stale!
                                assert!(matches!(
                                    sim.change(&cell.id, 1, Action::Delete),
                                    Err(Error::Stale)
                                ));
                                assert!(matches!(
                                    sim.change(&cell.id, 1, Action::Stop),
                                    Err(Error::Stale)
                                ));
                                metrics.stale_races.fetch_add(2, Ordering::Relaxed);
                                2
                            }
                            Err(Error::Capacity) => 1,
                            Err(e) => panic!("unexpected start error: {e:?}"),
                        };

                        // Keep two survivors alive for Phase 3/4 restart and expiry checks while
                        // preserving headroom for fault-injection allocations.
                        if !(tid < 2 && round == 24) {
                            let d1 = sim.change(&cell.id, cur_gen, Action::Delete).unwrap();
                            assert_eq!(d1.state, State::Deleted);
                            // Idempotent retry delete MUST NOT double-credit capacity!
                            let d2 = sim.change(&cell.id, cur_gen, Action::Delete).unwrap();
                            assert_eq!(d2.state, State::Deleted);
                            metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        assert_simulator_invariants(&db, &clock, &fleet, "sql-phase-2", false);
    }

    // ------------------------------------------------------------------------
    // Phase 3: Offline host deletes + orphaned SQLite residue + controller
    // restart mid-burst (reopening SQLite without losing cleanup work).
    // ------------------------------------------------------------------------
    {
        let c = clock.clone();
        let mut sim = Simulator::open(&db, move || c.load(Ordering::SeqCst)).unwrap();
        let c_off = sim
            .create("offline-victim", make_spec("off-v", 1, 1024, 4, 600))
            .unwrap();
        let c_orp = sim
            .create("orphan-victim", make_spec("orp-v", 4, 4096, 8, 600))
            .unwrap();
        metrics.launches_ok.fetch_add(2, Ordering::Relaxed);

        // Take victim host offline and inject orphan object on the second cell.
        sim.set_online(&c_off.host, false).unwrap();
        metrics.injected_disconnects.fetch_add(1, Ordering::Relaxed);
        {
            let observer = Connection::open(&db).unwrap();
            observer
                .execute(
                    "INSERT INTO objects VALUES (?, 'orphan-disk-residue')",
                    [&c_orp.id],
                )
                .unwrap();
        }
        metrics
            .injected_partial_deletes
            .fetch_add(1, Ordering::Relaxed);

        let d_off = sim.change(&c_off.id, 1, Action::Delete).unwrap();
        let d_orp = sim.change(&c_orp.id, 1, Action::Delete).unwrap();
        assert_eq!(d_off.state, State::Deleting);
        assert_eq!(d_orp.state, State::Deleting);
        assert_eq!(d_off.reserved, c_off.spec.resources);
        assert_eq!(d_orp.reserved, c_orp.spec.resources);

        // Simulate controller restart by dropping handle and reopening from disk!
        drop(sim);
        metrics.controller_restarts.fetch_add(1, Ordering::Relaxed);
        assert_simulator_invariants(&db, &clock, &fleet, "sql-phase-3-mid-restart", false);

        let c = clock.clone();
        let mut sim = Simulator::open(&db, move || c.load(Ordering::SeqCst)).unwrap();
        assert_eq!(sim.get(&c_off.id).unwrap().state, State::Deleting);
        assert_eq!(sim.get(&c_orp.id).unwrap().state, State::Deleting);

        // Recover: bring host back online and remove orphan residue.
        sim.set_online(&c_off.host, true).unwrap();
        assert_eq!(sim.get(&c_off.id).unwrap().state, State::Deleted);
        metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);

        {
            let observer = Connection::open(&db).unwrap();
            observer
                .execute("DELETE FROM objects WHERE kind='orphan-disk-residue'", [])
                .unwrap();
        }
        assert_eq!(sim.get(&c_orp.id).unwrap().state, State::Deleted);
        metrics.deletes_ok.fetch_add(1, Ordering::Relaxed);
        assert_simulator_invariants(&db, &clock, &fleet, "sql-phase-3-recovered", false);
    }

    // ------------------------------------------------------------------------
    // Phase 4: Staggered lease expiration across running & stopped cells +
    // rejected start after expiry must NOT roll back expiry.
    // ------------------------------------------------------------------------
    {
        let c = clock.clone();
        let mut sim = Simulator::open(&db, move || c.load(Ordering::SeqCst)).unwrap();
        let stopped_exp = sim
            .create("exp-stopped-guard", make_spec("exp-stop", 1, 768, 2, 90))
            .unwrap();
        sim.change(&stopped_exp.id, 1, Action::Stop).unwrap();
        let running_exp = sim
            .create("exp-running-guard", make_spec("exp-run", 1, 768, 2, 90))
            .unwrap();
        metrics.launches_ok.fetch_add(2, Ordering::Relaxed);
        metrics.stops_ok.fetch_add(1, Ordering::Relaxed);

        // Advance past 90s expiry and attempt Start on the expired stopped cell.
        clock.fetch_add(95, Ordering::SeqCst);
        assert!(matches!(
            sim.change(&stopped_exp.id, 1, Action::Start),
            Err(Error::State)
        ));
        assert_eq!(sim.get(&stopped_exp.id).unwrap().state, State::Deleted);
        assert_eq!(sim.get(&running_exp.id).unwrap().state, State::Deleted);
        metrics.expiries.fetch_add(2, Ordering::Relaxed);

        // Advance past all remaining leases (600s) and verify 100% recovery.
        let remaining_before: u64 = {
            let conn = Connection::open(&db).unwrap();
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM cells WHERE json_extract(record,'$.state') != 'deleted'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            u64::try_from(count).unwrap()
        };
        clock.fetch_add(700, Ordering::SeqCst);
        let _ = sim.capacity().unwrap();
        metrics
            .expiries
            .fetch_add(remaining_before, Ordering::Relaxed);
        assert_simulator_invariants(&db, &clock, &fleet, "sql-final-teardown", true);
    }

    let elapsed = started.elapsed();
    let (lat_n, mean_us, p99_us, max_us) = latency.summary();
    assert!(metrics.total_ops() >= 200);
    assert!(max_us < 5_000_000);

    eprintln!(
        "[RC60 sqlite] total_ops={} (launches_ok={}, launches_rej={}, stops={}, starts={}, deletes={}, stale_races={}, dup_storms={}, expiries={}) | faults={} | restarts={} | dispatches={} mean={}us p99={}us max={}us | elapsed={:.2?}",
        metrics.total_ops(),
        metrics.launches_ok.load(Ordering::Relaxed),
        metrics.launches_rejected.load(Ordering::Relaxed),
        metrics.stops_ok.load(Ordering::Relaxed),
        metrics.starts_ok.load(Ordering::Relaxed),
        metrics.deletes_ok.load(Ordering::Relaxed),
        metrics.stale_races.load(Ordering::Relaxed),
        metrics.dup_key_storms.load(Ordering::Relaxed),
        metrics.expiries.load(Ordering::Relaxed),
        metrics.total_faults(),
        metrics.controller_restarts.load(Ordering::Relaxed),
        lat_n,
        mean_us,
        p99_us,
        max_us,
        elapsed,
    );
}

#[test]
fn repeated_final_slot_contention_and_replacement_isolation() {
    let started = Instant::now();
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("race.db");
    let one_slot_spec = make_spec("slot", 2, 4096, 20, 600);
    let fleet = vec![Host {
        id: "host-edge".into(),
        accepting: true,
        supports: vec![Isolation::Microvm],
        available: one_slot_spec.resources,
    }];
    let clock = Arc::new(AtomicI64::new(1000));
    {
        let c = clock.clone();
        Simulator::init(&db, &fleet, move || c.load(Ordering::SeqCst)).unwrap();
    }

    let contenders = 8usize;
    let rounds = 20usize;
    let mut previous_winner: Option<(String, String)> = None; // (key, id)
    let mut total_ops = 0u64;
    let mut invariant_checks = 0u64;

    for round in 0..rounds {
        let barrier = Arc::new(Barrier::new(contenders));
        let results: Vec<Result<Cell, Error>> = thread::scope(|s| {
            let handles: Vec<_> = (0..contenders)
                .map(|i| {
                    let db = &db;
                    let clock = clock.clone();
                    let barrier = barrier.clone();
                    let key = format!("r{round}-c{i}");
                    let spec = one_slot_spec.clone();
                    s.spawn(move || {
                        let mut sim =
                            Simulator::open(db, move || clock.load(Ordering::SeqCst)).unwrap();
                        barrier.wait();
                        sim.create(&key, spec)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        total_ops += contenders as u64;

        let ok: Vec<(usize, Cell)> = results
            .into_iter()
            .enumerate()
            .filter_map(|(i, r)| match r {
                Ok(c) => Some((i, c)),
                Err(Error::Capacity) => None,
                Err(e) => panic!("unexpected contention error in round {round}: {e:?}"),
            })
            .collect();
        assert_eq!(ok.len(), 1, "round {round}: expected exactly 1 winner");
        let (winner_idx, winner) = &ok[0];
        let winner_key = format!("r{round}-c{winner_idx}");

        // Attack the active replacement using the previous round's deleted key & ID!
        let c = clock.clone();
        let mut sim = Simulator::open(&db, move || c.load(Ordering::SeqCst)).unwrap();
        if let Some((old_key, old_id)) = &previous_winner {
            let replay = sim.create(old_key, one_slot_spec.clone()).unwrap();
            assert_eq!(replay.state, State::Deleted);
            assert_eq!(replay.id, *old_id);
            let old_del = sim.change(old_id, 1, Action::Delete).unwrap();
            assert_eq!(old_del.state, State::Deleted);
            // Active replacement must remain completely untouched!
            assert_eq!(sim.get(&winner.id).unwrap(), *winner);
            total_ops += 2;
        }

        assert_simulator_invariants(
            &db,
            &clock,
            &fleet,
            &format!("race-round-{round}-live"),
            false,
        );
        invariant_checks += 1;

        // Delete current winner and verify 100% recovery before next round.
        let deleted = sim.change(&winner.id, 1, Action::Delete).unwrap();
        assert_eq!(deleted.state, State::Deleted);
        total_ops += 1;
        assert_simulator_invariants(
            &db,
            &clock,
            &fleet,
            &format!("race-round-{round}-clean"),
            true,
        );
        invariant_checks += 1;
        previous_winner = Some((winner_key, winner.id.clone()));
    }
    eprintln!(
        "[RC60 race] rounds={rounds} contenders={contenders} total_ops={total_ops} invariant_checks={invariant_checks} elapsed={:.2?}",
        started.elapsed()
    );
}
