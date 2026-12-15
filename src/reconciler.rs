//! Background long-running service reconciler loop & crash/reboot recovery (RC83).
//!
//! Drives `cp_services` desired state against live `Hub` worker inventory using
//! `cells_core::long_services::{plan_reconcile, next_backoff_seconds}`, bounded
//! TCP/HTTP health probes, exponential crash-loop backoff tracking, and
//! reboot recovery (`AwaitHostRecovery -> Start`).
//!
//! Control-plane metadata only: never stores or exposes secrets or guest payloads.

use super::*;
use cells_core::long_services::{
    LongRunningService, ReconcileAction, ServiceHealth, next_backoff_seconds, plan_reconcile,
    valid_path_prefix,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{IpAddr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpStream;

pub(crate) const DEFAULT_RECONCILE_INTERVAL_SECS: u64 = 10;
pub(crate) const MIN_RECONCILE_INTERVAL_SECS: u64 = 2;
pub(crate) const MAX_RECONCILE_INTERVAL_SECS: u64 = 300;
pub(crate) const MAX_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const MAX_PROBE_RESPONSE_BYTES: usize = 4096;
pub(crate) const MAX_RECENT_DECISIONS: usize = 64;

/// Parse and clamp the reconcile loop interval into `2..=300` seconds.
pub(crate) fn parse_interval_secs(raw: Option<&str>) -> Duration {
    let secs = raw
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(DEFAULT_RECONCILE_INTERVAL_SECS, |v| {
            v.clamp(MIN_RECONCILE_INTERVAL_SECS, MAX_RECONCILE_INTERVAL_SECS)
        });
    Duration::from_secs(secs)
}

pub(crate) fn interval_from_env() -> Duration {
    let raw = env::var("CELLS_RECONCILE_INTERVAL_SECS").ok();
    parse_interval_secs(raw.as_deref())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_secs().max(1))
}

/// Snapshot of live worker connectivity, running cells, and host probe endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct InventorySnapshot {
    /// Connected worker host aliases currently present in `Hub::sessions`.
    pub(crate) online_hosts: BTreeSet<String>,
    /// Subset of `online_hosts` whose active cell list was freshly sampled on this tick.
    pub(crate) sampled_hosts: BTreeSet<String>,
    /// Running Cell IDs observed per host (`host -> {cell_id}`).
    pub(crate) running_cells: BTreeMap<String, BTreeSet<String>>,
    /// Resolved host mesh IP for direct TCP/HTTP health probes.
    pub(crate) host_probe_ips: BTreeMap<String, IpAddr>,
}

impl InventorySnapshot {
    /// Determine whether a service's assigned host is currently online.
    /// Services without an assigned host can still start if any worker host is online.
    pub(crate) fn host_online_for(&self, service: &LongRunningService) -> bool {
        match service.host.as_deref() {
            Some(host) => self.online_hosts.contains(host),
            None => !self.online_hosts.is_empty(),
        }
    }

    /// Determine whether a service's current Cell is observed running on its host.
    /// If the host is online but could not be sampled this tick (e.g. busy worker),
    /// conservatively preserves running status for already-active cells to prevent
    /// false crash-loop restarts.
    pub(crate) fn observed_running_for(&self, service: &LongRunningService) -> bool {
        let Some(cell_id) = service.current_cell_id.as_deref() else {
            return false;
        };
        let Some(host) = service.host.as_deref() else {
            return false;
        };
        if !self.online_hosts.contains(host) {
            return false;
        }
        if self.sampled_hosts.contains(host) {
            return self
                .running_cells
                .get(host)
                .is_some_and(|cells| cells.contains(cell_id));
        }
        matches!(
            service.health,
            ServiceHealth::Healthy | ServiceHealth::Starting | ServiceHealth::Unhealthy
        )
    }
}

/// Concrete target planned for a bounded TCP or HTTP/1.1 GET health probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProbeTarget {
    Tcp {
        addr: SocketAddr,
        timeout: Duration,
    },
    HttpGet {
        addr: SocketAddr,
        path: String,
        timeout: Duration,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProbeOutcome {
    Healthy,
    Unhealthy,
}

/// Pure probe-planning function: returns a bounded probe target only when a
/// service is desired running, its host is online, its Cell is running, it has
/// a valid `HealthProbe`, and its host has a resolved probe IP.
pub(crate) fn plan_health_probe(
    service: &LongRunningService,
    inventory: &InventorySnapshot,
    host_online: bool,
    observed_running: bool,
) -> Option<ProbeTarget> {
    if !service.desired_running || !host_online || !observed_running {
        return None;
    }
    let probe = service.health_probe.as_ref()?;
    if !probe.valid() {
        return None;
    }
    let host = service.host.as_deref()?;
    let &ip = inventory.host_probe_ips.get(host)?;
    let timeout = Duration::from_secs(u64::from(probe.timeout_seconds))
        .clamp(Duration::from_secs(1), MAX_PROBE_TIMEOUT);
    let addr = SocketAddr::new(ip, probe.port);

    match probe.protocol.as_str() {
        "tcp" if probe.path.is_none() => Some(ProbeTarget::Tcp { addr, timeout }),
        "http" => {
            let path = probe.path.as_deref()?;
            if !valid_path_prefix(path) {
                return None;
            }
            Some(ProbeTarget::HttpGet {
                addr,
                path: path.to_owned(),
                timeout,
            })
        }
        _ => None,
    }
}

/// Pure HTTP/1.1 status-line parser for health probes.
/// Rejects malformed status lines, non-HTTP responses, and never follows redirects.
pub(crate) fn parse_http_probe_status(response: &[u8]) -> Option<u16> {
    let line_end = response.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&response[..line_end]).ok()?;
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))?;
    if rest.len() < 3 {
        return None;
    }
    let code_bytes = &rest.as_bytes()[..3];
    if !code_bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if rest.len() > 3 && !matches!(rest.as_bytes()[3], b' ' | b'\t') {
        return None;
    }
    rest[..3].parse::<u16>().ok()
}

/// Format a safe HTTP/1.1 `Host` header value for a `SocketAddr`.
fn format_host_header(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

async fn write_all_stream(stream: &TcpStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        stream.writable().await?;
        match stream.try_write(data) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "probe write zero")),
            Ok(n) => data = &data[n..],
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

async fn read_bounded_probe_head(stream: &TcpStream, limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(limit.min(512));
    let mut chunk = [0u8; 512];
    while out.len() < limit {
        stream.readable().await?;
        let remaining = limit - out.len();
        let take = remaining.min(chunk.len());
        match stream.try_read(&mut chunk[..take]) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if out.windows(2).any(|w| w == b"\r\n") {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(out)
}

/// Execute a bounded TCP connect or HTTP/1.1 GET probe with short timeout (<= 3s),
/// strict path validation, zero redirect following, and bounded response read (<= 4 KiB).
pub(crate) async fn execute_probe(target: &ProbeTarget) -> ProbeOutcome {
    match target {
        ProbeTarget::Tcp { addr, timeout } => {
            let bounded = (*timeout).min(MAX_PROBE_TIMEOUT);
            match tokio::time::timeout(bounded, TcpStream::connect(*addr)).await {
                Ok(Ok(_)) => ProbeOutcome::Healthy,
                _ => ProbeOutcome::Unhealthy,
            }
        }
        ProbeTarget::HttpGet {
            addr,
            path,
            timeout,
        } => {
            if !valid_path_prefix(path) {
                return ProbeOutcome::Unhealthy;
            }
            let bounded = (*timeout).min(MAX_PROBE_TIMEOUT);
            let run = async {
                let stream = TcpStream::connect(*addr).await?;
                let host = format_host_header(*addr);
                let request = format!(
                    "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: cells-reconciler/1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                );
                write_all_stream(&stream, request.as_bytes()).await?;
                let head = read_bounded_probe_head(&stream, MAX_PROBE_RESPONSE_BYTES).await?;
                Ok::<Vec<u8>, io::Error>(head)
            };
            match tokio::time::timeout(bounded, run).await {
                Ok(Ok(bytes)) => match parse_http_probe_status(&bytes) {
                    // Strictly 2xx only; 3xx redirects are never followed and count as unhealthy.
                    Some(code) if (200..=299).contains(&code) => ProbeOutcome::Healthy,
                    _ => ProbeOutcome::Unhealthy,
                },
                _ => ProbeOutcome::Unhealthy,
            }
        }
    }
}

/// Per-service in-memory tracking across reconcile ticks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ServiceTracker {
    pub(crate) consecutive_probe_failures: u8,
    pub(crate) next_retry_at: Option<u64>,
    pub(crate) awaiting_host_recovery: bool,
}

/// Pending health/placement update to persist via `Writer::record_service_health`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HealthUpdate {
    pub(crate) service_id: String,
    pub(crate) health: ServiceHealth,
    pub(crate) restart_count: u32,
    pub(crate) backoff_seconds: u32,
    pub(crate) current_cell_id: Option<String>,
    pub(crate) host: Option<String>,
}

/// Deterministic outcome of evaluating one service on a single reconcile tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReconcileOutcome {
    pub(crate) action: ReconcileAction,
    pub(crate) resulting_health: ServiceHealth,
    pub(crate) restart_count: u32,
    pub(crate) backoff_seconds: u32,
    pub(crate) probe_healthy: Option<bool>,
    pub(crate) backoff_deferred: bool,
    pub(crate) update: Option<HealthUpdate>,
}

/// Pure reconciliation decision & state transition engine.
/// Calls `cells_core::long_services::plan_reconcile`, enforces probe failure thresholds,
/// exponential crash-loop backoff windows, and host reboot recovery (`AwaitHostRecovery -> Start`).
pub(crate) fn evaluate_service(
    service: &LongRunningService,
    host_online: bool,
    observed_running: bool,
    probe_outcome: Option<ProbeOutcome>,
    now: u64,
    tracker: &mut ServiceTracker,
) -> ReconcileOutcome {
    let probe_healthy = if service.desired_running && host_online && observed_running {
        match probe_outcome {
            Some(ProbeOutcome::Healthy) => {
                tracker.consecutive_probe_failures = 0;
                Some(true)
            }
            Some(ProbeOutcome::Unhealthy) => {
                tracker.consecutive_probe_failures =
                    tracker.consecutive_probe_failures.saturating_add(1);
                let threshold = service
                    .health_probe
                    .as_ref()
                    .map_or(1, |p| p.failure_threshold.max(1));
                if tracker.consecutive_probe_failures >= threshold {
                    Some(false)
                } else {
                    None
                }
            }
            None => None,
        }
    } else {
        None
    };

    let mut action = plan_reconcile(service, host_online, observed_running, probe_healthy);

    // Host reboot recovery: if a host was previously offline and the service entered
    // AwaitHostRecovery with auto_recover_on_reboot=true, promote directly to Start
    // once the host reconnects so a clean reboot is not penalized as a crash loop.
    if tracker.awaiting_host_recovery
        && host_online
        && !observed_running
        && service.desired_running
        && service.auto_recover_on_reboot
    {
        action = ReconcileAction::Start;
        tracker.awaiting_host_recovery = false;
        tracker.next_retry_at = None;
        tracker.consecutive_probe_failures = 0;
    }

    match action {
        ReconcileAction::Noop => {
            if !service.desired_running
                && !observed_running
                && service.health != ServiceHealth::Stopped
            {
                tracker.awaiting_host_recovery = false;
                tracker.next_retry_at = None;
                tracker.consecutive_probe_failures = 0;
                return ReconcileOutcome {
                    action,
                    resulting_health: ServiceHealth::Stopped,
                    restart_count: service.restart_count,
                    backoff_seconds: 0,
                    probe_healthy,
                    backoff_deferred: false,
                    update: Some(HealthUpdate {
                        service_id: service.id.clone(),
                        health: ServiceHealth::Stopped,
                        restart_count: service.restart_count,
                        backoff_seconds: 0,
                        current_cell_id: None,
                        host: service.host.clone(),
                    }),
                };
            }
            ReconcileOutcome {
                action,
                resulting_health: service.health,
                restart_count: service.restart_count,
                backoff_seconds: service.backoff_seconds,
                probe_healthy,
                backoff_deferred: false,
                update: None,
            }
        }
        ReconcileAction::Stop => {
            tracker.awaiting_host_recovery = false;
            tracker.next_retry_at = None;
            tracker.consecutive_probe_failures = 0;
            ReconcileOutcome {
                action,
                resulting_health: ServiceHealth::Stopped,
                restart_count: service.restart_count,
                backoff_seconds: 0,
                probe_healthy,
                backoff_deferred: false,
                update: Some(HealthUpdate {
                    service_id: service.id.clone(),
                    health: ServiceHealth::Stopped,
                    restart_count: service.restart_count,
                    backoff_seconds: 0,
                    current_cell_id: None,
                    host: service.host.clone(),
                }),
            }
        }
        ReconcileAction::AwaitHostRecovery => {
            tracker.awaiting_host_recovery = true;
            tracker.next_retry_at = None;
            tracker.consecutive_probe_failures = 0;
            let needs_persist = service.health != ServiceHealth::Starting
                || service.current_cell_id.is_some()
                || service.backoff_seconds != 0;
            ReconcileOutcome {
                action,
                resulting_health: ServiceHealth::Starting,
                restart_count: service.restart_count,
                backoff_seconds: 0,
                probe_healthy,
                backoff_deferred: false,
                update: needs_persist.then(|| HealthUpdate {
                    service_id: service.id.clone(),
                    health: ServiceHealth::Starting,
                    restart_count: service.restart_count,
                    backoff_seconds: 0,
                    current_cell_id: None,
                    host: service.host.clone(),
                }),
            }
        }
        ReconcileAction::Start => {
            tracker.awaiting_host_recovery = false;
            tracker.next_retry_at = None;
            tracker.consecutive_probe_failures = 0;
            ReconcileOutcome {
                action,
                resulting_health: ServiceHealth::Starting,
                restart_count: service.restart_count,
                backoff_seconds: 0,
                probe_healthy,
                backoff_deferred: false,
                update: Some(HealthUpdate {
                    service_id: service.id.clone(),
                    health: ServiceHealth::Starting,
                    restart_count: service.restart_count,
                    backoff_seconds: 0,
                    current_cell_id: service.current_cell_id.clone(),
                    host: service.host.clone(),
                }),
            }
        }
        ReconcileAction::MarkHealthy => {
            tracker.awaiting_host_recovery = false;
            tracker.next_retry_at = None;
            tracker.consecutive_probe_failures = 0;
            ReconcileOutcome {
                action,
                resulting_health: ServiceHealth::Healthy,
                restart_count: service.restart_count,
                backoff_seconds: 0,
                probe_healthy,
                backoff_deferred: false,
                update: Some(HealthUpdate {
                    service_id: service.id.clone(),
                    health: ServiceHealth::Healthy,
                    restart_count: service.restart_count,
                    backoff_seconds: 0,
                    current_cell_id: service.current_cell_id.clone(),
                    host: service.host.clone(),
                }),
            }
        }
        ReconcileAction::MarkUnhealthy => ReconcileOutcome {
            action,
            resulting_health: ServiceHealth::Unhealthy,
            restart_count: service.restart_count,
            backoff_seconds: service.backoff_seconds,
            probe_healthy,
            backoff_deferred: false,
            update: Some(HealthUpdate {
                service_id: service.id.clone(),
                health: ServiceHealth::Unhealthy,
                restart_count: service.restart_count,
                backoff_seconds: service.backoff_seconds,
                current_cell_id: service.current_cell_id.clone(),
                host: service.host.clone(),
            }),
        },
        ReconcileAction::MarkCrashLoop => {
            let backoff = next_backoff_seconds(service.restart_count);
            tracker.next_retry_at = Some(now.saturating_add(u64::from(backoff)));
            tracker.consecutive_probe_failures = 0;
            ReconcileOutcome {
                action,
                resulting_health: ServiceHealth::CrashLoopBackoff,
                restart_count: service.restart_count,
                backoff_seconds: backoff,
                probe_healthy,
                backoff_deferred: false,
                update: Some(HealthUpdate {
                    service_id: service.id.clone(),
                    health: ServiceHealth::CrashLoopBackoff,
                    restart_count: service.restart_count,
                    backoff_seconds: backoff,
                    current_cell_id: service.current_cell_id.clone(),
                    host: service.host.clone(),
                }),
            }
        }
        ReconcileAction::Restart { backoff_seconds } => {
            if tracker.next_retry_at.is_some_and(|retry_at| now < retry_at) {
                return ReconcileOutcome {
                    action,
                    resulting_health: service.health,
                    restart_count: service.restart_count,
                    backoff_seconds: service.backoff_seconds.max(backoff_seconds),
                    probe_healthy,
                    backoff_deferred: true,
                    update: None,
                };
            }
            let next_restarts = service.restart_count.saturating_add(1);
            let next_backoff = next_backoff_seconds(service.restart_count);
            tracker.next_retry_at = Some(now.saturating_add(u64::from(next_backoff)));
            tracker.consecutive_probe_failures = 0;
            let next_health = if service.health == ServiceHealth::CrashLoopBackoff {
                ServiceHealth::CrashLoopBackoff
            } else {
                ServiceHealth::Starting
            };
            ReconcileOutcome {
                action,
                resulting_health: next_health,
                restart_count: next_restarts,
                backoff_seconds: next_backoff,
                probe_healthy,
                backoff_deferred: false,
                update: Some(HealthUpdate {
                    service_id: service.id.clone(),
                    health: next_health,
                    restart_count: next_restarts,
                    backoff_seconds: next_backoff,
                    current_cell_id: None,
                    host: service.host.clone(),
                }),
            }
        }
    }
}

/// Control-plane-only summary of one reconcile decision (no secrets or guest payloads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ReconcileDecisionRecord {
    pub(crate) service_id: String,
    pub(crate) host: Option<String>,
    pub(crate) action: ReconcileAction,
    pub(crate) resulting_health: ServiceHealth,
    pub(crate) restart_count: u32,
    pub(crate) backoff_seconds: u32,
    pub(crate) probe_healthy: Option<bool>,
    pub(crate) backoff_deferred: bool,
    pub(crate) persisted: bool,
    pub(crate) recorded_at: u64,
}

/// Snapshot returned by `GET /v1/admin/services/reconciler-status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ReconcilerStatus {
    pub(crate) interval_seconds: u64,
    pub(crate) last_tick_at: Option<u64>,
    pub(crate) ticks_completed: u64,
    pub(crate) services_checked: usize,
    pub(crate) healthy: usize,
    pub(crate) unhealthy: usize,
    pub(crate) crash_loop: usize,
    pub(crate) starting: usize,
    pub(crate) stopped: usize,
    pub(crate) recent_decisions: Vec<ReconcileDecisionRecord>,
}

impl Default for ReconcilerStatus {
    fn default() -> Self {
        Self {
            interval_seconds: DEFAULT_RECONCILE_INTERVAL_SECS,
            last_tick_at: None,
            ticks_completed: 0,
            services_checked: 0,
            healthy: 0,
            unhealthy: 0,
            crash_loop: 0,
            starting: 0,
            stopped: 0,
            recent_decisions: Vec::new(),
        }
    }
}

struct ReconcilerInner {
    interval_seconds: u64,
    last_tick_at: Option<u64>,
    ticks_completed: u64,
    services_checked: usize,
    healthy: usize,
    unhealthy: usize,
    crash_loop: usize,
    starting: usize,
    stopped: usize,
    trackers: BTreeMap<String, ServiceTracker>,
    recent_decisions: VecDeque<ReconcileDecisionRecord>,
}

impl Default for ReconcilerInner {
    fn default() -> Self {
        Self {
            interval_seconds: DEFAULT_RECONCILE_INTERVAL_SECS,
            last_tick_at: None,
            ticks_completed: 0,
            services_checked: 0,
            healthy: 0,
            unhealthy: 0,
            crash_loop: 0,
            starting: 0,
            stopped: 0,
            trackers: BTreeMap::new(),
            recent_decisions: VecDeque::new(),
        }
    }
}

/// Shared, thread-safe reconciler runtime state attached to `Hub`.
#[derive(Clone, Default)]
pub(crate) struct ReconcilerState {
    inner: Arc<Mutex<ReconcilerInner>>,
}

impl ReconcilerState {
    pub(crate) fn set_interval(&self, interval: Duration) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.interval_seconds = interval.as_secs();
        }
    }

    pub(crate) fn status_snapshot(&self) -> ReconcilerStatus {
        let Ok(guard) = self.inner.lock() else {
            return ReconcilerStatus::default();
        };
        ReconcilerStatus {
            interval_seconds: guard.interval_seconds,
            last_tick_at: guard.last_tick_at,
            ticks_completed: guard.ticks_completed,
            services_checked: guard.services_checked,
            healthy: guard.healthy,
            unhealthy: guard.unhealthy,
            crash_loop: guard.crash_loop,
            starting: guard.starting,
            stopped: guard.stopped,
            recent_decisions: guard.recent_decisions.iter().cloned().collect(),
        }
    }

    fn tracker_for(&self, service_id: &str) -> ServiceTracker {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.trackers.get(service_id).cloned())
            .unwrap_or_default()
    }

    fn apply_tick_summary(
        &self,
        now: u64,
        active_ids: &BTreeSet<String>,
        updated_trackers: BTreeMap<String, ServiceTracker>,
        counts: TickHealthCounts,
        decisions: Vec<ReconcileDecisionRecord>,
    ) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        guard.last_tick_at = Some(now);
        guard.ticks_completed = guard.ticks_completed.saturating_add(1);
        guard.services_checked = counts.total;
        guard.healthy = counts.healthy;
        guard.unhealthy = counts.unhealthy;
        guard.crash_loop = counts.crash_loop;
        guard.starting = counts.starting;
        guard.stopped = counts.stopped;
        guard.trackers.retain(|id, _| active_ids.contains(id));
        for (id, tracker) in updated_trackers {
            guard.trackers.insert(id, tracker);
        }
        for decision in decisions {
            if guard.recent_decisions.len() >= MAX_RECENT_DECISIONS {
                guard.recent_decisions.pop_front();
            }
            guard.recent_decisions.push_back(decision);
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct TickHealthCounts {
    total: usize,
    healthy: usize,
    unhealthy: usize,
    crash_loop: usize,
    starting: usize,
    stopped: usize,
}

impl TickHealthCounts {
    fn record(&mut self, health: ServiceHealth) {
        self.total += 1;
        match health {
            ServiceHealth::Healthy => self.healthy += 1,
            ServiceHealth::Unhealthy => self.unhealthy += 1,
            ServiceHealth::CrashLoopBackoff => self.crash_loop += 1,
            ServiceHealth::Starting => self.starting += 1,
            ServiceHealth::Stopped => self.stopped += 1,
        }
    }
}

/// Extract running Cell IDs from a worker `list` JSON response.
pub(crate) fn parse_running_cells(list_reply: &Value) -> BTreeSet<String> {
    let mut running = BTreeSet::new();
    let Some(items) = list_reply.as_array() else {
        return running;
    };
    for item in items.iter().take(1024) {
        if item.get("state").and_then(Value::as_str) == Some("running")
            && let Some(id) = item.get("id").and_then(Value::as_str)
            && cells_core::long_services::cell_id(id)
        {
            running.insert(id.to_owned());
        }
    }
    running
}

fn snapshot_hub_inventory(hub: &Hub) -> InventorySnapshot {
    let mut snapshot = InventorySnapshot::default();
    let connected: Vec<(String, bool)> = hub
        .sessions
        .lock()
        .map(|sessions| {
            sessions
                .iter()
                .map(|(host, session)| (host.clone(), session.waiting))
                .collect()
        })
        .unwrap_or_default();

    for (host, is_idle) in connected {
        snapshot.online_hosts.insert(host.clone());
        if is_idle && let Ok(reply) = hub.dispatch(&host, &["list"], true) {
            let cells = parse_running_cells(&reply);
            snapshot.sampled_hosts.insert(host.clone());
            snapshot.running_cells.insert(host, cells);
        }
    }

    #[cfg(feature = "net-plane")]
    if let Some(writer) = hub.writer.as_ref()
        && let Ok(peers) = writer.list_wg_peers()
    {
        for peer in peers {
            if peer.status != cells_core::net_plane::WgPeerStatus::Offline
                && let Ok(ip) = peer.mesh_ip.parse::<IpAddr>()
            {
                snapshot.host_probe_ips.insert(peer.host, ip);
            }
        }
    }

    snapshot
}

fn dispatch_service_action(hub: &Hub, service: &LongRunningService, outcome: &ReconcileOutcome) {
    if outcome.backoff_deferred {
        return;
    }
    let Some(host) = service.host.as_deref() else {
        return;
    };
    let Some(cell_id) = service.current_cell_id.as_deref() else {
        return;
    };
    match outcome.action {
        ReconcileAction::Stop => {
            let _ = hub.dispatch(host, &["stop", cell_id], true);
        }
        ReconcileAction::Start => {
            let _ = hub.dispatch(host, &["start", cell_id], true);
        }
        ReconcileAction::Restart { .. } => {
            let _ = hub.dispatch(host, &["stop", cell_id], true);
            let _ = hub.dispatch(host, &["start", cell_id], true);
        }
        _ => {}
    }
}

/// Run a single async reconciliation pass across all `cp_services`.
pub(crate) async fn reconcile_once(hub: Arc<Hub>) {
    let load_hub = hub.clone();
    let Ok(Ok((services, inventory))) = tokio::task::spawn_blocking(move || {
        let Some(writer) = load_hub.writer.as_ref() else {
            return Err(());
        };
        let services = writer.list_services(None).map_err(|_| ())?;
        let inventory = snapshot_hub_inventory(&load_hub);
        Ok((services, inventory))
    })
    .await
    else {
        return;
    };

    let now = unix_now();
    let mut active_ids = BTreeSet::new();
    let mut updated_trackers = BTreeMap::new();
    let mut counts = TickHealthCounts::default();
    let mut decisions = Vec::new();

    for service in services {
        active_ids.insert(service.id.clone());
        let host_online = inventory.host_online_for(&service);
        let observed_running = inventory.observed_running_for(&service);
        let probe_outcome = if let Some(target) =
            plan_health_probe(&service, &inventory, host_online, observed_running)
        {
            Some(execute_probe(&target).await)
        } else {
            None
        };

        let mut tracker = hub.reconciler.tracker_for(&service.id);
        let outcome = evaluate_service(
            &service,
            host_online,
            observed_running,
            probe_outcome,
            now,
            &mut tracker,
        );
        updated_trackers.insert(service.id.clone(), tracker);
        counts.record(outcome.resulting_health);

        let mut persisted = false;
        if let Some(update) = outcome.update.clone() {
            let persist_hub = hub.clone();
            let svc_clone = service.clone();
            let outcome_clone = outcome.clone();
            persisted = tokio::task::spawn_blocking(move || {
                dispatch_service_action(&persist_hub, &svc_clone, &outcome_clone);
                persist_hub
                    .writer
                    .as_ref()
                    .and_then(|writer| {
                        writer
                            .record_service_health(
                                &update.service_id,
                                update.health,
                                update.restart_count,
                                update.backoff_seconds,
                                update.current_cell_id.as_deref(),
                                update.host.as_deref(),
                            )
                            .ok()
                    })
                    .is_some()
            })
            .await
            .unwrap_or(false);
        }

        if outcome.action != ReconcileAction::Noop || persisted {
            decisions.push(ReconcileDecisionRecord {
                service_id: service.id,
                host: service.host,
                action: outcome.action,
                resulting_health: outcome.resulting_health,
                restart_count: outcome.restart_count,
                backoff_seconds: outcome.backoff_seconds,
                probe_healthy: outcome.probe_healthy,
                backoff_deferred: outcome.backoff_deferred,
                persisted,
                recorded_at: now,
            });
        }
    }

    hub.reconciler
        .apply_tick_summary(now, &active_ids, updated_trackers, counts, decisions);

    // Refresh the live ingress gateway routing table after each reconciliation tick.
    let gw_hub = hub.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = gateway::ingress::refresh_from_hub(&gw_hub);
    })
    .await;
}

/// Spawn the background async reconciler loop if a PostgreSQL writer is active.
pub(crate) fn spawn(hub: Arc<Hub>) -> io::Result<()> {
    let interval = interval_from_env();
    hub.reconciler.set_interval(interval);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    let weak = Arc::downgrade(&hub);
    thread::Builder::new()
        .name("service-reconciler".into())
        .spawn(move || {
            runtime.block_on(async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticker.tick().await;
                    let Some(hub) = weak.upgrade() else {
                        break;
                    };
                    reconcile_once(hub).await;
                }
            });
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_core::long_services::{CRASH_LOOP_THRESHOLD, HealthProbe, RestartPolicy};
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    fn cell(ch: char) -> String {
        format!("c-{}", ch.to_string().repeat(32))
    }

    fn sample_service() -> LongRunningService {
        LongRunningService {
            id: "svc-api-01".into(),
            name: "api".into(),
            project_id: "proj-core".into(),
            owner: "alice".into(),
            team_id: Some("platform".into()),
            runtime: "microvm".into(),
            image_id: "ubuntu:24.04".into(),
            vcpu: 2,
            memory_mib: 2048,
            disk_gib: 16,
            restart_policy: RestartPolicy::Always,
            desired_running: true,
            auto_recover_on_reboot: true,
            health_probe: Some(HealthProbe {
                protocol: "http".into(),
                port: 8080,
                path: Some("/healthz".into()),
                interval_seconds: 15,
                timeout_seconds: 5,
                failure_threshold: 2,
            }),
            shared_mounts: vec![],
            egress_gateway_cell: None,
            current_cell_id: Some(cell('a')),
            host: Some("worker-01".into()),
            health: ServiceHealth::Healthy,
            restart_count: 0,
            backoff_seconds: 0,
            updated_at: 1_700_000_000,
        }
    }

    #[test]
    fn interval_parsing_enforces_defaults_and_bounds() {
        assert_eq!(parse_interval_secs(None), Duration::from_secs(10));
        assert_eq!(
            parse_interval_secs(Some("invalid")),
            Duration::from_secs(10)
        );
        assert_eq!(parse_interval_secs(Some("0")), Duration::from_secs(2));
        assert_eq!(parse_interval_secs(Some("1")), Duration::from_secs(2));
        assert_eq!(parse_interval_secs(Some("2")), Duration::from_secs(2));
        assert_eq!(parse_interval_secs(Some("45")), Duration::from_secs(45));
        assert_eq!(parse_interval_secs(Some("300")), Duration::from_secs(300));
        assert_eq!(parse_interval_secs(Some("9999")), Duration::from_secs(300));
    }

    #[test]
    fn probe_planning_validates_state_protocol_timeout_and_paths() {
        let mut svc = sample_service();
        let mut inv = InventorySnapshot::default();
        inv.online_hosts.insert("worker-01".into());
        inv.sampled_hosts.insert("worker-01".into());
        inv.running_cells
            .insert("worker-01".into(), BTreeSet::from([cell('a')]));
        inv.host_probe_ips
            .insert("worker-01".into(), IpAddr::V4(Ipv4Addr::new(10, 77, 0, 10)));

        // HTTP probe timeout is clamped to MAX_PROBE_TIMEOUT (3s).
        let planned = plan_health_probe(&svc, &inv, true, true).unwrap();
        assert_eq!(
            planned,
            ProbeTarget::HttpGet {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 10)), 8080),
                path: "/healthz".into(),
                timeout: Duration::from_secs(3),
            }
        );

        // Stopped or offline services never get probed.
        assert!(plan_health_probe(&svc, &inv, false, false).is_none());
        assert!(plan_health_probe(&svc, &inv, true, false).is_none());
        svc.desired_running = false;
        assert!(plan_health_probe(&svc, &inv, true, true).is_none());
        svc.desired_running = true;

        // Invalid probe path rejected fail-closed.
        svc.health_probe.as_mut().unwrap().path = Some("/../secret".into());
        assert!(plan_health_probe(&svc, &inv, true, true).is_none());

        // TCP probe planned cleanly with timeout <= 3s.
        svc.health_probe = Some(HealthProbe {
            protocol: "tcp".into(),
            port: 5432,
            path: None,
            interval_seconds: 10,
            timeout_seconds: 2,
            failure_threshold: 3,
        });
        assert_eq!(
            plan_health_probe(&svc, &inv, true, true),
            Some(ProbeTarget::Tcp {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 10)), 5432),
                timeout: Duration::from_secs(2),
            })
        );
    }

    #[test]
    fn http_probe_status_parser_strictly_handles_codes_and_malformed_lines() {
        assert_eq!(
            parse_http_probe_status(b"HTTP/1.1 200 OK\r\n\r\n"),
            Some(200)
        );
        assert_eq!(
            parse_http_probe_status(b"HTTP/1.0 204 No Content\r\n"),
            Some(204)
        );
        assert_eq!(
            parse_http_probe_status(b"HTTP/1.1 302 Found\r\nLocation: /other\r\n\r\n"),
            Some(302)
        );
        assert_eq!(parse_http_probe_status(b"HTTP/2 200\r\n"), None);
        assert_eq!(parse_http_probe_status(b"HTTP/1.1 200OK\r\n"), None);
        assert_eq!(parse_http_probe_status(b"GARBAGE"), None);
    }

    #[test]
    fn host_reboot_recovery_transitions_await_host_recovery_to_start() {
        let mut svc = sample_service();
        svc.auto_recover_on_reboot = true;
        svc.restart_count = 2;
        let mut tracker = ServiceTracker::default();

        // Tick 1: host goes offline -> AwaitHostRecovery.
        let t1 = evaluate_service(&svc, false, false, None, 1000, &mut tracker);
        assert_eq!(t1.action, ReconcileAction::AwaitHostRecovery);
        assert_eq!(t1.resulting_health, ServiceHealth::Starting);
        assert!(tracker.awaiting_host_recovery);
        let update = t1.update.expect("persist AwaitHostRecovery state");
        svc.health = update.health;
        svc.current_cell_id = update.current_cell_id;
        svc.backoff_seconds = update.backoff_seconds;

        // Tick 2: host reconnects after reboot -> promoted directly to Start without crash penalty.
        let t2 = evaluate_service(&svc, true, false, None, 1015, &mut tracker);
        assert_eq!(t2.action, ReconcileAction::Start);
        assert_eq!(t2.resulting_health, ServiceHealth::Starting);
        assert_eq!(t2.restart_count, 2);
        assert_eq!(t2.backoff_seconds, 0);
        assert!(!tracker.awaiting_host_recovery);
    }

    #[test]
    fn exponential_crash_loop_backoff_and_failure_threshold() {
        let mut svc = sample_service();
        svc.health_probe.as_mut().unwrap().failure_threshold = 2;
        let mut tracker = ServiceTracker::default();

        // First probe failure below failure_threshold (1 < 2) -> Noop.
        let f1 = evaluate_service(
            &svc,
            true,
            true,
            Some(ProbeOutcome::Unhealthy),
            1000,
            &mut tracker,
        );
        assert_eq!(f1.action, ReconcileAction::Noop);
        assert_eq!(tracker.consecutive_probe_failures, 1);

        // Second consecutive failure hits threshold -> MarkUnhealthy.
        let f2 = evaluate_service(
            &svc,
            true,
            true,
            Some(ProbeOutcome::Unhealthy),
            1010,
            &mut tracker,
        );
        assert_eq!(f2.action, ReconcileAction::MarkUnhealthy);
        assert_eq!(f2.resulting_health, ServiceHealth::Unhealthy);
        svc.health = ServiceHealth::Unhealthy;

        // Next failure while Unhealthy -> Restart with 5s backoff (restart_count 0 -> 1).
        let r1 = evaluate_service(
            &svc,
            true,
            true,
            Some(ProbeOutcome::Unhealthy),
            1020,
            &mut tracker,
        );
        assert_eq!(r1.action, ReconcileAction::Restart { backoff_seconds: 5 });
        assert!(!r1.backoff_deferred);
        assert_eq!(r1.restart_count, 1);
        assert_eq!(r1.backoff_seconds, 5);
        svc.restart_count = r1.restart_count;
        svc.backoff_seconds = r1.backoff_seconds;
        svc.current_cell_id = None;

        // Tick at 1022 (inside 5s backoff window ending at 1025) -> deferred!
        let deferred = evaluate_service(&svc, true, false, None, 1022, &mut tracker);
        assert!(deferred.backoff_deferred);
        assert!(deferred.update.is_none());

        // Tick at 1026 (after backoff) -> Restart with 10s backoff (restart_count 1 -> 2).
        let r2 = evaluate_service(&svc, true, false, None, 1026, &mut tracker);
        assert_eq!(
            r2.action,
            ReconcileAction::Restart {
                backoff_seconds: 10
            }
        );
        assert!(!r2.backoff_deferred);
        assert_eq!(r2.restart_count, 2);
        assert_eq!(r2.backoff_seconds, 10);

        // Reaching CRASH_LOOP_THRESHOLD transitions to CrashLoopBackoff with 160s backoff.
        svc.restart_count = CRASH_LOOP_THRESHOLD;
        svc.health = ServiceHealth::Starting;
        tracker.next_retry_at = None;
        let cl = evaluate_service(&svc, true, false, None, 2000, &mut tracker);
        assert_eq!(cl.action, ReconcileAction::MarkCrashLoop);
        assert_eq!(cl.resulting_health, ServiceHealth::CrashLoopBackoff);
        assert_eq!(cl.backoff_seconds, 160);
    }

    #[tokio::test]
    async fn tcp_and_http_probes_verify_2xx_reject_redirects_and_bound_reads() {
        // 1. Live loopback TCP + HTTP 200 probe.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Accept 1: TCP connect probe (just accept and drop).
            let _ = listener.accept().await.unwrap();
            // Accept 2: HTTP 200 OK.
            let (stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = stream.readable().await;
            let _ = stream.try_read(&mut buf);
            write_all_stream(
                &stream,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await
            .unwrap();
            // Accept 3: HTTP 302 redirect -> MUST be treated as Unhealthy (zero redirect following).
            let (stream, _) = listener.accept().await.unwrap();
            let _ = stream.readable().await;
            let _ = stream.try_read(&mut buf);
            write_all_stream(
                &stream,
                b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/ok\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
            // Accept 4: Oversized garbage without CRLF -> bounded read <= 4 KiB -> Unhealthy.
            let (stream, _) = listener.accept().await.unwrap();
            let _ = stream.readable().await;
            let _ = stream.try_read(&mut buf);
            let big = vec![b'X'; 8192];
            let _ = write_all_stream(&stream, &big).await;
        });

        assert_eq!(
            execute_probe(&ProbeTarget::Tcp {
                addr,
                timeout: Duration::from_secs(2),
            })
            .await,
            ProbeOutcome::Healthy
        );

        assert_eq!(
            execute_probe(&ProbeTarget::HttpGet {
                addr,
                path: "/healthz".into(),
                timeout: Duration::from_secs(2),
            })
            .await,
            ProbeOutcome::Healthy
        );

        assert_eq!(
            execute_probe(&ProbeTarget::HttpGet {
                addr,
                path: "/healthz".into(),
                timeout: Duration::from_secs(2),
            })
            .await,
            ProbeOutcome::Unhealthy
        );

        assert_eq!(
            execute_probe(&ProbeTarget::HttpGet {
                addr,
                path: "/healthz".into(),
                timeout: Duration::from_secs(2),
            })
            .await,
            ProbeOutcome::Unhealthy
        );

        server.await.unwrap();
    }

    #[test]
    fn reconciler_state_tracks_counts_prunes_trackers_and_bounds_recent_decisions() {
        let state = ReconcilerState::default();
        state.set_interval(Duration::from_secs(15));

        let mut active = BTreeSet::from(["svc-1".to_owned(), "svc-2".to_owned()]);
        let mut trackers = BTreeMap::new();
        trackers.insert(
            "svc-1".into(),
            ServiceTracker {
                consecutive_probe_failures: 1,
                next_retry_at: None,
                awaiting_host_recovery: false,
            },
        );
        trackers.insert(
            "svc-stale".into(),
            ServiceTracker {
                consecutive_probe_failures: 3,
                next_retry_at: Some(9999),
                awaiting_host_recovery: true,
            },
        );

        let mut counts = TickHealthCounts::default();
        counts.record(ServiceHealth::Healthy);
        counts.record(ServiceHealth::Unhealthy);
        counts.record(ServiceHealth::CrashLoopBackoff);

        let decisions: Vec<ReconcileDecisionRecord> = (0..(MAX_RECENT_DECISIONS + 10))
            .map(|i| ReconcileDecisionRecord {
                service_id: format!("svc-{i}"),
                host: Some("worker-01".into()),
                action: ReconcileAction::MarkHealthy,
                resulting_health: ServiceHealth::Healthy,
                restart_count: 0,
                backoff_seconds: 0,
                probe_healthy: Some(true),
                backoff_deferred: false,
                persisted: true,
                recorded_at: 1_700_000_000 + i as u64,
            })
            .collect();

        state.apply_tick_summary(1_700_000_500, &active, trackers, counts, decisions);
        let snap = state.status_snapshot();
        assert_eq!(snap.interval_seconds, 15);
        assert_eq!(snap.last_tick_at, Some(1_700_000_500));
        assert_eq!(snap.ticks_completed, 1);
        assert_eq!(snap.services_checked, 3);
        assert_eq!(snap.healthy, 1);
        assert_eq!(snap.unhealthy, 1);
        assert_eq!(snap.crash_loop, 1);
        assert_eq!(snap.recent_decisions.len(), MAX_RECENT_DECISIONS);
        assert_eq!(snap.recent_decisions[0].service_id, "svc-10");
        assert_eq!(state.tracker_for("svc-1").consecutive_probe_failures, 1);

        // Deleted services have their trackers pruned on the next tick.
        active.remove("svc-1");
        state.apply_tick_summary(
            1_700_000_515,
            &active,
            BTreeMap::new(),
            TickHealthCounts::default(),
            vec![],
        );
        assert_eq!(state.tracker_for("svc-1"), ServiceTracker::default());
        assert_eq!(state.tracker_for("svc-stale"), ServiceTracker::default());
    }

    #[test]
    fn inventory_snapshot_and_cell_list_parser_preserve_unsampled_hosts() {
        let cid_a = cell('a');
        let cid_b = cell('b');
        let reply = json!([
            {"id": cid_a, "state": "running"},
            {"id": cid_b, "state": "stopped"},
            {"id": "not-a-cell", "state": "running"}
        ]);
        let parsed = parse_running_cells(&reply);
        assert_eq!(parsed, BTreeSet::from([cid_a.clone()]));

        let mut svc = sample_service();
        svc.current_cell_id = Some(cid_a.clone());
        svc.host = Some("worker-01".into());
        svc.health = ServiceHealth::Healthy;

        // Online but unsampled host (busy worker) conservatively preserves running state.
        let mut inv = InventorySnapshot::default();
        inv.online_hosts.insert("worker-01".into());
        assert!(inv.host_online_for(&svc));
        assert!(inv.observed_running_for(&svc));

        // Once sampled with empty cell list, observed_running becomes false.
        inv.sampled_hosts.insert("worker-01".into());
        assert!(!inv.observed_running_for(&svc));

        // When cell is present in sampled running_cells, observed_running is true.
        inv.running_cells
            .insert("worker-01".into(), BTreeSet::from([cid_a]));
        assert!(inv.observed_running_for(&svc));
    }

    #[test]
    fn stop_and_non_reboot_offline_and_recovery_to_healthy_transitions() {
        let mut svc = sample_service();
        let mut tracker = ServiceTracker::default();

        // Desired stopped while running -> Stop & persist Stopped.
        svc.desired_running = false;
        let stop = evaluate_service(&svc, true, true, None, 1000, &mut tracker);
        assert_eq!(stop.action, ReconcileAction::Stop);
        assert_eq!(stop.resulting_health, ServiceHealth::Stopped);
        assert_eq!(stop.update.as_ref().unwrap().current_cell_id, None);

        // Host offline with auto_recover_on_reboot=false -> MarkUnhealthy.
        svc.desired_running = true;
        svc.auto_recover_on_reboot = false;
        svc.health = ServiceHealth::Healthy;
        let off = evaluate_service(&svc, false, false, None, 1010, &mut tracker);
        assert_eq!(off.action, ReconcileAction::MarkUnhealthy);
        assert_eq!(off.resulting_health, ServiceHealth::Unhealthy);
        assert!(!tracker.awaiting_host_recovery);

        // Unhealthy running cell passes probe -> MarkHealthy and resets backoff/failures.
        svc.health = ServiceHealth::Unhealthy;
        svc.backoff_seconds = 40;
        tracker.consecutive_probe_failures = 2;
        tracker.next_retry_at = Some(2000);
        let recovered = evaluate_service(
            &svc,
            true,
            true,
            Some(ProbeOutcome::Healthy),
            1020,
            &mut tracker,
        );
        assert_eq!(recovered.action, ReconcileAction::MarkHealthy);
        assert_eq!(recovered.resulting_health, ServiceHealth::Healthy);
        assert_eq!(recovered.backoff_seconds, 0);
        assert_eq!(tracker.consecutive_probe_failures, 0);
        assert_eq!(tracker.next_retry_at, None);
    }
}
