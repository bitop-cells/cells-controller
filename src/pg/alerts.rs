//! Durable operator alert state and audit log (RC59).
//! Deduplicates alerts by fingerprint and enforces the
//! firing -> acknowledged -> resolved lifecycle under PostgreSQL locks.
use super::{Writer, tasks::Error};
use cells_core::alerts::{
    Acknowledgement, Alert, AlertAuditEvent, AlertSnapshot, AlertState, Category, MAX,
    ResourceDimension, Severity, fingerprint_valid,
};
use postgres::{IsolationLevel, Row, Transaction};
use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, Error>;

/// Pure lifecycle decision for reconciling one incoming firing alert against
/// any existing durable alert row with the same fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReconcileAction {
    InsertFired,
    RefreshDedup {
        next_state: AlertState,
        clear_ack: bool,
        audit_transition: Option<&'static str>,
    },
    ReopenFired,
}

pub(crate) fn plan_reconcile(
    existing: Option<(AlertState, Severity)>,
    incoming_severity: Severity,
) -> ReconcileAction {
    match existing {
        None => ReconcileAction::InsertFired,
        Some((AlertState::Resolved, _)) => ReconcileAction::ReopenFired,
        Some((AlertState::Firing, prev_sev)) => ReconcileAction::RefreshDedup {
            next_state: AlertState::Firing,
            clear_ack: false,
            audit_transition: (incoming_severity > prev_sev).then_some("escalated"),
        },
        Some((AlertState::Acknowledged, prev_sev)) => {
            if incoming_severity > prev_sev {
                // Escalation from warning to critical must resurface for operators.
                ReconcileAction::RefreshDedup {
                    next_state: AlertState::Firing,
                    clear_ack: true,
                    audit_transition: Some("escalated"),
                }
            } else {
                ReconcileAction::RefreshDedup {
                    next_state: AlertState::Acknowledged,
                    clear_ack: false,
                    audit_transition: None,
                }
            }
        }
    }
}

fn timestamp(row: &Row, key: &str) -> Result<u64> {
    let raw: i64 = row.try_get(key)?;
    u64::try_from(raw)
        .ok()
        .filter(|&v| v <= MAX)
        .ok_or(Error::Unavailable)
}

fn optional_timestamp(row: &Row, key: &str) -> Result<Option<u64>> {
    match row.try_get::<_, Option<i64>>(key)? {
        None => Ok(None),
        Some(raw) => u64::try_from(raw)
            .ok()
            .filter(|&v| v <= MAX)
            .map(Some)
            .ok_or(Error::Unavailable),
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs())
}

fn decode_alert(row: &Row) -> Result<Alert> {
    let category = Category::parse(row.try_get("category")?).ok_or(Error::Unavailable)?;
    let severity = Severity::parse(row.try_get("severity")?).ok_or(Error::Unavailable)?;
    let state = AlertState::parse(row.try_get("state")?).ok_or(Error::Unavailable)?;
    let resource = match row.try_get::<_, Option<&str>>("resource")? {
        None => None,
        Some(raw) => Some(ResourceDimension::parse(raw).ok_or(Error::Unavailable)?),
    };
    let ack_request_id: Option<String> = row.try_get("ack_request_id")?;
    let acknowledgement = match ack_request_id {
        None => None,
        Some(request_id) => Some(Acknowledgement {
            request_id,
            actor: row
                .try_get::<_, Option<String>>("ack_actor")?
                .ok_or(Error::Unavailable)?,
            acknowledged_at: optional_timestamp(row, "ack_at")?.ok_or(Error::Unavailable)?,
            note: row
                .try_get::<_, Option<String>>("ack_note")?
                .ok_or(Error::Unavailable)?,
        }),
    };
    let alert = Alert {
        fingerprint: row.try_get("fingerprint")?,
        category,
        severity,
        state,
        host: row.try_get("host")?,
        cell_id: row.try_get("cell_id")?,
        resource,
        summary: row.try_get("summary")?,
        observed_value: timestamp(row, "observed_value")?,
        threshold_value: timestamp(row, "threshold_value")?,
        first_seen_at: timestamp(row, "first_seen_at")?,
        last_seen_at: timestamp(row, "last_seen_at")?,
        resolved_at: optional_timestamp(row, "resolved_at")?,
        acknowledgement,
    };
    if !alert.valid() {
        return Err(Error::Unavailable);
    }
    Ok(alert)
}

fn decode_event(row: &Row) -> Result<AlertAuditEvent> {
    let event = AlertAuditEvent {
        seq: timestamp(row, "seq")?,
        fingerprint: row.try_get("fingerprint")?,
        transition: row.try_get("transition")?,
        severity: Severity::parse(row.try_get("severity")?).ok_or(Error::Unavailable)?,
        state: AlertState::parse(row.try_get("state")?).ok_or(Error::Unavailable)?,
        actor: row.try_get("actor")?,
        request_id: row.try_get("request_id")?,
        note: row.try_get("note")?,
        recorded_at: timestamp(row, "recorded_at")?,
    };
    if !event.valid() {
        return Err(Error::Unavailable);
    }
    Ok(event)
}

const ALERT_COLUMNS: &str = "
    fingerprint, category, severity, state, host, cell_id, resource, summary,
    observed_value, threshold_value,
    floor(extract(epoch FROM first_seen_at))::bigint AS first_seen_at,
    floor(extract(epoch FROM last_seen_at))::bigint AS last_seen_at,
    floor(extract(epoch FROM resolved_at))::bigint AS resolved_at,
    ack_request_id, ack_actor,
    floor(extract(epoch FROM ack_at))::bigint AS ack_at,
    ack_note
";

fn read_snapshot(
    tx: &mut Transaction<'_>,
    include_resolved: bool,
    observed_at: u64,
) -> Result<AlertSnapshot> {
    let query = if include_resolved {
        format!(
            "SELECT {ALERT_COLUMNS} FROM operator_alerts
             ORDER BY CASE state WHEN 'firing' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,
                      CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                      fingerprint ASC
             LIMIT 200"
        )
    } else {
        format!(
            "SELECT {ALERT_COLUMNS} FROM operator_alerts
             WHERE state <> 'resolved'
             ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                      fingerprint ASC
             LIMIT 200"
        )
    };
    let mut alerts = Vec::new();
    for row in tx.query(&query, &[])? {
        alerts.push(decode_alert(&row)?);
    }
    let mut history = Vec::new();
    for row in tx.query(
        "SELECT seq, fingerprint, transition, severity, state, actor, request_id, note,
                floor(extract(epoch FROM recorded_at))::bigint AS recorded_at
         FROM operator_alert_events
         ORDER BY seq DESC LIMIT 50",
        &[],
    )? {
        history.push(decode_event(&row)?);
    }
    let snapshot = AlertSnapshot {
        observed_at,
        alerts,
        history,
    };
    if !snapshot.valid() {
        return Err(Error::Unavailable);
    }
    Ok(snapshot)
}

struct AuditRow<'a> {
    fingerprint: &'a str,
    transition: &'a str,
    severity: Severity,
    state: AlertState,
    actor: &'a str,
    request_id: Option<&'a str>,
    note: Option<&'a str>,
    recorded_at: u64,
}

fn append_event(tx: &mut Transaction<'_>, row: &AuditRow<'_>) -> Result<()> {
    let inserted = tx.execute(
        "INSERT INTO operator_alert_events
         (fingerprint, transition, severity, state, actor, request_id, note, recorded_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, to_timestamp($8::bigint))
         ON CONFLICT (request_id) DO NOTHING",
        &[
            &row.fingerprint,
            &row.transition,
            &row.severity.as_str(),
            &row.state.as_str(),
            &row.actor,
            &row.request_id,
            &row.note,
            &(row.recorded_at as i64),
        ],
    )?;
    if inserted != 1 {
        return Err(Error::Conflict);
    }
    Ok(())
}

impl Writer {
    /// Read active (or all) alerts and recent audit history from one consistent
    /// read-only primary snapshot.
    pub fn list_alerts(&self, include_resolved: bool) -> Result<AlertSnapshot> {
        let observed_at = now()?;
        self.1
            .snapshot(|tx| read_snapshot(tx, include_resolved, observed_at))
    }

    /// Reconcile a complete evaluation output against durable alert state.
    /// Deduplicates by fingerprint, escalates acknowledged warnings to critical,
    /// reopens resolved alerts that recur, and resolves active alerts that cleared.
    pub fn reconcile_alerts(&self, observed_at: u64, incoming: &[Alert]) -> Result<AlertSnapshot> {
        if !(1..=MAX).contains(&observed_at) {
            return Err(Error::Invalid);
        }
        let mut deduped: BTreeMap<&str, &Alert> = BTreeMap::new();
        for alert in incoming {
            if !alert.valid() || alert.state != AlertState::Firing {
                return Err(Error::Invalid);
            }
            match deduped.get(alert.fingerprint.as_str()) {
                None => {
                    deduped.insert(alert.fingerprint.as_str(), alert);
                }
                Some(prev) => {
                    if alert.severity > prev.severity
                        || (alert.severity == prev.severity
                            && alert.observed_value > prev.observed_value)
                    {
                        deduped.insert(alert.fingerprint.as_str(), alert);
                    }
                }
            }
        }

        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])?;

        let mut existing: BTreeMap<String, (AlertState, Severity)> = BTreeMap::new();
        for row in tx.query(
            "SELECT fingerprint, state, severity FROM operator_alerts",
            &[],
        )? {
            let fp: String = row.try_get("fingerprint")?;
            let state = AlertState::parse(row.try_get("state")?).ok_or(Error::Unavailable)?;
            let sev = Severity::parse(row.try_get("severity")?).ok_or(Error::Unavailable)?;
            existing.insert(fp, (state, sev));
        }

        for alert in deduped.values() {
            let action = plan_reconcile(existing.get(&alert.fingerprint).copied(), alert.severity);
            let res_str = alert.resource.map(ResourceDimension::as_str);
            match action {
                ReconcileAction::InsertFired => {
                    tx.execute(
                        "INSERT INTO operator_alerts (
                            fingerprint, category, severity, state, host, cell_id, resource,
                            summary, observed_value, threshold_value, first_seen_at, last_seen_at
                        ) VALUES (
                            $1, $2, $3, 'firing', $4, $5, $6, $7, $8, $9,
                            to_timestamp($10::bigint), to_timestamp($11::bigint)
                        )",
                        &[
                            &alert.fingerprint,
                            &alert.category.as_str(),
                            &alert.severity.as_str(),
                            &alert.host,
                            &alert.cell_id,
                            &res_str,
                            &alert.summary,
                            &(alert.observed_value as i64),
                            &(alert.threshold_value as i64),
                            &(alert.first_seen_at as i64),
                            &(observed_at.max(alert.first_seen_at) as i64),
                        ],
                    )?;
                    append_event(
                        &mut tx,
                        &AuditRow {
                            fingerprint: &alert.fingerprint,
                            transition: "fired",
                            severity: alert.severity,
                            state: AlertState::Firing,
                            actor: "controller",
                            request_id: None,
                            note: None,
                            recorded_at: observed_at,
                        },
                    )?;
                }
                ReconcileAction::ReopenFired => {
                    tx.execute(
                        "UPDATE operator_alerts
                         SET category=$2, severity=$3, state='firing', host=$4, cell_id=$5,
                             resource=$6, summary=$7, observed_value=$8, threshold_value=$9,
                             first_seen_at=to_timestamp($10::bigint),
                             last_seen_at=to_timestamp($11::bigint),
                             resolved_at=NULL,
                             ack_request_id=NULL, ack_actor=NULL, ack_at=NULL, ack_note=NULL
                         WHERE fingerprint=$1",
                        &[
                            &alert.fingerprint,
                            &alert.category.as_str(),
                            &alert.severity.as_str(),
                            &alert.host,
                            &alert.cell_id,
                            &res_str,
                            &alert.summary,
                            &(alert.observed_value as i64),
                            &(alert.threshold_value as i64),
                            &(observed_at as i64),
                            &(observed_at as i64),
                        ],
                    )?;
                    append_event(
                        &mut tx,
                        &AuditRow {
                            fingerprint: &alert.fingerprint,
                            transition: "reopened",
                            severity: alert.severity,
                            state: AlertState::Firing,
                            actor: "controller",
                            request_id: None,
                            note: None,
                            recorded_at: observed_at,
                        },
                    )?;
                }
                ReconcileAction::RefreshDedup {
                    next_state,
                    clear_ack,
                    audit_transition,
                } => {
                    if clear_ack {
                        tx.execute(
                            "UPDATE operator_alerts
                             SET severity=$2, state=$3, summary=$4, observed_value=$5,
                                 threshold_value=$6,
                                 last_seen_at=GREATEST(last_seen_at, to_timestamp($7::bigint)),
                                 ack_request_id=NULL, ack_actor=NULL, ack_at=NULL, ack_note=NULL
                             WHERE fingerprint=$1",
                            &[
                                &alert.fingerprint,
                                &alert.severity.as_str(),
                                &next_state.as_str(),
                                &alert.summary,
                                &(alert.observed_value as i64),
                                &(alert.threshold_value as i64),
                                &(observed_at as i64),
                            ],
                        )?;
                    } else {
                        tx.execute(
                            "UPDATE operator_alerts
                             SET severity=$2, state=$3, summary=$4, observed_value=$5,
                                 threshold_value=$6,
                                 last_seen_at=GREATEST(last_seen_at, to_timestamp($7::bigint))
                             WHERE fingerprint=$1",
                            &[
                                &alert.fingerprint,
                                &alert.severity.as_str(),
                                &next_state.as_str(),
                                &alert.summary,
                                &(alert.observed_value as i64),
                                &(alert.threshold_value as i64),
                                &(observed_at as i64),
                            ],
                        )?;
                    }
                    if let Some(transition) = audit_transition {
                        append_event(
                            &mut tx,
                            &AuditRow {
                                fingerprint: &alert.fingerprint,
                                transition,
                                severity: alert.severity,
                                state: next_state,
                                actor: "controller",
                                request_id: None,
                                note: None,
                                recorded_at: observed_at,
                            },
                        )?;
                    }
                }
            }
        }

        // Any previously active alert absent from the latest evaluation is now resolved.
        for (fp, (prev_state, prev_sev)) in existing {
            if prev_state == AlertState::Resolved || deduped.contains_key(fp.as_str()) {
                continue;
            }
            tx.execute(
                "UPDATE operator_alerts
                 SET state='resolved',
                     last_seen_at=GREATEST(last_seen_at, to_timestamp($2::bigint)),
                     resolved_at=GREATEST(first_seen_at, to_timestamp($2::bigint))
                 WHERE fingerprint=$1",
                &[&fp, &(observed_at as i64)],
            )?;
            append_event(
                &mut tx,
                &AuditRow {
                    fingerprint: &fp,
                    transition: "resolved",
                    severity: prev_sev,
                    state: AlertState::Resolved,
                    actor: "controller",
                    request_id: None,
                    note: None,
                    recorded_at: observed_at,
                },
            )?;
        }

        let snapshot = read_snapshot(&mut tx, false, observed_at)?;
        tx.commit()?;
        Ok(snapshot)
    }

    /// Acknowledge a currently firing alert with a unique idempotency key and
    /// operator audit note. Duplicate request IDs, unknown fingerprints, and
    /// already acknowledged or resolved alerts fail with Conflict.
    pub fn acknowledge_alert(&self, fingerprint: &str, ack: &Acknowledgement) -> Result<Alert> {
        if !fingerprint_valid(fingerprint) || !ack.valid() {
            return Err(Error::Invalid);
        }
        let mut db = self.0.try_lock().map_err(|_| Error::ServiceBusy)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock(438496305003)", &[])?;

        if tx
            .query_opt(
                "SELECT 1 FROM operator_alert_events WHERE request_id=$1",
                &[&ack.request_id],
            )?
            .is_some()
        {
            return Err(Error::Conflict);
        }

        let Some(row) = tx.query_opt(
            &format!(
                "UPDATE operator_alerts
                 SET state='acknowledged',
                     ack_request_id=$2,
                     ack_actor=$3,
                     ack_at=to_timestamp($4::bigint),
                     ack_note=$5
                 WHERE fingerprint=$1 AND state='firing'
                 RETURNING {ALERT_COLUMNS}"
            ),
            &[
                &fingerprint,
                &ack.request_id,
                &ack.actor,
                &(ack.acknowledged_at as i64),
                &ack.note,
            ],
        )?
        else {
            return Err(Error::Conflict);
        };
        let updated = decode_alert(&row)?;
        append_event(
            &mut tx,
            &AuditRow {
                fingerprint,
                transition: "acknowledged",
                severity: updated.severity,
                state: AlertState::Acknowledged,
                actor: &ack.actor,
                request_id: Some(&ack.request_id),
                note: Some(&ack.note),
                recorded_at: ack.acknowledged_at,
            },
        )?;
        tx.commit()?;
        Ok(updated)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::pg::{Ledger, refuse_active_alerts};
    use cells_core::alerts::{EvaluationInput, HostHealth, Threshold, evaluate};

    #[test]
    fn lifecycle_reconciliation_transitions_are_deterministic() {
        // New alert -> fired.
        assert_eq!(
            plan_reconcile(None, Severity::Warning),
            ReconcileAction::InsertFired
        );
        // Same firing warning -> deduped with no audit spam.
        assert_eq!(
            plan_reconcile(
                Some((AlertState::Firing, Severity::Warning)),
                Severity::Warning
            ),
            ReconcileAction::RefreshDedup {
                next_state: AlertState::Firing,
                clear_ack: false,
                audit_transition: None,
            }
        );
        // Firing warning escalates to critical -> audit escalated.
        assert_eq!(
            plan_reconcile(
                Some((AlertState::Firing, Severity::Warning)),
                Severity::Critical
            ),
            ReconcileAction::RefreshDedup {
                next_state: AlertState::Firing,
                clear_ack: false,
                audit_transition: Some("escalated"),
            }
        );
        // Acknowledged warning stays acknowledged while still warning.
        assert_eq!(
            plan_reconcile(
                Some((AlertState::Acknowledged, Severity::Warning)),
                Severity::Warning
            ),
            ReconcileAction::RefreshDedup {
                next_state: AlertState::Acknowledged,
                clear_ack: false,
                audit_transition: None,
            }
        );
        // Acknowledged warning escalating to critical resurfaces as firing.
        assert_eq!(
            plan_reconcile(
                Some((AlertState::Acknowledged, Severity::Warning)),
                Severity::Critical
            ),
            ReconcileAction::RefreshDedup {
                next_state: AlertState::Firing,
                clear_ack: true,
                audit_transition: Some("escalated"),
            }
        );
        // Resolved alert reappearing reopens as firing.
        assert_eq!(
            plan_reconcile(
                Some((AlertState::Resolved, Severity::Warning)),
                Severity::Warning
            ),
            ReconcileAction::ReopenFired
        );
    }

    pub(crate) fn test_alerts(w: &Writer, ledger: &mut Ledger) {
        refuse_active_alerts(&mut ledger.0).unwrap();
        let initial = w.list_alerts(true).unwrap();
        assert!(initial.alerts.is_empty());

        let eval = |cpu_used: u32, observed_at: u64| {
            evaluate(&EvaluationInput {
                observed_at,
                thresholds: Threshold::default(),
                hosts: vec![HostHealth {
                    id: "coder-01".into(),
                    connected: true,
                    accepting: true,
                    inventory_complete: true,
                    cpu_used,
                    cpu_total: 100,
                    memory_used_mib: 1024,
                    memory_total_mib: 8192,
                    disk_used_gib: 10,
                    disk_total_gib: 100,
                }],
                stuck_deletions: vec![],
                recent_operations: vec![],
                overdue_leases: vec![],
            })
            .unwrap()
        };

        // Fire warning (85% CPU).
        let fired = w.reconcile_alerts(1000, &eval(85, 1000)).unwrap();
        assert_eq!(fired.alerts.len(), 1);
        assert_eq!(fired.alerts[0].state, AlertState::Firing);
        assert_eq!(fired.history.len(), 1);
        assert_eq!(fired.history[0].transition, "fired");
        // Active alert blocks disabling alert support.
        assert!(refuse_active_alerts(&mut ledger.0).is_err());

        // Deduplicated repeat does not add duplicate audit events.
        let repeat = w.reconcile_alerts(1030, &eval(86, 1030)).unwrap();
        assert_eq!(repeat.alerts.len(), 1);
        assert_eq!(repeat.alerts[0].observed_value, 86);
        assert_eq!(repeat.history.len(), 1);

        // Acknowledge alert.
        let ack = Acknowledgement {
            request_id: "a".repeat(32),
            actor: "operator".into(),
            acknowledged_at: 1040,
            note: "draining host".into(),
        };
        let acked = w
            .acknowledge_alert("capacity_pressure:coder-01:cpu", &ack)
            .unwrap();
        assert_eq!(acked.state, AlertState::Acknowledged);
        // Replaying request_id or re-acking fails with Conflict.
        assert_eq!(
            w.acknowledge_alert("capacity_pressure:coder-01:cpu", &ack),
            Err(Error::Conflict)
        );

        // Escalation to critical resurfaces alert as firing.
        let escalated = w.reconcile_alerts(1060, &eval(96, 1060)).unwrap();
        assert_eq!(escalated.alerts[0].state, AlertState::Firing);
        assert_eq!(escalated.alerts[0].severity, Severity::Critical);
        assert_eq!(escalated.history[0].transition, "escalated");

        // Resolve alert when pressure clears.
        let resolved = w.reconcile_alerts(1100, &eval(40, 1100)).unwrap();
        assert!(resolved.alerts.is_empty());
        assert_eq!(resolved.history[0].transition, "resolved");
        // Startup guard passes once all alerts are resolved.
        refuse_active_alerts(&mut ledger.0).unwrap();

        let all = w.list_alerts(true).unwrap();
        assert_eq!(all.alerts.len(), 1);
        assert_eq!(all.alerts[0].state, AlertState::Resolved);
    }
}
