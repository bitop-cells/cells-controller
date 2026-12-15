//! PostgreSQL-backed durable IAM/Cedar policy store and evaluator (RC105).
//!
//! All policy mutations serialize under PostgreSQL transaction advisory lock
//! `438496305003`, enforce strict schema validation and `request_id` uniqueness,
//! and record every create/update/delete/simulate event in the append-only
//! `cp_iam_policy_audit` table.

use super::{Writer, tasks::Error};
use cells_core::policy_engine::{
    EvalRequest, EvalResult, PolicyDocument, PolicyScope, PolicyStatement, SimulateRequest,
    evaluate_policy, merge_draft_policies, valid_slug,
};
use postgres::{IsolationLevel, Row, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Error>;

const ADVISORY_LOCK_KEY: i64 = 438_496_305_003;
const POLICY_COLUMNS: &str = "
    id, name, scope, target_id, enabled, priority, enforcing_ceiling,
    statements_json::text AS statements_json, description,
    created_by, created_at, updated_at
";

static SIMULATE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Persisted IAM/Cedar policy document with audit metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredIamPolicy {
    #[serde(flatten)]
    pub document: PolicyDocument,
    pub created_by: String,
    pub created_at: u64,
    pub updated_at: u64,
}

fn now_secs() -> Result<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_secs();
    i64::try_from(secs).map_err(|_| Error::Unavailable)
}

fn as_u64(v: i64) -> Result<u64> {
    u64::try_from(v).map_err(|_| Error::Unavailable)
}

pub(crate) fn valid_request_id(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn valid_actor(actor: &str) -> bool {
    !actor.is_empty()
        && actor.len() <= 64
        && actor
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn synthesize_simulate_request_id(actor: &str, action: &str, ts: i64) -> String {
    let seq = SIMULATE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(actor.as_bytes());
    hasher.update(b":");
    hasher.update(action.as_bytes());
    hasher.update(b":");
    hasher.update(ts.to_be_bytes());
    hasher.update(seq.to_be_bytes());
    let digest = hasher.finalize();
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn truncate_summary(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() + ch.len_utf8() > 390 {
            break;
        }
        if !ch.is_control() {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "policy event".to_string()
    } else {
        out
    }
}

fn decode_row(row: &Row) -> Result<StoredIamPolicy> {
    let scope_raw: String = row.try_get("scope")?;
    let scope = PolicyScope::parse_str(&scope_raw).ok_or(Error::Unavailable)?;
    let statements_raw: String = row.try_get("statements_json")?;
    let statements: Vec<PolicyStatement> =
        serde_json::from_str(&statements_raw).map_err(|_| Error::Unavailable)?;
    let desc_raw: String = row.try_get("description")?;
    let description = if desc_raw.is_empty() {
        None
    } else {
        Some(desc_raw)
    };
    let target_raw: Option<String> = row.try_get("target_id")?;
    let target_id = target_raw.filter(|t| !t.is_empty());
    let document = PolicyDocument {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        scope,
        target_id,
        enabled: row.try_get("enabled")?,
        priority: row.try_get("priority")?,
        enforcing_ceiling: row.try_get("enforcing_ceiling")?,
        statements,
        description,
    };
    Ok(StoredIamPolicy {
        document,
        created_by: row.try_get("created_by")?,
        created_at: as_u64(row.try_get("created_at")?)?,
        updated_at: as_u64(row.try_get("updated_at")?)?,
    })
}

struct AuditEntry<'a> {
    request_id: &'a str,
    actor: &'a str,
    action: &'a str,
    policy_id: Option<&'a str>,
    summary: &'a str,
    ts: i64,
    allow_duplicate: bool,
}

fn record_audit(tx: &mut Transaction<'_>, entry: AuditEntry<'_>) -> Result<()> {
    let safe_summary = truncate_summary(entry.summary);
    let inserted = tx.execute(
        "INSERT INTO cp_iam_policy_audit (request_id, actor, action, policy_id, summary, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (request_id) DO NOTHING",
        &[
            &entry.request_id,
            &entry.actor,
            &entry.action,
            &entry.policy_id,
            &safe_summary,
            &entry.ts,
        ],
    )?;
    if inserted == 0 && !entry.allow_duplicate {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Pure tenant-scoping filter for `GET /v1/workspace/iam/effective`.
///
/// Returns ONLY org-wide `OrgScp` guardrails, the signed-in member's own `User`
/// policies, and `Team` policies matching the member's teams. Never leaks other
/// tenants' user/team/resource/agent-boundary policies.
pub(crate) fn filter_effective_policies_for_member(
    all: &[StoredIamPolicy],
    member_id: &str,
    member_teams: &[String],
) -> Vec<StoredIamPolicy> {
    let teams: BTreeSet<&str> = member_teams.iter().map(String::as_str).collect();
    all.iter()
        .filter(|p| match p.document.scope {
            PolicyScope::OrgScp => true,
            PolicyScope::User => p.document.target_id.as_deref() == Some(member_id),
            PolicyScope::Team => p
                .document
                .target_id
                .as_deref()
                .is_some_and(|t| teams.contains(t)),
            PolicyScope::AgentBoundary | PolicyScope::Resource => false,
        })
        .cloned()
        .collect()
}

fn load_member_teams(db: &mut postgres::Client, actor: &str) -> Result<Vec<String>> {
    let has_cp_users: bool = db
        .query_one("SELECT to_regclass('cp_users') IS NOT NULL", &[])?
        .try_get(0)?;
    if !has_cp_users {
        return Ok(Vec::new());
    }
    let Some(row) = db.query_opt("SELECT team_ids FROM cp_users WHERE id = $1", &[&actor])? else {
        return Ok(Vec::new());
    };
    let raw: String = row.try_get(0)?;
    Ok(serde_json::from_str::<Vec<String>>(&raw).unwrap_or_default())
}

impl Writer {
    /// Creates or updates an IAM/Cedar policy inside a serialized transaction
    /// and appends an immutable `create` or `update` audit record.
    pub fn upsert_iam_policy(
        &self,
        actor: &str,
        request_id: &str,
        doc: &PolicyDocument,
    ) -> Result<StoredIamPolicy> {
        if !valid_actor(actor) || !valid_request_id(request_id) || doc.validate().is_err() {
            return Err(Error::Invalid);
        }
        let statements_json = serde_json::to_string(&doc.statements).map_err(|_| Error::Invalid)?;
        let description = doc.description.as_deref().unwrap_or("");
        let target_id: Option<&str> = match doc.scope {
            PolicyScope::OrgScp => None,
            _ => doc.target_id.as_deref(),
        };
        let scope = doc.scope.as_str();
        let ts = now_secs()?;

        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let existed = tx
            .query_opt("SELECT 1 FROM cp_iam_policies WHERE id = $1", &[&doc.id])?
            .is_some();
        let audit_action = if existed { "update" } else { "create" };
        record_audit(
            &mut tx,
            AuditEntry {
                request_id,
                actor,
                action: audit_action,
                policy_id: Some(&doc.id),
                summary: &format!("{audit_action} policy {} ({scope})", doc.id),
                ts,
                allow_duplicate: false,
            },
        )?;

        let sql = format!(
            "INSERT INTO cp_iam_policies (
                id, name, scope, target_id, enabled, priority, enforcing_ceiling,
                statements_json, description, created_by, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text::jsonb, $9, $10, $11, $11)
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name,
                scope = EXCLUDED.scope,
                target_id = EXCLUDED.target_id,
                enabled = EXCLUDED.enabled,
                priority = EXCLUDED.priority,
                enforcing_ceiling = EXCLUDED.enforcing_ceiling,
                statements_json = EXCLUDED.statements_json,
                description = EXCLUDED.description,
                updated_at = EXCLUDED.updated_at
             RETURNING {POLICY_COLUMNS}"
        );
        let row = tx.query_one(
            &sql,
            &[
                &doc.id,
                &doc.name,
                &scope,
                &target_id,
                &doc.enabled,
                &doc.priority,
                &doc.enforcing_ceiling,
                &statements_json,
                &description,
                &actor,
                &ts,
            ],
        )?;
        let saved = decode_row(&row)?;
        tx.commit()?;
        Ok(saved)
    }

    /// Loads a single IAM/Cedar policy by ID.
    pub fn get_iam_policy(&self, id: &str) -> Result<StoredIamPolicy> {
        if !valid_slug(id, 63) {
            return Err(Error::Invalid);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let sql = format!("SELECT {POLICY_COLUMNS} FROM cp_iam_policies WHERE id = $1");
        let Some(row) = db.query_opt(&sql, &[&id])? else {
            return Err(Error::Unknown);
        };
        decode_row(&row)
    }

    /// Lists all persisted IAM/Cedar policies ordered deterministically.
    pub fn list_iam_policies(&self) -> Result<Vec<StoredIamPolicy>> {
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let sql = format!(
            "SELECT {POLICY_COLUMNS} FROM cp_iam_policies
             ORDER BY scope ASC, priority DESC, id ASC"
        );
        let rows = db.query(&sql, &[])?;
        rows.iter().map(decode_row).collect()
    }

    /// Lists only the policies applicable to the signed-in member (org SCPs +
    /// member's own user and team policies). Never exposes other tenants' policies.
    pub fn list_effective_iam_policies_for_member(
        &self,
        actor: &str,
    ) -> Result<Vec<StoredIamPolicy>> {
        if !valid_actor(actor) {
            return Err(Error::Invalid);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let member_teams = load_member_teams(&mut db, actor)?;
        let sql = format!(
            "SELECT {POLICY_COLUMNS} FROM cp_iam_policies
             ORDER BY scope ASC, priority DESC, id ASC"
        );
        let rows = db.query(&sql, &[])?;
        let all: Vec<StoredIamPolicy> = rows.iter().map(decode_row).collect::<Result<_>>()?;
        Ok(filter_effective_policies_for_member(
            &all,
            actor,
            &member_teams,
        ))
    }

    /// Deletes an IAM/Cedar policy by ID inside a serialized transaction and
    /// appends an immutable `delete` audit record.
    pub fn delete_iam_policy(&self, actor: &str, request_id: &str, id: &str) -> Result<bool> {
        if !valid_actor(actor) || !valid_request_id(request_id) || !valid_slug(id, 63) {
            return Err(Error::Invalid);
        }
        let ts = now_secs()?;
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;

        let existed = tx
            .query_opt("SELECT 1 FROM cp_iam_policies WHERE id = $1", &[&id])?
            .is_some();
        if !existed {
            tx.rollback()?;
            return Ok(false);
        }

        record_audit(
            &mut tx,
            AuditEntry {
                request_id,
                actor,
                action: "delete",
                policy_id: Some(id),
                summary: &format!("delete policy {id}"),
                ts,
                allow_duplicate: false,
            },
        )?;
        let deleted = tx.execute("DELETE FROM cp_iam_policies WHERE id = $1", &[&id])?;
        tx.commit()?;
        Ok(deleted == 1)
    }

    /// Evaluates an authorization request against all enabled persisted IAM policies.
    pub fn evaluate_iam_policy(&self, req: &EvalRequest) -> Result<EvalResult> {
        if req.validate().is_err() {
            return Err(Error::Invalid);
        }
        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let sql = format!(
            "SELECT {POLICY_COLUMNS} FROM cp_iam_policies
             WHERE enabled = TRUE
             ORDER BY scope ASC, priority DESC, id ASC"
        );
        let rows = db.query(&sql, &[])?;
        let docs: Vec<PolicyDocument> = rows
            .iter()
            .map(|r| decode_row(r).map(|stored| stored.document))
            .collect::<Result<_>>()?;
        Ok(evaluate_policy(req, &docs))
    }

    /// Runs the Admin Policy Simulator against persisted policies merged with
    /// optional ad-hoc `draft_policies` and appends a `simulate` audit entry.
    pub fn simulate_iam_policy(
        &self,
        actor: &str,
        request_id: Option<&str>,
        sim: &SimulateRequest,
    ) -> Result<EvalResult> {
        if !valid_actor(actor) || sim.validate().is_err() {
            return Err(Error::Invalid);
        }
        if let Some(key) = request_id
            && !valid_request_id(key)
        {
            return Err(Error::Invalid);
        }
        let ts = now_secs()?;
        let audit_key = request_id
            .map(str::to_string)
            .unwrap_or_else(|| synthesize_simulate_request_id(actor, sim.action.as_str(), ts));

        let mut db = self.0.lock().map_err(|_| Error::Unavailable)?;
        let sql = format!(
            "SELECT {POLICY_COLUMNS} FROM cp_iam_policies
             ORDER BY scope ASC, priority DESC, id ASC"
        );
        let rows = db.query(&sql, &[])?;
        let persisted: Vec<PolicyDocument> = rows
            .iter()
            .map(|r| decode_row(r).map(|stored| stored.document))
            .collect::<Result<_>>()?;

        let merged = merge_draft_policies(&persisted, &sim.draft_policies);
        let eval_req = sim.as_eval_request();
        let result = evaluate_policy(&eval_req, &merged);

        let mut tx = db
            .build_transaction()
            .isolation_level(IsolationLevel::ReadCommitted)
            .start()?;
        tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&ADVISORY_LOCK_KEY])?;
        let summary = format!(
            "simulate {}:{} -> {} on {}:{} => {:?} ({})",
            sim.principal.kind.as_str(),
            sim.principal.id,
            sim.action.as_str(),
            sim.resource.kind,
            sim.resource.id,
            result.decision,
            result.reason
        );
        record_audit(
            &mut tx,
            AuditEntry {
                request_id: &audit_key,
                actor,
                action: "simulate",
                policy_id: None,
                summary: &summary,
                ts,
                allow_duplicate: true,
            },
        )?;
        tx.commit()?;
        Ok(result)
    }
}

#[cfg(test)]
pub(super) fn test_policy_engine(writer: &Writer) {
    use cells_core::policy_engine::{
        ActionName, ContextValue, Decision, PolicyCondition, PolicyStatement, PrincipalKind,
        PrincipalRef, ResourceRef, StatementEffect,
    };
    use std::collections::BTreeMap;

    let req1 = "1".repeat(32);
    let req2 = "2".repeat(32);
    let req3 = "3".repeat(32);
    let req4 = "4".repeat(32);
    let req5 = "5".repeat(32);

    let scp = PolicyDocument {
        id: "org-scp-no-gpu".into(),
        name: "Block GPU Org-Wide".into(),
        scope: PolicyScope::OrgScp,
        target_id: None,
        enabled: true,
        priority: 100,
        enforcing_ceiling: false,
        statements: vec![PolicyStatement {
            sid: "forbid-gpu".into(),
            effect: StatementEffect::Forbid,
            actions: vec!["gpu:attach".into()],
            resources: vec!["*".into()],
            principals: vec!["*".into()],
            conditions: vec![],
            description: Some("No GPUs".into()),
        }],
        description: Some("Org guardrail".into()),
    };

    let saved_scp = writer.upsert_iam_policy("operator", &req1, &scp).unwrap();
    assert_eq!(saved_scp.document, scp);
    assert_eq!(saved_scp.created_by, "operator");

    // Replaying the same request_id is rejected as Conflict.
    assert_eq!(
        writer
            .upsert_iam_policy("operator", &req1, &scp)
            .unwrap_err(),
        Error::Conflict
    );

    let alice_pol = PolicyDocument {
        id: "user-alice-dev".into(),
        name: "Alice Dev Access".into(),
        scope: PolicyScope::User,
        target_id: Some("alice".into()),
        enabled: true,
        priority: 10,
        enforcing_ceiling: false,
        statements: vec![PolicyStatement {
            sid: "allow-compute".into(),
            effect: StatementEffect::Permit,
            actions: vec!["compute:*".into(), "gpu:attach".into()],
            resources: vec!["*".into()],
            principals: vec!["*".into()],
            conditions: vec![PolicyCondition::NumericLte {
                key: "vcpu".into(),
                value: 8,
            }],
            description: None,
        }],
        description: None,
    };
    let bob_pol = PolicyDocument {
        id: "user-bob-dev".into(),
        name: "Bob Dev Access".into(),
        scope: PolicyScope::User,
        target_id: Some("bob".into()),
        enabled: true,
        priority: 10,
        enforcing_ceiling: false,
        statements: vec![PolicyStatement {
            sid: "allow-bob".into(),
            effect: StatementEffect::Permit,
            actions: vec!["compute:launch".into()],
            resources: vec!["*".into()],
            principals: vec!["*".into()],
            conditions: vec![],
            description: None,
        }],
        description: None,
    };

    writer
        .upsert_iam_policy("operator", &req2, &alice_pol)
        .unwrap();
    writer
        .upsert_iam_policy("operator", &req3, &bob_pol)
        .unwrap();

    // Get + List round-trip.
    assert_eq!(
        writer.get_iam_policy("user-alice-dev").unwrap().document,
        alice_pol
    );
    assert_eq!(writer.list_iam_policies().unwrap().len(), 3);

    // Member effective view strictly isolates tenants (alice sees org_scp + alice, never bob).
    let alice_effective = writer
        .list_effective_iam_policies_for_member("alice")
        .unwrap();
    let alice_ids: Vec<&str> = alice_effective
        .iter()
        .map(|p| p.document.id.as_str())
        .collect();
    assert!(alice_ids.contains(&"org-scp-no-gpu"));
    assert!(alice_ids.contains(&"user-alice-dev"));
    assert!(!alice_ids.contains(&"user-bob-dev"));

    // Evaluate persisted policies: compute:launch with vcpu=4 -> Permit.
    let eval_ok = writer
        .evaluate_iam_policy(&EvalRequest {
            principal: PrincipalRef {
                kind: PrincipalKind::User,
                id: "alice".into(),
                teams: vec![],
                owner_user_id: None,
                attributes: BTreeMap::new(),
            },
            action: ActionName::new("compute:launch").unwrap(),
            resource: ResourceRef {
                kind: "cell".into(),
                id: "dev-1".into(),
                owner: Some("alice".into()),
                team: None,
                region: None,
                labels: BTreeMap::new(),
            },
            context: BTreeMap::from([("vcpu".into(), ContextValue::Int(4))]),
        })
        .unwrap();
    assert_eq!(eval_ok.decision, Decision::Permit);

    // Evaluate persisted policies: gpu:attach forbidden by OrgScp despite User Permit.
    let eval_gpu = writer
        .evaluate_iam_policy(&EvalRequest {
            principal: PrincipalRef {
                kind: PrincipalKind::User,
                id: "alice".into(),
                teams: vec![],
                owner_user_id: None,
                attributes: BTreeMap::new(),
            },
            action: ActionName::new("gpu:attach").unwrap(),
            resource: ResourceRef {
                kind: "gpu".into(),
                id: "h100-0".into(),
                owner: Some("alice".into()),
                team: None,
                region: None,
                labels: BTreeMap::new(),
            },
            context: BTreeMap::from([("vcpu".into(), ContextValue::Int(4))]),
        })
        .unwrap();
    assert_eq!(eval_gpu.decision, Decision::Deny);
    assert_eq!(eval_gpu.reason, "explicit_forbid");

    // Simulate with draft policy disabling the OrgScp -> Permit.
    let mut draft_disable_scp = scp.clone();
    draft_disable_scp.enabled = false;
    let sim = writer
        .simulate_iam_policy(
            "operator",
            Some(&req4),
            &SimulateRequest {
                principal: PrincipalRef {
                    kind: PrincipalKind::User,
                    id: "alice".into(),
                    teams: vec![],
                    owner_user_id: None,
                    attributes: BTreeMap::new(),
                },
                action: ActionName::new("gpu:attach").unwrap(),
                resource: ResourceRef {
                    kind: "gpu".into(),
                    id: "h100-0".into(),
                    owner: Some("alice".into()),
                    team: None,
                    region: None,
                    labels: BTreeMap::new(),
                },
                context: BTreeMap::from([("vcpu".into(), ContextValue::Int(4))]),
                draft_policies: vec![draft_disable_scp],
            },
        )
        .unwrap();
    assert_eq!(sim.decision, Decision::Permit);

    // Delete works and returns false when missing.
    assert!(
        writer
            .delete_iam_policy("operator", &req5, "user-bob-dev")
            .unwrap()
    );
    assert!(
        !writer
            .delete_iam_policy("operator", &"6".repeat(32), "user-bob-dev")
            .unwrap()
    );

    // Verify audit trail is append-only (UPDATE/DELETE blocked by trigger).
    let mut db = writer.0.lock().unwrap();
    assert!(
        db.execute(
            "UPDATE cp_iam_policy_audit SET summary = 'tampered' WHERE seq = 1",
            &[]
        )
        .is_err()
    );
    assert!(
        db.execute("DELETE FROM cp_iam_policy_audit WHERE seq = 1", &[])
            .is_err()
    );
    let count: i64 = db
        .query_one("SELECT count(*) FROM cp_iam_policy_audit", &[])
        .unwrap()
        .get(0);
    assert!(count >= 5);
}

#[cfg(test)]
mod tests {
    use super::*;
    use cells_core::policy_engine::{PolicyStatement, StatementEffect};

    fn stored(id: &str, scope: PolicyScope, target_id: Option<&str>) -> StoredIamPolicy {
        StoredIamPolicy {
            document: PolicyDocument {
                id: id.into(),
                name: id.into(),
                scope,
                target_id: target_id.map(str::to_string),
                enabled: true,
                priority: 0,
                enforcing_ceiling: false,
                statements: vec![PolicyStatement {
                    sid: "s1".into(),
                    effect: StatementEffect::Permit,
                    actions: vec!["compute:launch".into()],
                    resources: vec!["*".into()],
                    principals: vec!["*".into()],
                    conditions: vec![],
                    description: None,
                }],
                description: None,
            },
            created_by: "operator".into(),
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn member_effective_filter_strictly_scopes_policies() {
        let policies = vec![
            stored("org-scp-1", PolicyScope::OrgScp, None),
            stored("user-alice", PolicyScope::User, Some("alice")),
            stored("user-bob", PolicyScope::User, Some("bob")),
            stored("team-eng", PolicyScope::Team, Some("eng")),
            stored("team-finance", PolicyScope::Team, Some("finance")),
            stored("boundary-bot", PolicyScope::AgentBoundary, Some("alice")),
            stored("res-vol-1", PolicyScope::Resource, Some("vol-1")),
        ];
        let effective =
            filter_effective_policies_for_member(&policies, "alice", &["eng".to_string()]);
        let ids: Vec<&str> = effective.iter().map(|p| p.document.id.as_str()).collect();
        assert_eq!(ids, vec!["org-scp-1", "user-alice", "team-eng"]);
    }

    #[test]
    fn validates_request_id_and_actor_strictly() {
        assert!(valid_request_id(&"a".repeat(32)));
        assert!(!valid_request_id(&"A".repeat(32)));
        assert!(!valid_request_id(&"a".repeat(31)));
        assert!(valid_actor("operator"));
        assert!(valid_actor("alice-1"));
        assert!(!valid_actor(""));
        assert!(!valid_actor("Alice"));
        assert!(!valid_actor("../root"));
    }

    #[test]
    fn synthetic_simulate_ids_are_valid_and_distinct() {
        let a = synthesize_simulate_request_id("operator", "compute:launch", 100);
        let b = synthesize_simulate_request_id("operator", "compute:launch", 100);
        assert!(valid_request_id(&a));
        assert!(valid_request_id(&b));
        assert_ne!(a, b);
    }
}
