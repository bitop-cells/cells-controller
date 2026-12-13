//! Never persist arbitrary worker fields as a human-readable task result.
use super::*;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    task_id: String,
    revision: String,
    sha256: String,
    plan_sha256: String,
    cell_id: String,
    generation: u64,
    steps: Vec<Step>,
    artifacts: Vec<Artifact>,
    missing: Vec<Missing>,
    #[serde(default)]
    cancelled: bool,
    failure: Option<String>,
    cleanup_verified: bool,
    cleanup_error: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    script: String,
    exit_code: Option<u8>,
    log: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    name: String,
    size: usize,
    sha256: String,
    text: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Missing {
    name: String,
    reason: String,
}

pub(super) fn validate(value: &Value, task: &str, plan: &Plan) -> Result<&'static str> {
    let r: Report = parse(value.clone())?;
    if r.task_id != task
        || r.revision != plan.revision
        || r.sha256 != plan.sha256
        || r.plan_sha256 != plan.plan_sha256
        || !cell_id(&r.cell_id)
        || r.generation == 0
        || r.steps.len() > plan.steps.len()
        || [r.failure.as_ref(), r.cleanup_error.as_ref()]
            .into_iter()
            .flatten()
            .any(|s| s.len() > 2048)
        || (r.cleanup_verified && r.cleanup_error.is_some())
    {
        return Err(Error::Invalid);
    }
    for (index, s) in r.steps.iter().enumerate() {
        if s.script != plan.steps[index]
            || s.log.chars().count() > 1024
            || (s.exit_code != Some(0) && index + 1 != r.steps.len())
        {
            return Err(Error::Invalid);
        }
    }
    let mut names = BTreeSet::new();
    for artifact in &r.artifacts {
        if !names.insert(&artifact.name)
            || !plan.artifacts.contains(&artifact.name)
            || artifact.size > 8 * 1024 * 1024
            || !hex(&artifact.sha256, 64)
            || artifact.text.as_ref().is_some_and(|s| {
                s.len() > 4096 || s.len() != artifact.size || hash(s.as_bytes()) != artifact.sha256
            })
        {
            return Err(Error::Invalid);
        }
    }
    for m in &r.missing {
        if !names.insert(&m.name) || !plan.artifacts.contains(&m.name) || m.reason.len() > 2048 {
            return Err(Error::Invalid);
        }
    }
    if r.cancelled {
        if r.failure.is_some()
            || !r.missing.is_empty()
            || r.steps.iter().any(|s| s.exit_code.is_some_and(|c| c != 0))
        {
            return Err(Error::Invalid);
        }
        return Ok("cancelled");
    }
    if r.failure.is_some() || r.steps.iter().any(|s| s.exit_code.is_none()) {
        return Ok("unconfirmed");
    }
    if r.steps.iter().any(|s| s.exit_code != Some(0)) || !r.missing.is_empty() {
        return Ok("failed");
    }
    if r.steps.len() != plan.steps.len() || names.len() != plan.artifacts.len() {
        return Err(Error::Invalid);
    }
    Ok("succeeded")
}
