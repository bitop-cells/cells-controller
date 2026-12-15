//! Legacy agent errors are strings on the wire. Only a verified, sequence-matched
//! reply with an exact pre-allocation refusal can release a dispatched create.
//! An unfamiliar message (including a boot failure) stays ambiguous.
use serde_json::Value;

const NAME: &str = "name in use";
const DRAINED: &str = "host drained or under pressure";
const FULL: &str = "insufficient host capacity";

const OFFLINE_ONLY: &str = "this host requires network none";
const NEED_ARM: &str = "explicit ARM64 placement required";

fn admission_error(reply: &Value) -> bool {
    matches!(
        reply["error"].as_str(),
        Some(NAME | DRAINED | FULL | OFFLINE_ONLY | NEED_ARM)
    )
}

pub fn admission_refused(verb: &str, reply: &Value) -> bool {
    matches!(verb, "create" | "run" | "clone")
        && reply.as_object().is_some_and(|fields| fields.len() == 1)
        && admission_error(reply)
}

pub fn no_allocation(error: &Value) -> bool {
    if error.get("host").is_some() {
        return error["admission_refused"] == true && admission_error(error);
    }
    matches!(
        error["error"].as_str(),
        Some(
            NAME | "no_eligible_hosts"
                | "no enrolled host matches placement filters"
                | "placement inventory is not configured"
                | "host not in fleet"
        )
    )
}

/// Only these exact, single-field errors prove that deletion did not
/// begin. The controller reserves the second for local dispatch failure.
pub fn delete_refused(error: &Value) -> bool {
    error.as_object().is_some_and(|o| o.len() == 1)
        && matches!(
            error["error"].as_str(),
            Some("stale Cell generation" | "delete not sent")
        )
}

pub fn precondition(error: &Value) -> bool {
    no_allocation(error)
        || (error.get("host").is_none()
            && matches!(
                error["error"].as_str(),
                Some(
                    "stale Cell generation"
                        | "expired or deleting"
                        | "not stopped"
                        | DRAINED
                        | FULL
                )
            ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn quota_release_requires_an_explicit_preallocation_refusal() {
        for reason in [NAME, FULL, DRAINED, OFFLINE_ONLY, NEED_ARM] {
            let mut e = json!({"host":"worker","error":reason});
            assert!(!no_allocation(&e));
            assert!(!admission_refused("run", &e));
            assert!(admission_refused("run", &json!({"error":reason})));
            assert!(!admission_refused("start", &e));
            e["admission_refused"] = json!(true);
            assert!(no_allocation(&e) && precondition(&e));
        }
        for reason in [
            "host disconnected or outcome unknown",
            "c-id boot failed: insufficient host capacity",
            "unknown creation outcome",
        ] {
            assert!(!no_allocation(
                &json!({"error":reason,"host":"worker","admission_refused":true})
            ));
        }
        assert!(precondition(&json!({"error":"expired or deleting"})));
        assert!(!no_allocation(&json!({"error":"expired or deleting"})));
    }
}
