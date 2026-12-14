//! Group confirmed assignments without routing to a worker or granting network access.
use super::*;
use cells_core::project::{ProjectChange, Projects};
use pg::projects::Error;

pub(super) const PATH: &str = "/v1/compute/projects";

impl Account {
    pub(super) fn project_owner(&self, actor: &str) -> Option<&str> {
        self.compute_owner.as_deref().filter(|&owner| {
            self.dedicated_runner()
                && owner != actor
                && owner != "operator"
                && cells_core::compute::label(owner)
        })
    }
}

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    account: &Account,
    method: &str,
    key: Option<&str>,
    body: &[u8],
) -> Answer {
    let Some(owner) = account.project_owner(actor) else {
        return denied();
    };
    let result = match method {
        "GET" => {
            if key.is_some() || !body.is_empty() {
                return bad();
            }
            let Some(writer) = &hub.writer else {
                return failed();
            };
            writer.projects(actor, owner)
        }
        "POST" => {
            let Some(key) = key.filter(|k| valid_hex(k)) else {
                return bad();
            };
            let Ok(change) = serde_json::from_slice::<ProjectChange>(body) else {
                return bad();
            };
            if !change.valid() {
                return bad();
            }
            let Some(writer) = &hub.writer else {
                return failed();
            };
            writer.change_project(actor, owner, key, &change)
        }
        _ => return denied(),
    };
    match result {
        Ok(projects) => {
            let listing = Projects { projects };
            if !listing.valid() {
                return failed();
            }
            reply(200, json!(listing))
        }
        Err(Error::Invalid) => bad(),
        Err(Error::Denied) => denied(),
        Err(Error::Recorded) => error(409, "request already recorded"),
        Err(Error::Full) => error(409, "eight active projects"),
        Err(Error::Conflict) => error(409, "project conflict"),
        Err(Error::Unavailable) => failed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn membership_requires_an_explicit_link_and_strict_input() {
        let mut roster = Roster::new();
        for (actor, role, owner) in [
            ("worker", Role::Runner, Some("alice")),
            ("unlinked", Role::Runner, None),
            ("viewer", Role::Viewer, None),
            ("manager", Role::Manager, None),
            ("operator", Role::Operator, None),
            ("alice", Role::Member, None),
            ("submit", Role::Submitter, None),
        ] {
            let account = Account {
                role,
                kind: "service".into(),
                quota: 1,
                compute_owner: owner.map(String::from),
                compute_network: None,
                grant: None,
            };
            let response = tasks::identity(&account, actor);
            let me: Value =
                serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(
                me.get("compute_projects"),
                (actor == "worker").then_some(&Value::Bool(true))
            );
            assert!(me.get("compute_owner").is_none());
            roster.insert(actor.to_owned(), account);
        }
        let roster = Arc::new(roster);
        let send = |actor: &str, method: &str, key: Option<&str>, body: &str| {
            let mut request = Request::builder()
                .uri(PATH)
                .method(method)
                .header("content-type", "application/json");
            if let Some(k) = key {
                request = request.header("idempotency-key", k)
            }
            let request = request
                .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
                .unwrap();
            handle(
                Arc::new(super::super::tests::isolated_hub()),
                actor.into(),
                roster.clone(),
                request,
            )
        };
        let key = Some("0123456789abcdef0123456789abcdef");
        let valid = r#"{"name":"app","revision":0,"members":[],"delete":false}"#;
        for actor in [
            "viewer", "manager", "operator", "unlinked", "alice", "submit",
        ] {
            assert_eq!(send(actor, "GET", None, "").await.unwrap().status(), 403);
            assert_eq!(send(actor, "POST", key, valid).await.unwrap().status(), 403);
        }
        for (method, k, body, expected) in [
            ("GET", None, "", 503),
            ("GET", None, "{}", 400),
            ("GET", key, "", 400),
            ("DELETE", None, "", 403),
            ("POST", None, valid, 400),
            ("POST", Some("A"), valid, 400),
            ("POST", key, valid, 503),
            ("POST", key, "{}", 400),
            (
                "POST",
                key,
                r#"{"name":"a","name":"b","revision":0,"members":[],"delete":false}"#,
                400,
            ),
            (
                "POST",
                key,
                r#"{"name":"a","owner":"alice","revision":0,"members":[],"delete":false}"#,
                400,
            ),
            (
                "POST",
                key,
                r#"{"name":"a","revision":0,"members":[],"delete":true}"#,
                400,
            ),
        ] {
            assert_eq!(
                send("worker", method, k, body).await.unwrap().status(),
                expected
            );
        }
    }
}
