//! Project-only certificates take a separate path after mutual TLS. They
//! never become roster accounts, even when another optional API is enabled.
use super::*;
use cells_core::project::reader::{Grant, PATH, fingerprint};
use pg::readers::{Action, Binding, Error};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const PREFIX: &str = "/v1/compute/project-readers/";

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Enrolled {
    version: u32,
    readers: Vec<Binding>,
}

fn digest(der: &[u8]) -> String {
    use std::fmt::Write;
    Sha256::digest(der)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            write!(out, "{byte:02x}").expect("writing to String");
            out
        })
}

pub(super) fn load(
    hub: &Hub,
    roster: &Roster,
    initial: &BTreeMap<String, Vec<u8>>,
    calendar: Option<&[u8]>,
) -> io::Result<BTreeMap<String, Binding>> {
    let Some(raw) = identities::policy_file(&hub.state, "project-readers.json")? else {
        return Ok(BTreeMap::new());
    };
    if hub.writer.is_none() {
        return Err(fail("project readers require PostgreSQL"));
    }
    parse(&raw, roster, initial, calendar)
}

fn parse(
    raw: &[u8],
    roster: &Roster,
    initial: &BTreeMap<String, Vec<u8>>,
    calendar: Option<&[u8]>,
) -> io::Result<BTreeMap<String, Binding>> {
    let policy: Enrolled = serde_json::from_slice(raw)?;
    if policy.version != 1
        || !(1..=16).contains(&policy.readers.len())
        || serde_json::from_slice::<Value>(raw)? != json!(policy)
    {
        return Err(fail("invalid reader policy"));
    }
    // The roster and schedule were strictly decoded before this check.
    let scheduled: BTreeMap<String, Vec<(u64, Vec<u8>)>> =
        serde_json::from_slice(calendar.unwrap_or(b"{}"))?;
    let pins: std::collections::BTreeSet<_> = initial
        .values()
        .chain(scheduled.values().flatten().map(|(_, der)| der))
        .map(|der| digest(der))
        .collect();
    let mut out = BTreeMap::new();
    for b in policy.readers {
        if !b.valid()
            || !roster.get(&b.owner).is_some_and(Account::member)
            || roster
                .get(&b.runner)
                .and_then(|acct| acct.project_owner(&b.runner))
                != Some(&b.owner)
            || pins.contains(&b.credential_id)
            || out.insert(b.credential_id.clone(), b).is_some()
        {
            return Err(fail("ambiguous project reader or invalid owner"));
        }
    }
    Ok(out)
}

#[derive(Clone)]
pub(super) enum Peer {
    Account(String),
    Reader(Binding),
}

pub(super) fn authenticate(hub: &Hub, identities: &Accounts, cert: &[u8]) -> io::Result<Peer> {
    if let Some(b) = identities.readers.get(&digest(cert)) {
        // An exact leaf only. A scheduled predecessor is not a reader.
        return Ok(Peer::Reader(b.clone()));
    }
    super::authenticate(hub, identities, cert).map(Peer::Account)
}

enum Operation {
    Read,
    Status,
    Issue(String, Grant),
    Revoke(String),
}

impl Operation {
    fn execute(self, hub: &Hub, b: &Binding) -> Answer {
        let Some(w) = &hub.writer else {
            return failed();
        };
        let action = match &self {
            Self::Read => Action::Read,
            Self::Status => Action::Status,
            Self::Issue(key, grant) => Action::Issue(key, grant),
            Self::Revoke(key) => Action::Revoke(key),
        };
        match w.project_reader(b, action) {
            Ok(v) => {
                // A read that waited on the writer must still be fresh.
                if matches!(self, Self::Read) {
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    if !Grant::parse(v.to_string().as_bytes()).is_some_and(|g| {
                        g.active(now)
                            && g.credential_id == b.credential_id
                            && g.project.name == b.project
                    }) {
                        return denied();
                    }
                }
                reply(200, v)
            }
            Err(Error::Unavailable) => failed(),
            Err(Error::Conflict) => error(409, "reader change unavailable; check original receipt"),
            Err(Error::Unknown) if matches!(self, Self::Status) => {
                error(404, "unknown reader grant")
            }
            Err(Error::Unknown | Error::Denied) => denied(),
        }
    }
}

pub(super) async fn serve<B>(
    hub: Arc<Hub>,
    peer: Peer,
    accounts: Arc<Accounts>,
    request: Request<B>,
) -> Result<Answer, Infallible>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let path = request.uri().path();
    // This is the sole fall-through to the general API.
    let (binding, verb) = match peer {
        Peer::Reader(b) if path == PATH && request.method() == "GET" => (b, "read"),
        Peer::Reader(_) => return Ok(denied()),
        Peer::Account(actor) => {
            if path == PATH {
                return Ok(denied());
            }
            let Some(suffix) = path.strip_prefix(PREFIX) else {
                return super::handle(hub, actor, accounts.roster.clone(), request).await;
            };
            let (id, change) = suffix
                .split_once('/')
                .map_or((suffix, None), |(id, v)| (id, Some(v)));
            let Some(b) = accounts
                .readers
                .get(id)
                .filter(|b| fingerprint(id) && b.owner == actor)
            else {
                return Ok(denied());
            };
            let verb = match (request.method().as_str(), change) {
                ("GET", None) => "status",
                ("POST", Some("issue")) => "issue",
                ("POST", Some("revoke")) => "revoke",
                _ => return Ok(denied()),
            };
            (b.clone(), verb)
        }
    };
    let (head, body) = request.into_parts();
    if head.uri.query().is_some()
        || head.uri.authority().is_some()
        || head.headers.contains_key("origin")
        || head.headers.get_all("idempotency-key").iter().count() > 1
    {
        return Ok(bad());
    }
    let key = head
        .headers
        .get("idempotency-key")
        .map(|h| h.to_str().unwrap_or(""));
    let Ok(Ok(data)) = timeout(Duration::from_secs(4), Limited::new(body, 4096).collect()).await
    else {
        return Ok(bad());
    };
    let data = data.to_bytes();
    let op = match (verb, key) {
        ("read", None) if data.is_empty() => Operation::Read,
        ("status", None) if data.is_empty() => Operation::Status,
        ("revoke", Some(k)) if valid_hex(k) && data.is_empty() => Operation::Revoke(k.to_owned()),
        ("issue", Some(k))
            if valid_hex(k)
                && head.headers.get_all("content-type").iter().count() == 1
                && head
                    .headers
                    .get("content-type")
                    .is_some_and(|v| v == "application/json") =>
        {
            let Some(g) = Grant::parse(&data) else {
                return Ok(bad());
            };
            Operation::Issue(k.to_owned(), g)
        }
        _ => return Ok(bad()),
    };
    Ok(
        tokio::task::spawn_blocking(move || op.execute(&hub, &binding))
            .await
            .unwrap_or_else(|_| failed()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn accounts() -> Roster {
        serde_json::from_value(json!({
            "named":{"kind":"service","role":"runner","quota":1,"compute_owner":"owner"},
            "orphan":{"kind":"service","role":"runner","quota":1},
            "owner":{"role":"member","kind":"user","quota":0},
            "other":{"role":"member","kind":"user","quota":0},
            "admin":{"role":"manager","kind":"user","quota":1}
        }))
        .unwrap()
    }
    fn binding() -> Value {
        json!({"credential_id":digest(b"unique"),"runner":"named","owner":"owner","project":"sample"})
    }
    #[test]
    fn a_reader_cannot_reuse_a_current_or_scheduled_identity() {
        let initial = BTreeMap::from([
            ("worker".into(), b"worker".to_vec()),
            ("operator".into(), b"operator".to_vec()),
        ]);
        let rotation = json!({"api-owner":[[1900000000,b"next".to_vec()]]}).to_string();
        let load = |cert: &[u8]| {
            let mut b = binding();
            b["credential_id"] = json!(digest(cert));
            parse(
                json!({"version":1,"readers":[b]}).to_string().as_bytes(),
                &accounts(),
                &initial,
                Some(rotation.as_bytes()),
            )
        };
        assert_eq!(load(b"unique").unwrap().len(), 1);
        for used in ["worker", "operator", "next"] {
            assert!(load(used.as_bytes()).is_err());
        }
    }
    #[test]
    fn enrollment_requires_the_explicit_runner_and_member_pair() {
        let load = |b: Value| {
            parse(
                json!({"version":1,"readers":[b]}).to_string().as_bytes(),
                &accounts(),
                &BTreeMap::new(),
                None,
            )
        };
        for (field, value) in [
            ("owner", "other"),
            ("owner", "admin"),
            ("runner", "orphan"),
            ("runner", "admin"),
            ("project", "Sample"),
            ("credential_id", "abcd"),
            ("quota", "1"),
        ] {
            let mut changed = binding();
            changed[field] = json!(value);
            assert!(load(changed).is_err());
        }
    }
    #[test]
    fn closed_enrollment_rejects_duplicates_arrays_and_overflow() {
        let b = binding();
        let load = |s: &str| parse(s.as_bytes(), &accounts(), &BTreeMap::new(), None);
        for bad in [
            json!({"version":2,"readers":[b]}),
            json!({"version":1,"readers":[]}),
            json!({"version":1,"readers":[b,b]}),
            json!([1, [b]]),
            json!({"version":1,"readers":[[digest(b"unique"),"named","owner","sample"]]}),
            json!({"version":1,"readers":vec![b.clone();17]}),
        ] {
            assert!(load(&bad.to_string()).is_err());
        }
        let duplicate = format!(r#"{{"version":1,"version":1,"readers":[{b}]}}"#);
        assert!(load(&duplicate).is_err());
    }
}
