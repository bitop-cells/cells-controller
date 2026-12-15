//! Private, bounded pulls for an explicitly enrolled compute runner.
//! The fleet SSE endpoint and its permission checks stay separate.
use super::*;
use cells_core::events::{LIMIT, key, position};
use pg::events::Enrollment;
use serde::Serialize;
use sha2::{Digest, Sha256};

pub(super) const PREFIX: &str = "/v1/compute/events/";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    ledger_id: String,
    feeds: Vec<Feed>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Feed {
    feed_id: String,
    runner: String,
    owner: String,
}

fn linked<'a>(roster: &'a Roster, actor: &str) -> Option<&'a str> {
    let owner = roster.get(actor)?.project_owner(actor)?;
    roster.get(owner)?.member().then_some(owner)
}

fn parse(
    raw: &[u8],
    ledger: &str,
    roster: &Roster,
    pins: &BTreeMap<String, Vec<u8>>,
) -> io::Result<Vec<Enrollment>> {
    let invalid = || fail("invalid runner event policy");
    let policy: Policy = serde_json::from_slice(raw).map_err(|_| invalid())?;
    if !key(ledger) || policy.ledger_id != ledger {
        return Err(fail("runner event policy belongs to another ledger"));
    }
    if policy.version != 1
        || policy.feeds.len() > 16
        || serde_json::from_slice::<Value>(raw)? != serde_json::to_value(&policy)?
    {
        return Err(invalid());
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut runners = std::collections::BTreeSet::new();
    policy
        .feeds
        .into_iter()
        .map(|f| {
            if !key(&f.feed_id)
                || !ids.insert(f.feed_id.clone())
                || !runners.insert(f.runner.clone())
                || !cells_core::compute::label(&f.runner)
                || f.runner == "operator"
                || linked(roster, &f.runner) != Some(&f.owner)
            {
                return Err(invalid());
            }
            // Link history to both enrolled identities. The validated activation
            // calendar may rotate leaves, but replacing a root pin needs a new ID.
            let mut digest = Sha256::new();
            digest.update(b"cells/runner-events/identity/v1");
            for actor in [&f.runner, &f.owner] {
                let der = pins
                    .get(&format!("api-{actor}"))
                    .filter(|p| !p.is_empty())
                    .ok_or_else(invalid)?;
                digest.update(Sha256::digest(der));
            }
            Ok(Enrollment {
                feed_id: f.feed_id,
                runner: f.runner,
                owner: f.owner,
                binding: digest.finalize().into(),
            })
        })
        .collect()
}

pub(super) fn configure(hub: &Hub, accounts: &Accounts) -> io::Result<()> {
    let raw = identities::policy_file(&hub.state, "runner-events.json")?;
    let Some(writer) = &hub.writer else {
        return if raw.is_none() {
            Ok(())
        } else {
            Err(fail("runner events require PostgreSQL"))
        };
    };
    let feeds = raw
        .map(|bytes| {
            parse(
                &bytes,
                &writer.event_ledger()?,
                &accounts.roster,
                &accounts.initial,
            )
        })
        .transpose()?;
    writer.configure_event_feeds(feeds.as_deref())
}

fn query(path: &str) -> Option<(&str, u64, usize)> {
    let (cursor, raw_limit) = path.strip_prefix(PREFIX)?.split_once('/')?;
    let (feed, _) = cursor.split_once('.')?;
    let after = position(cursor, feed)?;
    let limit: usize = raw_limit.parse().ok()?;
    ((1..=LIMIT).contains(&limit) && limit.to_string() == raw_limit).then_some((feed, after, limit))
}

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    head: &hyper::http::request::Parts,
    body: &[u8],
) -> Answer {
    let Some(owner) = linked(roster, actor) else {
        return denied();
    };
    let Some((feed, after, limit)) = query(head.uri.path()) else {
        return bad();
    };
    if head.method != "GET"
        || !body.is_empty()
        || head.headers.contains_key("idempotency-key")
        || head.headers.contains_key("last-event-id")
    {
        return bad();
    }
    let Some(writer) = &hub.writer else {
        return failed();
    };
    match writer.read_events(actor, owner, feed, after, limit) {
        Ok(Some(page)) => reply(200, json!(page)),
        // No indication of whether a foreign or superseded feed exists.
        Ok(None) => denied(),
        Err(_) => failed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const LEDGER: &str = "a123456789abcdef0123456789abcdef";
    fn sample() -> (Roster, BTreeMap<String, Vec<u8>>) {
        let roster: Roster = serde_json::from_value(json!({
            "member":{"role":"member","kind":"user","quota":0},
            "runner":{"role":"runner","kind":"service","quota":1,"compute_owner":"member"}
        }))
        .unwrap();
        (
            roster,
            BTreeMap::from([
                ("api-member".into(), vec![1]),
                ("api-runner".into(), vec![2]),
            ]),
        )
    }

    #[test]
    fn only_canonical_scoped_pages() {
        for (a, n) in [(0, 1), (399, 32)] {
            assert_eq!(query(&format!("{PREFIX}{ID}.{a}/{n}")), Some((ID, a, n)));
        }
        for suffix in [
            "0/0",
            "0/33",
            "01/1",
            "0/01",
            "1/+1",
            "2/1/",
            "-1/1",
            "9007199254740992/1",
            "1/1/2",
            "0/1?",
        ] {
            assert!(
                query(&format!("{PREFIX}{ID}.{suffix}")).is_none(),
                "{suffix}"
            );
        }
    }

    #[test]
    fn requires_the_exact_pair_and_pins() {
        let (mut roster, mut pins) = sample();
        let input =
            json!({"version":1,"ledger_id":LEDGER,"feeds":[{"feed_id":ID,"runner":"runner","owner":"member"}]})
                .to_string();
        let binding = |r: &Roster, p: &BTreeMap<String, Vec<u8>>| {
            parse(input.as_bytes(), LEDGER, r, p).map(|v| v[0].binding)
        };
        let before = binding(&roster, &pins).unwrap();
        assert!(parse(input.as_bytes(), ID, &roster, &pins).is_err());
        pins.insert("api-runner".into(), vec![3]);
        let replaced = binding(&roster, &pins).unwrap();
        assert_ne!(before, replaced);
        pins.insert("api-member".into(), vec![4]);
        assert_ne!(replaced, binding(&roster, &pins).unwrap());
        let mut wrong = roster.clone();
        wrong.get_mut("runner").unwrap().kind = "user".into();
        assert!(binding(&wrong, &pins).is_err());
        wrong = roster.clone();
        wrong.get_mut("member").unwrap().role = Role::Viewer;
        assert!(binding(&wrong, &pins).is_err());
        roster.get_mut("runner").unwrap().compute_owner = None;
        assert!(binding(&roster, &pins).is_err());
    }

    #[test]
    fn closed_enrollment_file() {
        let (roster, pins) = sample();
        let feed = json!({"feed_id":ID,"runner":"runner","owner":"member"});
        for data in [
            json!([1, LEDGER, [feed]]),
            json!({"version":1,"ledger_id":LEDGER,"feeds":[[ID,"runner","member"]]}),
            json!({"version":1,"ledger_id":LEDGER,"feeds":[feed,feed]}),
            json!({"version":2,"ledger_id":LEDGER,"feeds":[]}),
            json!({"version":1,"ledger_id":LEDGER,"feeds":[feed],"after":0}),
            json!({"version":1,"feeds":[feed]}),
        ] {
            assert!(parse(data.to_string().as_bytes(), LEDGER, &roster, &pins).is_err());
        }
        assert!(parse(br#"{"version":2,"version":1,"ledger_id":"a123456789abcdef0123456789abcdef","feeds":[]}"#, LEDGER, &roster, &pins).is_err());
        assert!(
            parse(
                json!({"version":1,"ledger_id":LEDGER,"feeds":[]})
                    .to_string()
                    .as_bytes(),
                LEDGER,
                &roster,
                &pins
            )
            .unwrap()
            .is_empty()
        );
    }
}
