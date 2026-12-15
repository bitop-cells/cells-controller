use super::*;
use serde::de::{
    self, DeserializeSeed, Deserializer, MapAccess, Visitor, value::MapAccessDeserializer,
};
use std::{collections::btree_map::Entry, fmt, marker::PhantomData};

#[cfg(any(feature = "schedules", feature = "handoff", feature = "project-reader"))]
pub(super) fn digest(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    Sha256::digest(data)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            write!(out, "{byte:02x}").expect("writing to String");
            out
        })
}

#[cfg(any(
    feature = "containers",
    feature = "renewal",
    feature = "schedules",
    feature = "events",
    feature = "budgets",
    feature = "project-reader",
    feature = "handoff"
))]
pub(super) use files::policy_file;
#[cfg(all(test, feature = "budgets"))]
pub(super) use files::{MAX_BYTES, trusted};

#[cfg(any(
    feature = "containers",
    feature = "renewal",
    feature = "schedules",
    feature = "events",
    feature = "budgets",
    feature = "project-reader",
    feature = "handoff"
))]
mod files {
    use super::*;
    use std::{io::Read, os::unix::fs::MetadataExt};

    pub(in crate::api) const MAX_BYTES: u64 = 16 * 1024;

    pub(in crate::api) fn trusted(meta: &fs::Metadata, owner: u32) -> bool {
        meta.is_file()
            && meta.nlink() == 1
            && meta.mode() & 0o7777 == 0o600
            && meta.uid() == owner
            && meta.len() <= MAX_BYTES
    }

    pub(in crate::api) fn policy_file(dir: &Path, name: &str) -> io::Result<Option<Vec<u8>>> {
        let path = dir.join(name);
        // In the trusted state directory, reject links and special files before
        // open, which could otherwise block on a FIFO without a writer.
        let entry = match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
            Ok(meta) => meta,
        };
        let owner = dir.metadata()?.uid();
        if !trusted(&entry, owner) {
            return Err(fail("unsafe or oversized policy file"));
        }
        let file = fs::File::open(path)?;
        let mut bytes = Vec::new();
        (&file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        let meta = file.metadata()?;
        if bytes.len() as u64 > MAX_BYTES
            || !trusted(&meta, owner)
            || (entry.dev(), entry.ino()) != (meta.dev(), meta.ino())
        {
            return Err(fail("unsafe or oversized policy file"));
        }

        Ok(Some(bytes))
    }
}

struct Unique<S> {
    limit: usize,
    seed: S,
}

impl<'de, S: Copy + DeserializeSeed<'de>> Visitor<'de> for Unique<S> {
    type Value = BTreeMap<String, S::Value>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object with unique identity names")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut entries = BTreeMap::new();
        while let Some(name) = map.next_key::<String>()? {
            if entries.len() >= self.limit {
                return Err(de::Error::custom("too many accounts"));
            }
            let Entry::Vacant(slot) = entries.entry(name) else {
                return Err(de::Error::custom("duplicate identity"));
            };
            slot.insert(map.next_value_seed(self.seed)?);
        }
        Ok(entries)
    }
}

fn unique<'de, S: Copy + DeserializeSeed<'de>>(
    bytes: &'de [u8],
    limit: usize,
    seed: S,
) -> io::Result<BTreeMap<String, S::Value>> {
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let entries = input.deserialize_map(Unique { limit, seed })?;
    input.end()?;
    Ok(entries)
}

// Require an object, then let Account see every field, including repeats.
#[derive(Clone, Copy)]
struct AccountObject;

impl<'de> DeserializeSeed<'de> for AccountObject {
    type Value = Account;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Account, D::Error> {
        input.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for AccountObject {
    type Value = Account;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an account object")
    }

    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Account, M::Error> {
        Account::deserialize(MapAccessDeserializer::new(map))
    }
}

pub(super) fn decode(bytes: &[u8]) -> io::Result<Roster> {
    unique(bytes, 32, AccountObject)
}

pub(super) fn validate_calendar(
    bytes: &[u8],
    initial: &BTreeMap<String, Vec<u8>>,
) -> io::Result<()> {
    type Generations = Vec<(u64, Vec<u8>)>;
    let calendar = unique(bytes, usize::MAX, PhantomData::<Generations>)?;
    if calendar.values().any(|entries| {
        entries.is_empty()
            || entries.len() > 16
            || entries.windows(2).any(|w| w[0].0 >= w[1].0)
            || entries
                .iter()
                .any(|(_, der)| der.is_empty() || der.len() > 4096)
    }) {
        return Err(fail("invalid certificate schedule"));
    }

    let rotations = calendar
        .iter()
        .flat_map(|(name, entries)| entries.iter().map(move |(_, der)| (name, der)));
    let mut owners = BTreeMap::new();
    for (name, der) in initial.iter().chain(rotations) {
        if owners.insert(der, name).is_some_and(|other| other != name) {
            return Err(fail("duplicate role pin"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMBER: &str = r#"{"role":"member","kind":"user","quota":0}"#;

    #[test]
    fn requires_unique_names_and_account_objects() {
        for name in ["alice", r"a\u006cice"] {
            let raw = format!(r#"{{"alice":{MEMBER},"{name}":{MEMBER}}}"#);
            assert!(decode(raw.as_bytes()).is_err());
        }
        for bad in [
            r#"[]"#,
            r#"{"alice":["member","user",0]}"#,
            r#"{"alice":{"role":"member","kind":"user","quota":0,"qu\u006fta":1}}"#,
            r#"{}{}"#,
        ] {
            assert!(decode(bad.as_bytes()).is_err(), "{bad}");
        }
        let raw = br#" {"a\u006cice":{"quota":0,"kind":"user","role":"member"},
            "agent":{"role":"runner","kind":"service","quota":1,"compute_owner":"alice"}} "#;
        let accounts = decode(raw).unwrap();
        assert!(accounts.contains_key("alice"));
        assert_eq!(accounts["agent"].compute_owner.as_deref(), Some("alice"));
    }

    #[test]
    fn allows_up_to_32_accounts() {
        let entries = (0..33)
            .map(|i| format!(r#""u{i}":{MEMBER}"#))
            .collect::<Vec<_>>();
        let parse = |n: usize| decode(format!("{{{}}}", entries[..n].join(",")).as_bytes());
        assert!(parse(0).unwrap().is_empty());
        assert_eq!(parse(32).unwrap().len(), 32);
        assert!(parse(33).is_err());
    }

    #[test]
    fn certificates_can_repeat_only_for_the_same_identity() {
        let mut pins = BTreeMap::from([("a".into(), vec![1]), ("b".into(), vec![2])]);
        let valid = br#"{"a":[[0,[1]],[10,[3]]],"extra":[[20,[4]]]}"#;
        validate_calendar(valid, &pins).unwrap();
        for bad in [
            r#"{"a":[[0,[3]]],"\u0061":[[10,[4]]]}"#,
            r#"{"a":[[0,[3]],[10,[2]]]}"#,
            r#"{"a":[[0,[3]],[10,[4]]],"b":[[20,[3]]]}"#,
            r#"{"extra":[[10,[1]]]}"#,
        ] {
            assert!(validate_calendar(bad.as_bytes(), &pins).is_err(), "{bad}");
        }
        pins.insert("c".into(), vec![1]);
        assert!(validate_calendar(b"{}", &pins).is_err());
    }

    #[test]
    fn enforces_calendar_shape_and_limits() {
        let pins = BTreeMap::new();
        for bad in [
            r#"[]"#,
            r#"{}{}"#,
            r#"{"a":[]}"#,
            r#"{"a":[[0,[]]]}"#,
            r#"{"a":[[0,[256]]]}"#,
            r#"{"a":[[0,[1],2]]}"#,
            r#"{"a":[[1,[1]],[1,[2]]]}"#,
            r#"{"a":[[2,[1]],[1,[2]]]}"#,
        ] {
            assert!(validate_calendar(bad.as_bytes(), &pins).is_err(), "{bad}");
        }
        let check = |count, size| {
            let entries: Vec<_> = (0..count).map(|i| (i, vec![1u8; size])).collect();
            let bytes = serde_json::to_vec(&BTreeMap::from([("a", entries)])).unwrap();
            validate_calendar(&bytes, &pins)
        };
        check(16, 1).unwrap();
        check(1, 4096).unwrap();
        assert!(check(17, 1).is_err());
        assert!(check(1, 4097).is_err());
    }
}
