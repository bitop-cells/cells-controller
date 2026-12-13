//! Site attributes are operator declarations tied to enrolled identities.
//! They are never accepted from the host or passed to a guest.
use cells_core::compute::label;
use serde_json::Value;
use std::{collections::BTreeMap, io};

const KEYS: [&str; 5] = ["region", "zone", "pool", "arch", "trust"];
pub struct Sites(BTreeMap<String, Value>);
impl Sites {
    pub fn parse(input: &str, hosts: &[String]) -> io::Result<Self> {
        let values: BTreeMap<String, Value> = serde_json::from_str(input)?;
        if values.len() != hosts.len()
            || hosts.iter().any(|name| {
                !values
                    .get(name)
                    .and_then(Value::as_object)
                    .is_some_and(|item| {
                        item.len() == KEYS.len()
                            && KEYS.iter().all(|key| {
                                item.get(*key).and_then(Value::as_str).is_some_and(label)
                            })
                    })
            })
        {
            return Err(io::Error::other(
                "site inventory does not match enrolled hosts",
            ));
        }
        Ok(Self(values))
    }
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }
}

/// Preserve the original order for equal-capacity hosts. The host sees only
/// Launch options. In particular, never interpret exec arguments as filters.
pub fn select<'a>(
    args: &[&'a str],
    hosts: &[String],
    pin: Option<&str>,
    sites: Option<&Sites>,
) -> Result<(Vec<&'a str>, Vec<String>), &'static str> {
    let ["run" | "create", _, flags @ ..] = args else {
        return Ok((args.to_vec(), hosts.to_vec()));
    };
    let mut query = BTreeMap::new();
    let mut forward = args[..2].to_vec();
    for pair in flags.chunks(2) {
        let [key, val] = pair else {
            return Err("missing flag value");
        };
        if let Some(k) = key.strip_prefix("--").filter(|k| KEYS.contains(k)) {
            if !label(val) || query.insert(k, *val).is_some() {
                return Err("invalid or repeated placement filter");
            }
        } else {
            forward.extend_from_slice(pair)
        }
    }
    if sites.is_none() && query.is_empty() {
        return Ok((forward, hosts.to_vec()));
    }
    // Unqualified workloads must not land on a lower-trust site.
    query.entry("trust").or_insert("private");
    let sites = sites.ok_or("placement inventory is not configured")?;
    let selected: Vec<_> = hosts
        .iter()
        .filter(|name| {
            pin.is_none_or(|p| p == name.as_str())
                && sites
                    .get(name)
                    .is_some_and(|s| query.iter().all(|(k, v)| s[*k] == *v))
        })
        .cloned()
        .collect();
    if selected.is_empty() {
        return Err("no enrolled host matches placement filters");
    }
    Ok((forward, selected))
}

#[cfg(test)]
mod tests {
    use super::*;
    const SITES: &str = r#"{"east":{"region":"home","zone":"a","pool":"dev","arch":"amd64","trust":"private"},"west":{"region":"away","zone":"b","pool":"dev","arch":"amd64","trust":"private"}}"#;
    #[test]
    fn filters_are_mandatory_and_never_reach_agent() {
        let hosts = ["east".to_string(), "west".to_string()];
        assert!(Sites::parse(SITES, &hosts[..1]).is_err());
        assert!(Sites::parse(&SITES.replace("private", "INVALID"), &hosts).is_err());
        let sites = Sites::parse(SITES, &hosts).unwrap();
        let args = [
            "run", "test", "--region", "home", "--cpu", "1", "--trust", "private",
        ];
        let (forward, selected) = select(&args, &hosts, None, Some(&sites)).unwrap();
        assert_eq!(selected, ["east"]);
        assert_eq!(forward, ["run", "test", "--cpu", "1"]);
        assert!(select(&args, &hosts, Some("west"), Some(&sites)).is_err());
        assert!(select(&args, &hosts, None, None).is_err());
        for args in [
            vec!["create", "test", "--pool", "prod"],
            vec!["run", "test", "--zone", "a", "--zone", "a"],
            vec!["run", "test", "--arch", "arm64"],
            vec!["run", "test", "--trust", "*"],
        ] {
            assert!(select(&args, &hosts, None, Some(&sites)).is_err())
        }
        let exec = ["exec", "c-id", "--region"];
        assert_eq!(select(&exec, &hosts, None, Some(&sites)).unwrap().0, exec);
    }
}
