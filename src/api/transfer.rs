//! Map the authenticated HTTPS body to an existing, generation-fenced guest transfer.
use super::{Role, valid_id};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::Value;

const MAX: u64 = 8 * 1024 * 1024;
use cells_controller::pg::TRANSFER_CHUNK as CHUNK;

pub(super) fn body_limit(role: &Role, method: &str, path: &str) -> usize {
    if method == "POST"
        && matches!(role, Role::Runner | Role::Operator)
        && path
            .strip_prefix("/v1/cells/")
            .and_then(|s| {
                s.strip_suffix("/put")
                    .or_else(|| s.strip_suffix("/put-receipt"))
            })
            .is_some_and(valid_id)
    {
        66 * 1024
    } else {
        16384
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Download {
    generation: u64,
    name: String,
    offset: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    generation: u64,
    name: String,
    offset: u64,
    size: u64,
    sha256: String,
    data: String,
}

pub(super) fn command(op: &str, id: &str, body: Value) -> Option<Vec<String>> {
    let (generation, name, offset, rest) = match op {
        "put" => {
            let u: Upload = serde_json::from_value(body).ok()?;
            if u.size > MAX
                || u.offset > u.size
                || (u.size > 0 && u.offset == u.size)
                || u.sha256.len() != 64
                || !u
                    .sha256
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                || u.data.len() > 65536
                || STANDARD.decode(&u.data).ok()?.len()
                    != (u.size - u.offset).min(CHUNK as u64) as usize
            {
                return None;
            }
            (
                u.generation,
                u.name,
                u.offset,
                vec![u.size.to_string(), u.sha256, u.data],
            )
        }
        "get" => {
            let d: Download = serde_json::from_value(body).ok()?;
            (d.generation, d.name, d.offset, vec![])
        }
        _ => return None,
    };
    if generation == 0
        || offset > MAX
        || !offset.is_multiple_of(CHUNK as u64)
        || name.is_empty()
        || name.len() > 128
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
    {
        return None;
    }
    let mut args = vec![
        op.to_owned(),
        format!("{id}@{generation}"),
        name,
        offset.to_string(),
    ];
    args.extend(rest);
    Some(args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn fixed_arguments_and_offsets() {
        let get = json!({"generation":1,"name":"result.txt","offset":0});
        assert_eq!(
            command("get", "id", get.clone()).unwrap(),
            ["get", "id@1", "result.txt", "0"]
        );
        let mut put = get.clone();
        put["size"] = json!(3);
        put["sha256"] = json!("a".repeat(64));
        put["data"] = json!("YWJj");
        assert_eq!(command("put", "id", put.clone()).unwrap().len(), 7);
        assert!(command("get", "id", put.clone()).is_none());
        assert!(command("put", "id", get).is_none());
        for (field, v) in [
            ("offset", json!(1)),
            ("offset", json!(u64::MAX)),
            ("name", json!("../path")),
            ("name", json!(".hidden")),
            ("generation", json!(0)),
            ("host", json!("other")),
            ("size", json!(4)),
            ("data", json!("%%%")),
            ("sha256", json!("bad")),
        ] {
            let mut changed = put.clone();
            changed[field] = v;
            assert!(command("put", "id", changed).is_none(), "{field}");
        }
        let path = format!("/v1/cells/c-{}/put", "a".repeat(32));
        assert_eq!(body_limit(&Role::Runner, "POST", &path), 66 * 1024);
        assert_eq!(body_limit(&Role::Runner, "POST", "/v1/cells"), 16384);
        assert_eq!(body_limit(&Role::Manager, "POST", &path), 16384);
        let lookup = format!("{path}-receipt");
        assert_eq!(body_limit(&Role::Runner, "POST", &lookup), 66 * 1024);
        assert_eq!(body_limit(&Role::Manager, "POST", &lookup), 16384);
    }
}
