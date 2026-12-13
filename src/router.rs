//! The server and legacy Mac transport share a single command dispatcher.
use crate::{fleet::choose, store::Store as Controller};
use cells_core::{Host, Isolation, compute::Launch};
use serde_json::{Value, json};
use std::{path::Path, thread};
type Result<T> = std::result::Result<T, Value>;
fn error(e: impl ToString) -> Value {
    json!({"error":e.to_string()})
}
type Transport<'a> = dyn Fn(&str, &[&str]) -> Result<Value> + Sync + 'a;
pub struct Router<'a> {
    pub dir: &'a Path,
    pub hosts: &'a [String],
    pub send: &'a Transport<'a>,
    pub legacy: Option<&'a Transport<'a>>,
}
fn targets(views: &[Value]) -> Vec<Host> {
    views
        .iter()
        .filter_map(|v| {
            if !v["supports"].as_array()?.iter().any(|s| s == "microvm") {
                return None;
            }
            Some(Host {
                id: v["host"].as_str()?.into(),
                accepting: v["accepting"].as_bool()?,
                supports: vec![Isolation::Microvm],
                available: serde_json::from_value(v["available"].clone()).ok()?,
            })
        })
        .collect()
}
fn inventory(c: &mut Controller, host: &str, response: Value) -> Result<Vec<Value>> {
    let mut items = response
        .as_array()
        .ok_or_else(|| error("bad inventory"))?
        .clone();
    let mut records = Vec::new();
    for item in &mut items {
        let name = item["name"].as_str().ok_or_else(|| error("missing name"))?;
        let id = item["id"].as_str().ok_or_else(|| error("missing ID"))?;
        records.push((name.to_owned(), id.to_owned()));
        item["host"] = json!(host);
    }
    c.observe(host, &records).map_err(error)?;
    Ok(items)
}
fn require_alias(hosts: &[String], host: &str) -> Result<()> {
    if !hosts.iter().any(|h| h == host) {
        return Err(error("host not in fleet"));
    }
    Ok(())
}

impl Router<'_> {
    fn fanout<'a>(&self, hosts: &'a [String], args: &[&str]) -> Vec<(&'a str, Result<Value>)> {
        thread::scope(|scope| {
            let jobs: Vec<_> = hosts
                .iter()
                .map(|h| (h.as_str(), scope.spawn(move || (self.send)(h, args))))
                .collect();
            jobs.into_iter()
                .map(|(h, j)| (h, j.join().unwrap_or_else(|_| Err(error("worker failed")))))
                .collect()
        })
    }
    fn inspect(&self, hosts: &[String]) -> Vec<Value> {
        self.fanout(hosts, &["inspect"])
            .into_iter()
            .map(|(alias, answer)| {
                answer
                    .unwrap_or_else(|e| json!({"host":alias,"accepting":false,"error":e["error"]}))
            })
            .collect()
    }
    pub fn execute(&self, args: &[&str], explicit: Option<&str>) -> Result<Value> {
        let hosts = self.hosts;
        if let Some(h) = explicit {
            require_alias(hosts, h)?;
        }
        let selected = explicit.map_or_else(|| hosts.to_vec(), |h| vec![h.to_owned()]);
        let answer = match args {
            ["hosts"] | ["capacity"] => json!(self.inspect(&selected)),
            ["host", op @ ("inspect" | "drain" | "resume"), alias] if explicit.is_none() => {
                require_alias(hosts, alias)?;
                (self.send)(alias, &[op])?
            }
            ["image", "list"] => (self.send)(&selected[0], args)?,
            ["snapshot", "list"] => {
                let mut result = vec![];
                for (host, reply) in self.fanout(&selected, args) {
                    for mut item in reply?
                        .as_array()
                        .ok_or_else(|| error("invalid snapshots"))?
                        .clone()
                    {
                        item["host"] = json!(host);
                        result.push(item);
                    }
                }
                json!(result)
            }
            ["snapshot", "delete", _] => (self.send)(
                explicit.ok_or_else(|| error("pin snapshot owner with --host"))?,
                args,
            )?,
            ["list"] => {
                let mut c = Controller::open(self.dir).map_err(error)?;
                let mut all = vec![];
                for (host, reply) in self.fanout(&selected, args) {
                    let values = reply.map_err(
                        |e| json!({"error":"incomplete_inventory","host":host,"reason":e["error"]}),
                    )?;
                    all.extend(inventory(&mut c, host, values)?);
                }
                // Legacy single-slot demos use a separate directory.
                if let Some(legacy) = self.legacy {
                    for h in &selected {
                        let response = legacy(h, &["list"])?;
                        for mut item in response
                            .as_array()
                            .ok_or_else(|| error("bad pilot inventory"))?
                            .clone()
                        {
                            item["host"] = json!(h);
                            all.push(item)
                        }
                    }
                }
                json!(all)
            }
            ["create" | "run", _, ..] | ["clone", _, _, ..] => {
                let mut c = Controller::open(self.dir).map_err(error)?;
                let (name, spec) = if args[0] == "clone" {
                    if explicit.is_none() {
                        return Err(error("pin snapshot owner with --host"));
                    }
                    (args[2], None)
                } else {
                    (
                        args[1],
                        Some(Launch::parse(args[1], &args[2..]).map_err(error)?),
                    )
                };
                if let Some(owner) = c.assigned(name).map_err(error)? {
                    require_alias(hosts, &owner)?;
                    inventory(&mut c, &owner, (self.send)(&owner, &["list"])?)?;
                    if c.assigned(name).map_err(error)?.is_some() {
                        return Err(error("name in use"));
                    }
                }
                let views = self.inspect(&selected);
                let candidates = targets(&views);
                let destination = if let Some(spec) = spec {
                    choose(&spec, &candidates)
                        .ok_or_else(|| json!({"error":"no_eligible_hosts","hosts":views}))?
                } else {
                    &selected[0]
                };
                c.reserve(name, destination).map_err(error)?;
                let reply = (self.send)(destination, args).map_err(|e| {
                    if e["admission_refused"] == true && matches!(args[0], "run" | "create") {
                        json!({"host":destination,"error":e["error"],"admission_refused":true})
                    } else {
                        json!({
                            "host": destination, "error": e["error"],
                            "hint": "Check cells-ctl list before retrying."
                        })
                    }
                })?;
                let id = reply["id"]
                    .as_str()
                    .ok_or_else(|| error("unknown creation outcome"))?;
                c.confirm(name, destination, id).map_err(error)?;
                reply
            }
            [
                cmd @ ("exec" | "status" | "start" | "stop" | "stats" | "delete" | "fetch"
                | "snapshot" | "get" | "put" | "tty"),
                id,
                ..,
            ] if id.starts_with("c-") => {
                let id = id.split_once('@').map_or(*id, |(base, _)| base);
                let dir = self.dir;
                let known = Controller::open(dir)
                    .map_err(error)?
                    .destination(id)
                    .map_err(error)?;
                if let (Some(pin), Some(owner)) = (explicit, &known)
                    && pin != owner
                {
                    return Err(error("host mismatch"));
                }
                let target = explicit
                    .or(known.as_deref())
                    .ok_or_else(|| error("unknown ID; run cells-ctl list to refresh"))?;
                require_alias(hosts, target)?;
                let reply = (self.send)(target, args)?;
                if *cmd == "delete" && reply["id"] == id && reply["state"] == "deleted" {
                    Controller::open(dir)
                        .map_err(error)?
                        .deleted(id, target)
                        .map_err(error)?;
                }
                reply
            }
            _ => return Err(error("invalid fleet operation")),
        };
        Ok(answer)
    }
}
