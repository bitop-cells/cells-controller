//! The server and legacy Mac transport share a single command dispatcher.
use crate::{fleet::choose, store::Store as Controller};
use cells_core::{
    Host, Isolation, Reason,
    compute::Launch,
    preview::{Assessment, Constraint, Decision},
};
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
fn target(v: &Value) -> std::result::Result<Host, Constraint> {
    let missing = Constraint::InventoryUnavailable;
    if !v["error"].is_null() {
        return Err(missing);
    }
    let supports = v["supports"].as_array().ok_or(missing)?;
    if !supports.iter().all(Value::is_string) {
        return Err(missing);
    }
    Ok(Host {
        id: v["host"].as_str().ok_or(missing)?.into(),
        accepting: v["accepting"].as_bool().ok_or(missing)?,
        supports: supports
            .iter()
            .filter(|s| *s == "microvm")
            .map(|_| Isolation::Microvm)
            .collect(),
        available: serde_json::from_value(v["available"].clone()).map_err(|_| missing)?,
    })
}
fn targets(views: &[Value], project: bool) -> Vec<Host> {
    views
        .iter()
        .filter(|v| !project || (v["project_host"].is_string() && v["project_host"] == v["host"]))
        .filter_map(|v| target(v).ok())
        .collect()
}
fn inventory(c: &mut Controller, host: &str, response: Value) -> Result<Vec<Value>> {
    let mut items = response
        .as_array()
        .ok_or_else(|| error("bad inventory"))?
        .clone();
    let mut records = Vec::new();
    for item in &mut items {
        // A list only reconciles its authenticated host. Validate the
        // entire response before it can remove even one old assignment.
        if item.get("host").is_some_and(|reported| reported != host) || item.get("error").is_some()
        {
            return Err(error("bad inventory"));
        }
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

fn delete_receipt(id: &str, host: &str, reply: Result<Value>) -> Result<Value> {
    if reply.as_ref().is_err_and(crate::rejection::delete_refused) {
        return reply;
    }
    // Accounting reads identity even from errors. Keep only the routed host on failure.
    reply
        .ok()
        .filter(|v| {
            v["id"] == id
                && v["state"] == "deleted"
                && v["disk_removed"] == true
                && v["unit_removed"] == true
                && v.get("error").is_none()
                && v.get("host").is_none_or(|h| h == host)
        })
        .ok_or_else(|| json!({"error":"unconfirmed delete","host":host}))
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
    /// Never run list (which reconciles assignments), reserve a name, or disclose
    /// worker-supplied text. A missing report cannot establish a capacity denial.
    pub fn preview(&self, spec: &Launch, sites: Option<&crate::sites::Sites>) -> Assessment {
        let Ok((_, private)) = crate::sites::select(
            &["create", "preview", "--trust", "private"],
            self.hosts,
            None,
            sites,
        ) else {
            return Assessment::blocked(Constraint::NoPrivateSite);
        };
        let views = self.inspect(&private);
        let mut reasons = std::collections::BTreeSet::new();
        let mut candidates = Vec::new();
        for (alias, v) in private.iter().zip(views) {
            match target(&v) {
                Ok(h) if &h.id == alias => candidates.push(h),
                Ok(_) => {
                    reasons.insert(Constraint::InventoryUnavailable);
                }
                Err(reason) => {
                    reasons.insert(reason);
                }
            }
        }
        let cell = crate::fleet::placement_spec(spec);
        let Ok(plan) = cells_core::plan(&cell, &candidates) else {
            return Assessment::unknown();
        };
        if plan.proposed_host.is_some() {
            return Assessment {
                decision: Decision::Fits,
                reasons: vec![],
            };
        }
        for reason in plan.evaluations.into_iter().flat_map(|e| e.reasons) {
            reasons.insert(match reason {
                Reason::InsufficientCpu => Constraint::InsufficientCpu,
                Reason::InsufficientMemory => Constraint::InsufficientMemory,
                Reason::InsufficientScratch => Constraint::InsufficientScratch,
                Reason::NotAccepting => Constraint::NotAccepting,
                Reason::UnsupportedIsolation => Constraint::UnsupportedIsolation,
            });
        }
        let decision = if reasons.contains(&Constraint::InventoryUnavailable) {
            Decision::Unknown
        } else {
            Decision::Blocked
        };
        Assessment {
            decision,
            reasons: reasons.into_iter().collect(),
        }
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
                let candidates = targets(
                    &views,
                    spec.as_ref().is_some_and(|s| s.network == "project"),
                );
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
                let reply = (self.send)(target, args);
                if *cmd == "delete" {
                    let receipt = delete_receipt(id, target, reply)?;
                    Controller::open(dir)
                        .map_err(error)?
                        .deleted(id, target)
                        .map_err(error)?;
                    receipt
                } else {
                    reply?
                }
            }
            _ => return Err(error("invalid fleet operation")),
        };
        Ok(answer)
    }
}

#[cfg(test)]
mod delete_tests {
    use super::*;

    const ID: &str = "c-0123456789abcdef0123456789abcdef";

    fn receipt() -> Value {
        json!({"id":ID,"state":"deleted","disk_removed":true,"unit_removed":true})
    }

    #[test]
    fn only_complete_receipts_confirm_the_requested_delete() {
        let check = |reply| delete_receipt(ID, "worker", reply);
        assert_eq!(check(Ok(receipt())), Ok(receipt()));
        for reason in ["stale Cell generation", "delete not sent"] {
            let refusal = Err(error(reason));
            assert_eq!(check(refusal.clone()), refusal);
        }
        let reject = |reply| {
            assert_eq!(
                check(reply),
                Err(json!({"error":"unconfirmed delete","host":"worker"}))
            );
        };
        reject(Ok(Value::Null));
        reject(Err(receipt()));
        reject(Err(json!({"error":"stale Cell generation","id":ID})));
        let failure = json!({"error":"private detail","id":"c-other","host":"other"});
        reject(Err(failure));
        for field in ["id", "state", "disk_removed", "unit_removed"] {
            let mut v = receipt();
            v.as_object_mut().unwrap().remove(field);
            reject(Ok(v));
        }
        for (field, value) in [
            ("id", json!("c-0123456789abcdef0123456789abcdee")),
            ("id", json!(format!("{ID}@7"))),
            ("id", json!(123)),
            ("state", json!("stopped")),
            ("host", json!("other")),
            ("error", json!("private detail")),
            ("error", Value::Null),
            ("disk_removed", json!(false)),
            ("unit_removed", json!(false)),
            ("disk_removed", json!("true")),
            ("unit_removed", json!(1)),
        ] {
            let mut v = receipt();
            v[field] = value;
            reject(Ok(v));
        }
    }

    #[test]
    fn contradictory_inventory_preserves_the_whole_assignment() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Controller::Local(crate::fleet::Controller::open(dir.path()).unwrap());
        let current = json!({"name":"demo","id":ID,"host":"worker"});
        inventory(&mut store, "worker", json!([current])).unwrap();
        for field in [
            json!({"host":"other"}),
            json!({"host":null}),
            json!({"error":"failed"}),
        ] {
            let mut bad = field;
            bad["id"] = json!("c-0123456789abcdef0123456789abcdee");
            bad["name"] = json!("second");
            let response =
                json!([{"name":"replacement","id":"c-22222222222222222222222222222222"},bad]);
            assert!(inventory(&mut store, "worker", response).is_err());
            assert_eq!(store.destination(ID).unwrap().as_deref(), Some("worker"));
            assert_eq!(store.assigned("replacement").unwrap(), None);
        }
    }

    #[cfg(not(feature = "pg"))]
    #[test]
    fn qualified_delete_keeps_the_assignment_until_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let store = || Controller::open(dir.path()).unwrap();
        store()
            .observe("worker", &[("demo".into(), ID.into())])
            .unwrap();
        let hosts = ["other".into(), "worker".into()];
        let reference = format!("{ID}@7");
        let args = ["delete", reference.as_str()];
        let execute = |reply: &Value| {
            let send = |host: &str, cmd: &[&str]| {
                assert_eq!(host, "worker");
                assert_eq!(cmd, args);
                Ok(reply.clone())
            };
            Router {
                dir: dir.path(),
                hosts: &hosts,
                send: &send,
                legacy: None,
            }
            .execute(&args, None)
        };
        let mut v = receipt();
        v["host"] = json!("worker");
        v["disk_removed"] = json!(false);
        assert!(execute(&v).is_err());
        assert_eq!(store().destination(ID).unwrap().as_deref(), Some("worker"));
        v["disk_removed"] = json!(true);
        assert_eq!(execute(&v), Ok(v));
        assert_eq!(store().assigned("demo").unwrap(), None);
    }
}

#[cfg(test)]
mod preview_tests {
    use super::*;
    use crate::sites::Sites;

    fn check(memory: u32, offline: bool, trust: &str) -> Assessment {
        let hosts = ["first".to_string(), "other".to_string()];
        let site = |trust: &str| json!({"zone":"a","region":"west","pool":"test","arch":"amd64","trust":trust});
        let sites = Sites::parse(
            &json!({"first":site(trust),"other":site(if offline {"private"} else {"public"})})
                .to_string(),
            &hosts,
        )
        .unwrap();
        let send = |host: &str, cmd: &[&str]| {
            assert_eq!(cmd, ["inspect"]);
            if host == "other" {
                assert!(offline);
                return Err(json!({"error":"sensitive worker detail"}));
            }
            assert_eq!(trust, "private");
            Ok(json!({"host":host,"supports":["microvm"],"accepting":true,
                "available":{"vcpu":1,"memory_mib":memory,"scratch_gib":1}}))
        };
        let router = Router {
            hosts: &hosts,
            dir: Path::new("/unused"),
            send: &send,
            legacy: None,
        };
        let spec = Launch::parse("preview", &["--class", "nano"]).unwrap();
        assert_eq!(
            router.preview(&spec, None),
            Assessment::blocked(Constraint::NoPrivateSite)
        );
        router.preview(&spec, Some(&sites))
    }

    #[test]
    fn invalid_worker_fields_are_never_a_capacity_denial() {
        let mut row = json!({"host":"worker","supports":["microvm"],"available":cells_core::compute::POOL,"accepting":true});
        for k in ["supports", "host", "available", "accepting"] {
            let field = row[k].take();
            assert_eq!(target(&row).unwrap_err(), Constraint::InventoryUnavailable);
            row[k] = field;
        }
    }
    #[test]
    fn private_sites_and_overhead_are_mandatory() {
        assert_eq!(
            check(768, false, "public"),
            Assessment::blocked(Constraint::NoPrivateSite)
        );
        assert_eq!(
            check(767, false, "private"),
            Assessment::blocked(Constraint::InsufficientMemory)
        );
        assert_eq!(check(768, false, "private").decision, Decision::Fits);
    }
    #[test]
    fn incomplete_inventory_only_hides_a_negative_conclusion() {
        assert_eq!(check(768, true, "private").decision, Decision::Fits);
        assert_eq!(
            json!(check(767, true, "private")),
            json!({"decision":"unknown","reasons":["inventory_unavailable","insufficient_memory"]})
        );
    }
}

#[test]
fn project_placement_requires_an_approved_host() {
    let view = json!({"host":"worker","accepting":true,"available":cells_core::compute::POOL,"supports":["microvm"]});
    let mut wrong = view.clone();
    wrong["project_host"] = json!("other");
    let mut ok = view.clone();
    ok["project_host"] = json!("worker");
    let hosts = [view, wrong, ok];
    assert_eq!(targets(&hosts, false).len(), 3);
    assert_eq!(targets(&hosts, true).len(), 1);
}
