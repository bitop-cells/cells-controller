//! Internet-connected sandboxes for explicitly approved dedicated runners.
//! The approval is roster policy. The launch network is a ledger record, so
//! a later withdrawal also covers guests that already exist.
use super::*;

pub(super) const NETWORK: &str = "internet";

/// The only internet launch a non-operator may request: an approved runner's
/// immediate Ubuntu run on a private AMD64 site within its normal limits,
/// named after its idempotency key.
pub(super) fn launch_allowed(
    account: &Account,
    key: &str,
    name: &str,
    start: bool,
    request: &serde_json::Map<String, Value>,
    spec: &Launch,
) -> bool {
    account.internet_runner()
        && spec.network == NETWORK
        && keyed_sandbox(key, name, start, request, spec)
}

/// The shape every restricted-network launch by a non-operator must have:
/// immediate, Ubuntu, private AMD64, runner limits, named after its key.
/// The caller checks the network and the matching approval.
pub(super) fn keyed_sandbox(
    key: &str,
    name: &str,
    start: bool,
    request: &serde_json::Map<String, Value>,
    spec: &Launch,
) -> bool {
    valid_hex(key)
        && name == format!("sandbox-{}", &key[..12])
        && start
        && spec.image == "ubuntu:24.04"
        && request.get("arch").is_none_or(|a| a == "amd64")
        && request.get("trust").is_none_or(|t| t == "private")
        && runner_size(spec)
        && spec.lease_seconds <= 3600
}

/// Ownership still applies to every non-fleet caller. A start or exec of a
/// guest whose recorded launch network is internet, inherited from a snapshot
/// or unknown needs the caller's current approval. Stop and delete stay open.
pub(super) fn permits(fleet: bool, approved: bool, guarded: bool, cell: pg::CellAccess) -> bool {
    (fleet || cell.owns) && !(guarded && cell.restricted && !approved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(
        role: Role,
        kind: &str,
        quota: u16,
        owner: Option<&str>,
        net: Option<&str>,
    ) -> Account {
        Account {
            role,
            kind: kind.into(),
            quota,
            compute_owner: owner.map(str::to_owned),
            compute_network: net.map(str::to_owned),
            grant: None,
        }
    }

    fn grant() -> Arc<pg::tasks::Grant> {
        Arc::new(
            serde_json::from_value(json!({
                "owner":"alice","agent":"sub","expires_at":4102444800_i64,
                "plan":{"project":"demo","runner":"agent","revision":"a".repeat(40),
                "sha256":"b".repeat(64),"steps":["test.sh"],"artifacts":[],
                "plan_sha256":"c".repeat(64)}
            }))
            .unwrap(),
        )
    }

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn request(extra: Value) -> (serde_json::Map<String, Value>, Launch) {
        let mut body = json!({"name":"sandbox-0123456789ab","start":true,"image":"ubuntu",
            "network":"internet","class":"nano","ttl":3600});
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                body.as_object_mut().unwrap().remove(k);
            } else {
                body[k] = v.clone();
            }
        }
        let obj = body.as_object().unwrap().clone();
        let mut flags = vec![];
        for (k, v) in &obj {
            if matches!(k.as_str(), "name" | "start" | "arch" | "trust" | "region") {
                continue;
            }
            flags.push(format!("--{k}"));
            flags.push(v.as_str().map_or_else(|| v.to_string(), str::to_owned));
        }
        let flags = flags.iter().map(String::as_str).collect::<Vec<_>>();
        let spec = Launch::parse(obj["name"].as_str().unwrap(), &flags).unwrap();
        (obj, spec)
    }

    #[test]
    fn roster_accepts_only_an_explicit_internet_opt_in_for_a_linked_dedicated_runner() {
        let load = |v: Value| -> Result<Roster, ()> {
            let map: Roster = serde_json::from_value(v).map_err(|_| ())?;
            if map.values().all(Account::valid_for_roster) && validate_compute_owners(&map).is_ok()
            {
                Ok(map)
            } else {
                Err(())
            }
        };
        let alice = json!({"role":"member","kind":"user","quota":0});
        let map = load(json!({"alice":alice,
            "net":{"role":"runner","kind":"service","quota":2,"compute_owner":"alice","compute_network":"internet"},
            "linked":{"role":"runner","kind":"service","quota":2,"compute_owner":"alice"},
            "free":{"role":"runner","kind":"service","quota":2}}))
        .unwrap();
        assert!(map["net"].internet_runner());
        assert!(!map["linked"].internet_runner() && map["linked"].compute_network.is_none());
        assert!(!map["free"].internet_runner());
        // A linked runner is still listed in its member's workspace.
        assert_eq!(workspace_agents("alice", &map).unwrap().len(), 2);

        for bad in [
            json!(null),
            json!(42),
            json!(true),
            json!(["internet"]),
            json!(""),
            json!("Internet"),
            json!("none"),
            json!("private"),
            json!("packages"),
        ] {
            let roster = json!({"alice":alice,
                "r":{"role":"runner","kind":"service","quota":1,"compute_owner":"alice","compute_network":bad}});
            assert!(load(roster).is_err(), "{bad}");
        }
        for bad in [
            // No explicit member link.
            json!({"r":{"role":"runner","kind":"service","quota":1,"compute_network":"internet"}}),
            json!({"alice":alice,"r":{"role":"runner","kind":"user","quota":1,"compute_owner":"alice","compute_network":"internet"}}),
            json!({"alice":alice,"r":{"role":"runner","kind":"service","quota":0,"compute_owner":"alice","compute_network":"internet"}}),
            json!({"alice":alice,"r":{"role":"runner","kind":"service","quota":9,"compute_owner":"alice","compute_network":"internet"}}),
            json!({"alice":alice,"m":{"role":"manager","kind":"user","quota":2,"compute_network":"internet"}}),
            json!({"alice":alice,"m":{"role":"member","kind":"user","quota":0,"compute_network":"internet"}}),
            json!({"alice":alice,"s":{"role":"submitter","kind":"service","quota":0,"compute_network":"internet"}}),
            json!({"alice":alice,"v":{"role":"viewer","kind":"service","quota":0,"compute_network":"internet"}}),
            json!({"r":{"role":"runner","kind":"service","quota":1,"compute_owner":"ghost","compute_network":"internet"}}),
        ] {
            assert!(load(bad.clone()).is_err(), "{bad}");
        }
        // A task grant applied at load removes the dedicated runner, so the roster fails.
        let mut granted = map.clone();
        granted.get_mut("net").unwrap().grant = Some(grant());
        assert!(validate_compute_owners(&granted).is_err());
        assert!(!granted["net"].internet_runner());
    }

    #[test]
    fn identity_advertises_internet_only_for_an_approved_runner() {
        let read = |a: &Account| {
            let answer = tasks::identity(a, "agent");
            assert_eq!(answer.status(), 200);
            let body = futures_body(answer);
            body.get("compute_network").cloned()
        };
        let approved = account(Role::Runner, "service", 2, Some("alice"), Some(NETWORK));
        assert_eq!(read(&approved), Some(json!("internet")));
        let mut granted = approved.clone();
        granted.grant = Some(grant());
        for other in [
            account(Role::Runner, "service", 2, Some("alice"), None),
            account(Role::Runner, "service", 2, None, None),
            account(Role::Runner, "service", 2, None, Some(NETWORK)),
            account(Role::Runner, "user", 2, Some("alice"), Some(NETWORK)),
            account(Role::Runner, "service", 9, Some("alice"), Some(NETWORK)),
            account(Role::Runner, "service", 2, Some("alice"), Some("private")),
            account(Role::Manager, "user", 2, Some("alice"), Some(NETWORK)),
            account(Role::Viewer, "service", 0, None, None),
            granted,
        ] {
            assert!(!other.internet_runner());
            assert_eq!(read(&other), None);
        }
    }

    fn futures_body(answer: Answer) -> Value {
        let bytes = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(answer.into_body().collect())
            .unwrap()
            .to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn launch_needs_an_approved_runner_and_an_immediate_bounded_ubuntu_sandbox() {
        let approved = account(Role::Runner, "service", 2, Some("alice"), Some(NETWORK));
        let (obj, spec) = request(json!({}));
        assert!(launch_allowed(
            &approved,
            KEY,
            "sandbox-0123456789ab",
            true,
            &obj,
            &spec
        ));
        for (extra, ok) in [
            (
                json!({"arch":"amd64","trust":"private","region":"home"}),
                true,
            ),
            (json!({"class":"micro","ttl":15}), true),
            (json!({"arch":"arm64"}), false),
            (json!({"trust":"public"}), false),
            (json!({"class":"small"}), false),
            (json!({"cpu":2}), false),
            (json!({"ttl":3601}), false),
        ] {
            let (obj, spec) = request(extra.clone());
            assert_eq!(
                launch_allowed(&approved, KEY, "sandbox-0123456789ab", true, &obj, &spec),
                ok,
                "{extra}"
            );
        }
        // Not started, not the key's sandbox name, or a malformed key.
        assert!(!launch_allowed(
            &approved,
            KEY,
            "sandbox-0123456789ab",
            false,
            &obj,
            &spec
        ));
        for name in ["sandbox-0123456789ac", "sandbox-0123456789", "demo"] {
            assert!(!launch_allowed(&approved, KEY, name, true, &obj, &spec));
        }
        assert!(!launch_allowed(
            &approved,
            "0123456789AB",
            "sandbox-0123456789AB",
            true,
            &obj,
            &spec
        ));
        // Other networks never take this path.
        let mut offline = spec.clone();
        offline.network = "none".into();
        assert!(!launch_allowed(
            &approved,
            KEY,
            "sandbox-0123456789ab",
            true,
            &obj,
            &offline
        ));
        // Every other identity is refused, including a linked runner without the opt-in.
        let mut granted = approved.clone();
        granted.grant = Some(grant());
        for other in [
            account(Role::Runner, "service", 2, Some("alice"), None),
            account(Role::Runner, "service", 2, None, None),
            account(Role::Manager, "user", 8, None, None),
            account(Role::Manager, "user", 8, Some("alice"), Some(NETWORK)),
            account(Role::Operator, "user", 0, None, None),
            granted,
        ] {
            assert!(!launch_allowed(
                &other,
                KEY,
                "sandbox-0123456789ab",
                true,
                &obj,
                &spec
            ));
        }
        // Core still requires Ubuntu for internet.
        assert!(Launch::parse("sandbox-0123456789ab", &["--network", "internet"]).is_err());
    }

    #[test]
    fn preview_stays_offline() {
        let (_, spec) = request(json!({}));
        assert!(!runner_allowed(&spec));
    }

    #[test]
    fn restart_or_exec_of_a_restricted_guest_needs_current_approval() {
        let cell = |owns, restricted| pg::CellAccess {
            owns,
            restricted,
            project: false,
        };
        // (fleet, approved, guarded, owns, restricted) -> permitted
        for (fleet, approved, guarded, owns, restricted, ok) in [
            // Ordinary guests: unchanged ownership and fleet rights.
            (false, false, true, true, false, true),
            (false, false, false, true, false, true),
            (false, false, true, false, false, false),
            (true, false, true, false, false, true),
            (true, false, false, false, true, true),
            // A withdrawn runner may stop or delete, not start or exec.
            (false, false, false, true, true, true),
            (false, false, true, true, true, false),
            // A manager may not restart an internet guest.
            (true, false, true, false, true, false),
            // The approved owner may; another approved runner may not.
            (false, true, true, true, true, true),
            (false, true, true, false, true, false),
        ] {
            assert_eq!(
                permits(fleet, approved, guarded, cell(owns, restricted)),
                ok,
                "{fleet} {approved} {guarded} {owns} {restricted}"
            );
        }
    }

    #[test]
    fn launch_routing_refuses_every_other_identity_before_dispatch() {
        let hub = Hub {
            hosts: vec![],
            sessions: Default::default(),
            state: Default::default(),
            credentials: Default::default(),
            pins: vec![],
            operator: vec![],
            sites: None,
            writer: None,
            preview_gate: Default::default(),
            #[cfg(feature = "previews")]
            app_previews: Default::default(),
            #[cfg(feature = "member")]
            member_access: Default::default(),
            #[cfg(feature = "lifecycle")]
            lifecycle: Default::default(),
            #[cfg(feature = "policy")]
            policy: Default::default(),
            #[cfg(feature = "snapshots")]
            snapshot: None,
            #[cfg(feature = "secrets")]
            secret: None,
            #[cfg(feature = "schedules")]
            schedule: Default::default(),
            #[cfg(feature = "renewal")]
            renewal: Default::default(),
            #[cfg(feature = "volumes")]
            volume: None,
            #[cfg(feature = "containers")]
            container: Default::default(),
            #[cfg(feature = "long-services")]
            reconciler: Default::default(),
            #[cfg(feature = "long-services")]
            ingress_gateway: Default::default(),
        };
        let name = "sandbox-0123456789ab";
        let (obj, spec) = request(json!({}));
        let decide = |a: &Account, admin, spec: &Launch| {
            authorize_launch(&hub, a, admin, KEY, name, true, &obj, spec)
                .map_err(|e| e.status().as_u16())
        };
        let approved = account(Role::Runner, "service", 2, Some("alice"), Some(NETWORK));
        assert_eq!(decide(&approved, false, &spec), Ok(()));
        let operator = account(Role::Operator, "user", 0, None, None);
        assert_eq!(decide(&operator, true, &spec), Ok(()));
        // The grant branch is never consulted for internet, even with a writer missing.
        let mut task = account(Role::Runner, "service", 1, None, None);
        task.grant = Some(grant());
        for other in [
            account(Role::Manager, "user", 8, None, None),
            account(Role::Runner, "service", 2, Some("alice"), None),
            account(Role::Runner, "service", 2, None, None),
            task.clone(),
        ] {
            assert_eq!(decide(&other, false, &spec), Err(403));
        }
        // Offline launches are unchanged: a manager is unrestricted, a plain
        // runner keeps its bounds, and an approved runner gains nothing else.
        let mut offline = spec.clone();
        offline.network = "none".into();
        let manager = account(Role::Manager, "user", 8, None, None);
        assert_eq!(decide(&manager, false, &offline), Ok(()));
        assert_eq!(decide(&approved, false, &offline), Ok(()));
        let mut private = offline.clone();
        private.network = "private".into();
        assert_eq!(decide(&manager, false, &private), Ok(()));
        assert_eq!(decide(&approved, false, &private), Err(403));
        // A task runner still needs its writer-checked grant (no writer here).
        assert_eq!(decide(&task, false, &private), Err(403));
    }
}
