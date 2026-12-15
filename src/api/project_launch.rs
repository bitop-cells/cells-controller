//! RC26 network project sandboxes for explicitly approved dedicated runners.
//! The approval is roster policy, separate from internet and exclusive with
//! it. The launch network is a ledger record, so a later withdrawal or change
//! of approval also covers guests that already exist.
use super::*;

pub(super) const NETWORK: &str = "project";

/// The only network project launch a non-operator may request: a project
/// runner's immediate Ubuntu run on a private AMD64 site within its normal
/// limits, named after its idempotency key. Internet approval never applies.
pub(super) fn launch_allowed(
    account: &Account,
    key: &str,
    name: &str,
    start: bool,
    request: &serde_json::Map<String, Value>,
    spec: &Launch,
) -> bool {
    account.project_runner()
        && spec.network == NETWORK
        && internet::keyed_sandbox(key, name, start, request, spec)
}

/// Ownership still applies to every non-fleet caller. A start or exec needs
/// each approval the recorded launch requires: internet for an internet
/// guest, project for a project guest, both (operator only) for an inherited
/// clone or an unknown assignment. Stop, delete and status stay open.
pub(super) fn permits(
    fleet: bool,
    approval: pg::Approval,
    guarded: bool,
    cell: pg::CellAccess,
) -> bool {
    internet::permits(fleet, approval.internet, guarded, cell)
        && !(guarded && cell.project && !approval.project)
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

    const PROJECT_ONLY: pg::Approval = pg::Approval {
        internet: false,
        project: true,
    };
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    const NAME: &str = "sandbox-0123456789ab";

    fn request(extra: Value) -> (serde_json::Map<String, Value>, Launch) {
        let mut body = json!({"name":NAME,"start":true,"image":"ubuntu",
            "network":"project","class":"nano","ttl":3600});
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

    fn load(v: Value) -> Result<Roster, ()> {
        let map: Roster = serde_json::from_value(v).map_err(|_| ())?;
        if map.values().all(Account::valid_for_roster) && validate_compute_owners(&map).is_ok() {
            Ok(map)
        } else {
            Err(())
        }
    }

    fn approved() -> Account {
        account(Role::Runner, "service", 2, Some("alice"), Some(NETWORK))
    }

    fn internet() -> Account {
        account(
            Role::Runner,
            "service",
            2,
            Some("alice"),
            Some(internet::NETWORK),
        )
    }

    #[test]
    fn roster_accepts_project_only_as_an_explicit_linked_dedicated_runner_opt_in() {
        let alice = json!({"role":"member","kind":"user","quota":0});
        let map = load(json!({"alice":alice,
            "proj":{"role":"runner","kind":"service","quota":2,"compute_owner":"alice","compute_network":"project"},
            "net":{"role":"runner","kind":"service","quota":2,"compute_owner":"alice","compute_network":"internet"},
            "linked":{"role":"runner","kind":"service","quota":2,"compute_owner":"alice"}}))
        .unwrap();
        // Exactly one approval each, as written. Never inferred.
        assert!(map["proj"].project_runner() && !map["proj"].internet_runner());
        assert!(map["net"].internet_runner() && !map["net"].project_runner());
        assert!(!map["linked"].project_runner() && !map["linked"].internet_runner());
        assert_eq!(map["proj"].approval(), PROJECT_ONLY);
        assert_eq!(map["net"].approval(), pg::Approval::from(true));
        assert_eq!(map["linked"].approval(), pg::Approval::NONE);
        assert_eq!(workspace_agents("alice", &map).unwrap().len(), 3);

        for bad in [
            json!(null),
            json!(""),
            json!("Project"),
            json!("PROJECT"),
            json!(" project"),
            json!("internet,project"),
            json!("project+internet"),
            json!("both"),
            json!(["project"]),
            json!(["internet", "project"]),
            json!({"project":true}),
            json!(true),
            json!(1),
        ] {
            let roster = json!({"alice":alice,
                "r":{"role":"runner","kind":"service","quota":1,"compute_owner":"alice","compute_network":bad}});
            assert!(load(roster).is_err(), "{bad}");
        }
        // A duplicate key cannot smuggle a second approval past the single field.
        let dup = r#"{"alice":{"role":"member","kind":"user","quota":0},
            "r":{"role":"runner","kind":"service","quota":1,"compute_owner":"alice",
            "compute_network":"internet","compute_network":"project"}}"#;
        assert!(serde_json::from_str::<Roster>(dup).is_err());
        for bad in [
            json!({"r":{"role":"runner","kind":"service","quota":1,"compute_network":"project"}}),
            json!({"alice":alice,"r":{"role":"runner","kind":"user","quota":1,"compute_owner":"alice","compute_network":"project"}}),
            json!({"alice":alice,"r":{"role":"runner","kind":"service","quota":0,"compute_owner":"alice","compute_network":"project"}}),
            json!({"alice":alice,"r":{"role":"runner","kind":"service","quota":9,"compute_owner":"alice","compute_network":"project"}}),
            json!({"alice":alice,"m":{"role":"manager","kind":"user","quota":2,"compute_network":"project"}}),
            json!({"alice":alice,"m":{"role":"manager","kind":"user","quota":2,"compute_owner":"alice","compute_network":"project"}}),
            json!({"alice":alice,"m":{"role":"member","kind":"user","quota":0,"compute_network":"project"}}),
            json!({"alice":alice,"s":{"role":"submitter","kind":"service","quota":0,"compute_network":"project"}}),
            json!({"alice":alice,"v":{"role":"viewer","kind":"service","quota":0,"compute_network":"project"}}),
            json!({"r":{"role":"runner","kind":"service","quota":1,"compute_owner":"ghost","compute_network":"project"}}),
        ] {
            assert!(load(bad.clone()).is_err(), "{bad}");
        }
        let mut granted = map.clone();
        granted.get_mut("proj").unwrap().grant = Some(grant());
        assert!(validate_compute_owners(&granted).is_err());
        assert!(!granted["proj"].project_runner());
        assert_eq!(granted["proj"].approval(), pg::Approval::NONE);
    }

    #[test]
    fn identity_reports_the_actual_approved_network() {
        let read = |a: &Account| {
            let answer = tasks::identity(a, "agent");
            assert_eq!(answer.status(), 200);
            let bytes = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(answer.into_body().collect())
                .unwrap()
                .to_bytes();
            serde_json::from_slice::<Value>(&bytes).unwrap()["compute_network"].clone()
        };
        assert_eq!(read(&approved()), json!("project"));
        assert_eq!(read(&internet()), json!("internet"));
        let mut granted = approved();
        granted.grant = Some(grant());
        for other in [
            account(Role::Runner, "service", 2, Some("alice"), None),
            account(Role::Runner, "service", 2, None, Some(NETWORK)),
            account(Role::Runner, "user", 2, Some("alice"), Some(NETWORK)),
            account(Role::Runner, "service", 9, Some("alice"), Some(NETWORK)),
            account(Role::Runner, "service", 2, Some("operator"), Some(NETWORK)),
            account(Role::Runner, "service", 2, Some("alice"), Some("Project")),
            account(Role::Manager, "user", 2, Some("alice"), Some(NETWORK)),
            account(Role::Operator, "user", 0, None, Some(NETWORK)),
            granted,
        ] {
            assert!(!other.project_runner());
            assert_eq!(other.approved_network(), None);
            assert_eq!(read(&other), Value::Null);
        }
    }

    #[test]
    fn launch_needs_a_project_runner_and_an_immediate_bounded_ubuntu_sandbox() {
        let (obj, spec) = request(json!({}));
        assert!(launch_allowed(&approved(), KEY, NAME, true, &obj, &spec));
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
            (json!({"memory":"2Gi"}), false),
            (json!({"disk":"8Gi"}), false),
            (json!({"ttl":3601}), false),
        ] {
            let (obj, spec) = request(extra.clone());
            assert_eq!(
                launch_allowed(&approved(), KEY, NAME, true, &obj, &spec),
                ok,
                "{extra}"
            );
        }
        assert!(!launch_allowed(&approved(), KEY, NAME, false, &obj, &spec));
        for name in ["sandbox-0123456789ac", "sandbox-0123456789", "demo"] {
            assert!(!launch_allowed(&approved(), KEY, name, true, &obj, &spec));
        }
        assert!(!launch_allowed(
            &approved(),
            "0123456789AB",
            "sandbox-0123456789AB",
            true,
            &obj,
            &spec
        ));
        // Other networks never take this path, and the approvals never cross.
        for network in ["none", "private", "packages", "internet"] {
            let mut other = spec.clone();
            other.network = network.into();
            assert!(!launch_allowed(&approved(), KEY, NAME, true, &obj, &other));
        }
        let mut net = spec.clone();
        net.network = internet::NETWORK.into();
        assert!(!internet::launch_allowed(
            &approved(),
            KEY,
            NAME,
            true,
            &obj,
            &net
        ));
        assert!(!launch_allowed(&internet(), KEY, NAME, true, &obj, &spec));
        let mut granted = approved();
        granted.grant = Some(grant());
        for other in [
            internet(),
            account(Role::Runner, "service", 2, Some("alice"), None),
            account(Role::Runner, "service", 2, None, None),
            account(Role::Manager, "user", 8, None, None),
            account(Role::Manager, "user", 8, Some("alice"), Some(NETWORK)),
            account(Role::Operator, "user", 0, None, None),
            granted,
        ] {
            assert!(!launch_allowed(&other, KEY, NAME, true, &obj, &spec));
        }
        // Core still requires Ubuntu for a network project.
        assert!(Launch::parse(NAME, &["--network", "project"]).is_err());
        assert!(Launch::parse(NAME, &["--network", "project", "--image", "busybox"]).is_err());
    }

    #[test]
    fn preview_stays_offline() {
        let (_, spec) = request(json!({}));
        assert!(!runner_allowed(&spec));
    }

    #[test]
    fn approvals_are_distinct_for_start_exec_and_never_needed_for_stop_or_delete() {
        let cell = |owns, restricted, project| pg::CellAccess {
            owns,
            restricted,
            project,
        };
        let none = pg::Approval::NONE;
        let net = pg::Approval::from(true);
        let proj = PROJECT_ONLY;
        let both = pg::Approval::OPERATOR;
        // (fleet, approval, guarded, owns, restricted, project) -> permitted
        for (fleet, approval, guarded, owns, restricted, project, ok) in [
            // Ordinary guests: unchanged.
            (false, none, true, true, false, false, true),
            (false, proj, true, true, false, false, true),
            (false, none, true, false, false, false, false),
            (true, none, true, false, false, false, true),
            // A project guest needs project approval to start or exec.
            (false, proj, true, true, false, true, true),
            (false, none, true, true, false, true, false),
            (false, net, true, true, false, true, false),
            // Withdrawn or changed approval keeps stop, delete and status.
            (false, none, false, true, false, true, true),
            (false, net, false, true, false, true, true),
            // Another project runner without ownership is refused.
            (false, proj, true, false, false, true, false),
            (false, proj, false, false, false, true, false),
            // A manager may not restart a project guest, but may stop it.
            (true, none, true, false, false, true, false),
            (true, none, false, false, false, true, true),
            // A project runner never reaches an internet guest.
            (false, proj, true, true, true, false, false),
            (false, net, true, true, true, false, true),
            // Inherited clone or unknown assignment: only both approvals.
            (false, proj, true, true, true, true, false),
            (false, net, true, true, true, true, false),
            (false, both, true, true, true, true, true),
            (true, none, true, false, true, true, false),
            (false, proj, false, true, true, true, true),
        ] {
            assert_eq!(
                permits(fleet, approval, guarded, cell(owns, restricted, project)),
                ok,
                "{fleet} {approval:?} {guarded} {owns} {restricted} {project}"
            );
        }
        // The internet rule alone is unchanged for a guest with no project record.
        for (fleet, guarded, owns, restricted) in [
            (false, true, true, true),
            (true, true, false, true),
            (false, false, true, true),
        ] {
            for approved in [false, true] {
                let a = cell(owns, restricted, false);
                assert_eq!(
                    permits(fleet, pg::Approval::from(approved), guarded, a),
                    internet::permits(fleet, approved, guarded, a)
                );
            }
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
        let (obj, spec) = request(json!({}));
        let decide = |a: &Account, admin, spec: &Launch| {
            authorize_launch(&hub, a, admin, KEY, NAME, true, &obj, spec)
                .map_err(|e| e.status().as_u16())
        };
        assert_eq!(decide(&approved(), false, &spec), Ok(()));
        let operator = account(Role::Operator, "user", 0, None, None);
        assert_eq!(decide(&operator, true, &spec), Ok(()));
        let mut task = account(Role::Runner, "service", 1, None, None);
        task.grant = Some(grant());
        for other in [
            internet(),
            account(Role::Manager, "user", 8, None, None),
            account(Role::Runner, "service", 2, Some("alice"), None),
            account(Role::Runner, "service", 2, None, None),
            task,
        ] {
            assert_eq!(decide(&other, false, &spec), Err(403));
        }
        // The project runner gains nothing for internet or other networks.
        let mut net = spec.clone();
        net.network = internet::NETWORK.into();
        assert_eq!(decide(&approved(), false, &net), Err(403));
        assert_eq!(decide(&internet(), false, &net), Ok(()));
        let mut private = spec.clone();
        private.network = "private".into();
        assert_eq!(decide(&approved(), false, &private), Err(403));
        let mut offline = spec.clone();
        offline.network = "none".into();
        assert_eq!(decide(&approved(), false, &offline), Ok(()));
    }
}
