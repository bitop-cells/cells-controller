//! Task-only identities cannot access fleet, worker, operation or event routes.
use super::*;
use pg::tasks::{Access, Error, Grant};

pub(super) fn configure(map: &mut Roster) -> io::Result<()> {
    let Some(file) = env::var_os("CELLS_TASK_GRANTS") else {
        return Ok(());
    };
    let grants: Vec<Grant> = serde_json::from_slice(&fs::read(file)?)?;
    for grant in grants {
        let valid = |name: &str, role: Role| {
            map.get(name)
                .is_some_and(|a| a.role == role && a.grant.is_none())
        };
        if !grant.valid()
            || !valid(&grant.owner, Role::Member)
            || !valid(&grant.agent, Role::Submitter)
            || !valid(&grant.plan.runner, Role::Runner)
            || map[&grant.plan.runner].kind != "service"
        {
            return Err(fail("invalid task grant"));
        }
        let grant = Arc::new(grant);
        for name in [&grant.agent, &grant.plan.runner] {
            map.get_mut(name).expect("verified").grant = Some(grant.clone());
        }
    }
    Ok(())
}

pub(super) fn identity(account: &Account, actor: &str) -> Answer {
    let mut me = json!({"principal":actor,"role":format!("{:?}",account.role).to_lowercase(),
        "kind":account.kind,"max_cells":if account.role==Role::Operator{None}else{Some(account.quota)}});
    match account.role {
        Role::Member => me["task_owner"] = json!(actor),
        Role::Runner => {
            me["file_transfer"] = json!("chunks-v1");
            if account.project_owner(actor).is_some() {
                me["compute_projects"] = json!(true);
            }
            // Advertise only the approval checked at launch, never a request.
            if let Some(network) = account.approved_network() {
                me["compute_network"] = json!(network);
            }
            if let Some(g) = &account.grant {
                me["task_worker"] = json!(true);
                me["cooperative_cancel"] = json!(true);
                if let Some(limit) = g.plan.max_lease_seconds
                    && g.active()
                {
                    me["max_lease_seconds"] = json!(limit);
                }
            }
        }
        Role::Submitter => {
            let Some(g) = &account.grant else {
                return denied();
            };
            if !g.active() {
                return denied();
            }
            me["task_plan"] = json!(g.plan);
        }
        _ => (),
    }
    reply(200, me)
}

fn service_request<'a>(
    access: Access<'a>,
    task: &str,
    method: &str,
    key: Option<&str>,
    body: &Value,
) -> Result<&'a Grant, Error> {
    let Access::Agent(g) = access else {
        return Err(Error::Denied);
    };
    if g.plan.service().is_none() || !g.active() {
        return Err(Error::Denied);
    }
    if method != "POST" || key != Some(task) || !valid_hex(task) || *body != json!({}) {
        return Err(Error::Invalid);
    }
    Ok(g)
}

pub(super) fn handle(
    hub: &Hub,
    actor: &str,
    account: &Account,
    method: &str,
    path: &str,
    key: Option<&str>,
    body: Value,
) -> Answer {
    let access = match (&account.role, account.grant.as_deref()) {
        (Role::Member, _) => Access::Member(actor),
        (Role::Submitter, Some(g)) if g.active() => Access::Agent(g),
        (Role::Runner, Some(g)) => Access::Worker(g),
        _ => return denied(),
    };
    let Some(writer) = &hub.writer else {
        return failed();
    };
    let parts = path.split('/').skip(3).collect::<Vec<_>>();
    let response = if let [task, "service"] = parts.as_slice() {
        service_request(access, task, method, key, &body).and_then(|g| {
            writer.task_service(
                g,
                task,
                |host| hub.idle(host),
                |host, args| hub.dispatch(host, args, true),
            )
        })
    } else {
        writer.task(access, method, &parts, key, body)
    };
    match response {
        Ok(v) => reply(200, v),
        Err(Error::Invalid) => bad(),
        Err(Error::Denied) => denied(),
        Err(Error::Unknown) => error(404, "task not found"),
        Err(Error::Conflict) => error(409, "task already recorded or transition unavailable"),
        Err(Error::ServiceBusy) => error(429, "worker busy before dispatch, request unused"),
        Err(Error::Full) => error(429, "task queue full"),
        Err(Error::Unavailable) => failed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service_grant() -> Grant {
        serde_json::from_value(json!({
            "owner":"member", "agent":"submitter", "expires_at":4102444800_i64,
            "plan":{"project":"demo","revision":"0".repeat(40),"sha256":"a".repeat(64),
            "runner":"runner","steps":["test.sh"],"artifacts":["report.txt"],
            "plan_sha256":"b".repeat(64),"service_port":8080}
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn only_active_extended_workers_discover_the_extra_lease_budget() {
        for (limit, expires_at, advertised) in [
            (None, 4102444800_i64, false),
            (Some(7200), 4102444800, true),
            (Some(7200), 1, false),
        ] {
            let mut g = service_grant();
            g.plan.service_port = None;
            g.plan.max_lease_seconds = limit;
            g.expires_at = expires_at;
            let account = Account {
                role: Role::Runner,
                kind: "service".into(),
                quota: 1,
                compute_owner: None,
                compute_network: None,
                grant: Some(Arc::new(g)),
            };
            let body = identity(&account, "runner")
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            let me: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(me["cooperative_cancel"], true);
            assert_eq!(
                me.get("max_lease_seconds"),
                advertised.then_some(&json!(7200))
            );
            assert!(me.get("task_plan").is_none());
        }
    }

    #[test]
    fn inventory_takes_one_copy_of_each_active_service_grant() {
        let mut roster = Roster::new();
        let mut expired = service_grant();
        expired.expires_at = 1;
        let mut offline = service_grant();
        offline.plan.service_port = None;
        let mut custom = service_grant();
        custom.plan.service_port = Some(65535);
        let mut privileged = service_grant();
        privileged.plan.service_port = Some(1023);
        for (name, mut grant) in [
            ("active", service_grant()),
            ("custom", custom),
            ("expired", expired),
            ("offline", offline),
            ("privileged", privileged),
        ] {
            grant.agent = name.into();
            grant.plan.runner = format!("{name}-runner");
            let g = Arc::new(grant);
            for (actor, role, quota) in [
                (&g.agent, Role::Submitter, 0),
                (&g.plan.runner, Role::Runner, 1),
            ] {
                roster.insert(
                    actor.clone(),
                    Account {
                        role,
                        kind: "service".into(),
                        quota,
                        compute_owner: None,
                        compute_network: None,
                        grant: Some(g.clone()),
                    },
                );
            }
        }
        let mut ports: Vec<_> = service_grants(&roster)
            .iter()
            .map(|g| (g.agent.clone(), g.plan.service()))
            .collect();
        ports.sort();
        assert_eq!(
            ports,
            [
                ("active".to_owned(), Some(8080)),
                ("custom".to_owned(), Some(65535))
            ]
        );
    }

    #[test]
    fn service_requires_scoped_submitter_and_exact_task_request() {
        let mut g = service_grant();
        let task = "a".repeat(32);
        let key = Some(task.as_str());
        let request =
            |access, method, k, body| service_request(access, &task, method, k, &body).map(|_| ());
        assert_eq!(request(Access::Agent(&g), "POST", key, json!({})), Ok(()));
        for access in [Access::Member("member"), Access::Worker(&g)] {
            assert_eq!(request(access, "POST", key, json!({})), Err(Error::Denied));
        }
        for (method, k, body) in [
            ("GET", key, json!({})),
            ("POST", None, json!({})),
            ("POST", Some("other"), json!({})),
            ("POST", key, json!({"port":8080})),
            ("POST", key, json!({"port":9000})),
            ("POST", key, json!({"service_port":9000})),
            ("POST", key, json!({"path":"/"})),
        ] {
            assert_eq!(
                request(Access::Agent(&g), method, k, body),
                Err(Error::Invalid)
            );
        }
        // The plan alone names the port. The request stays an empty body.
        for port in [1024, 9000, 65535] {
            g.plan.service_port = Some(port);
            let pinned = |body: Value| {
                service_request(Access::Agent(&g), &task, "POST", key, &body).map(|_| ())
            };
            assert_eq!(pinned(json!({})), Ok(()));
            assert_eq!(pinned(json!({"port":port})), Err(Error::Invalid));
        }
        for port in [None, Some(0), Some(80), Some(1023)] {
            g.plan.service_port = port;
            assert!(matches!(
                service_request(Access::Agent(&g), &task, "POST", key, &json!({})),
                Err(Error::Denied)
            ));
        }
    }
}
