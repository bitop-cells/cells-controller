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
            if account.grant.is_some() {
                me["task_worker"] = json!(true);
                me["cooperative_cancel"] = json!(true);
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
    match writer.task(access, method, &parts, key, body) {
        Ok(v) => reply(200, v),
        Err(Error::Invalid) => bad(),
        Err(Error::Denied) => denied(),
        Err(Error::Unknown) => error(404, "task not found"),
        Err(Error::Conflict) => error(409, "task already recorded or transition unavailable"),
        Err(Error::Full) => error(429, "task queue full"),
        Err(Error::Unavailable) => failed(),
    }
}
