//! A manager certificate alone is insufficient. Require an independently
//! configured principal and a fresh portal assertion from an admin login.
use super::*;
use cells_core::member::{
    PortalKey,
    policy::{Command, Runner},
};
use std::{
    collections::BTreeSet,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) const PATH: &str = "/v1/admin/runner-policy";

#[derive(Default)]
pub(crate) struct Authority {
    admins: BTreeSet<String>,
    key: Option<PortalKey>,
}

impl Authority {
    pub(crate) fn load(dir: &Path) -> io::Result<Self> {
        let dir = dir.canonicalize()?;
        let file = dir.join("policy-portal.key");
        let list = dir.join("policy-admins.json");
        if !file.try_exists()? && !list.try_exists()? {
            return Ok(Self::default());
        }
        let key = PortalKey::load(&file)?;
        let meta = list.symlink_metadata()?;
        if !meta.is_file() || meta.len() > 2048 {
            return Err(fail("invalid policy administrators"));
        }
        let entries: Vec<String> = serde_json::from_slice(&fs::read(list)?)?;
        let mut admins = BTreeSet::new();
        if !(1..=32).contains(&entries.len())
            || !entries.into_iter().all(|name| {
                cells_core::compute::label(&name) && name != "operator" && admins.insert(name)
            })
        {
            return Err(fail("invalid policy administrators"));
        }
        Ok(Self {
            admins,
            key: Some(key),
        })
    }
    pub(super) fn validate(&self, roster: &Roster, writer: Option<&pg::Writer>) -> io::Result<()> {
        for name in &self.admins {
            if !manager(roster, name) {
                return Err(fail("policy administrator must be a named manager"));
            }
        }
        if let Some(writer) = writer {
            let state = writer
                .runner_policies(&targets(roster))
                .map_err(|_| fail("check active runner policy before changing the roster"))?;
            if self.key.is_none()
                && state
                    .runners
                    .iter()
                    .any(|r| r.paused || r.quota < r.maximum)
            {
                return Err(fail("restore runner limits before disabling policy access"));
            }
        }
        Ok(())
    }
}

fn manager(roster: &Roster, actor: &str) -> bool {
    roster.get(actor).is_some_and(|a| {
        a.role == Role::Manager && a.kind == "user" && a.grant.is_none() && a.valid_for_roster()
    })
}

fn targets(roster: &Roster) -> Vec<Runner> {
    roster
        .iter()
        .filter_map(|(name, a)| {
            if !a.dedicated_runner() {
                return None;
            }
            let owner = a.compute_owner.as_ref()?;
            if !roster.get(owner).is_some_and(Account::member) {
                return None;
            }
            Some(Runner {
                name: name.clone(),
                owner: owner.clone(),
                network: a.compute_network.clone().unwrap_or_else(|| "none".into()),
                maximum: a.quota,
                quota: a.quota,
                used: 0,
                paused: false,
                revision: 0,
            })
        })
        .collect()
}

pub(super) fn serve(
    hub: &Hub,
    actor: &str,
    roster: &Roster,
    method: &str,
    key: Option<&str>,
    body: &[u8],
) -> Answer {
    let authority = &hub.policy;
    if method != "POST"
        || key.is_some()
        || !authority.admins.contains(actor)
        || !manager(roster, actor)
    {
        return denied();
    }
    let Some(proof) = &authority.key else {
        return denied();
    };
    let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return failed();
    };
    let Some(claim) = proof.open_policy(body, actor, now.as_secs()) else {
        return denied();
    };
    let Some(writer) = hub.writer.as_ref() else {
        return failed();
    };
    let roster = targets(roster);
    let result = match &claim.command {
        Command::Inspect {} => writer.runner_policies(&roster),
        Command::Apply { .. } => writer.change_policy(&roster, &claim),
    };
    match result {
        Ok(snapshot) => reply(
            200,
            json!({"principal":actor,"request_id":claim.request_id,"login":claim.login,"snapshot":snapshot}),
        ),
        Err(pg::tasks::Error::Conflict) => error(409, "policy changed"),
        Err(_) => error(503, "policy unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn authority_needs_both_an_independent_key_and_explicit_human_managers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let key = root.join("policy-portal.key");
        let list = root.join("policy-admins.json");
        assert!(Authority::load(root).unwrap().key.is_none());
        fs::write(&list, br#"["manager-one"]"#).unwrap();
        assert!(Authority::load(root).is_err());
        fs::write(&key, [41u8; 32]).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let auth = Authority::load(root).unwrap();
        assert!(auth.validate(&Roster::new(), None).is_err());
        let mut roster = Roster::new();
        for (role, kind, quota, allowed) in [
            (Role::Member, "user", 0, false),
            (Role::Operator, "user", 1, false),
            (Role::Runner, "service", 1, false),
            (Role::Manager, "service", 1, false),
            (Role::Manager, "user", 1, true),
        ] {
            roster.insert(
                "manager-one".into(),
                Account {
                    role,
                    kind: kind.into(),
                    quota,
                    compute_owner: None,
                    compute_network: None,
                    grant: None,
                },
            );
            assert_eq!(auth.validate(&roster, None).is_ok(), allowed);
        }
        for bad in [
            json!([]),
            json!(["operator"]),
            json!(["manager-one", "manager-one"]),
            json!(["a/b"]),
            json!({"manager":"manager-one"}),
            json!((0..33).map(|n| format!("manager-{n}")).collect::<Vec<_>>()),
        ] {
            fs::write(&list, bad.to_string()).unwrap();
            assert!(Authority::load(root).is_err());
        }
        fs::remove_file(&list).unwrap();
        assert!(Authority::load(root).is_err());
        fs::write(root.join("alias"), br#"["manager-one"]"#).unwrap();
        symlink("alias", &list).unwrap();
        assert!(Authority::load(root).is_err());
    }
}
