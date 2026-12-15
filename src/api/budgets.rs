//! Startup policy. Absence leaves budgets alone, while an empty list resets them.
use super::*;
use std::{io::Read, os::unix::fs::MetadataExt};

const MAX_BYTES: u64 = 16 * 1024;

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u32,
    ledger_id: String,
    teams: Vec<pg::budgets::Team>,
}

fn trusted(meta: &fs::Metadata, owner: u32) -> bool {
    meta.is_file()
        && meta.nlink() == 1
        && meta.mode() & 0o7777 == 0o600
        && meta.uid() == owner
        && meta.len() <= MAX_BYTES
}

pub(super) fn load(
    dir: &Path,
    roster: &Roster,
    ledger_id: &str,
) -> io::Result<Option<Vec<pg::budgets::Team>>> {
    let path = dir.join("budgets.json");
    // In the trusted state directory, reject links and special files before
    // open, which could otherwise block on a FIFO without a writer.
    let entry = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(meta) => meta,
    };
    let owner = dir.metadata()?.uid();
    if !trusted(&entry, owner) {
        return Err(fail("unsafe or oversized budgets.json"));
    }
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    (&file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    let meta = file.metadata()?;
    if bytes.len() as u64 > MAX_BYTES
        || !trusted(&meta, owner)
        || (entry.dev(), entry.ino()) != (meta.dev(), meta.ino())
    {
        return Err(fail("unsafe or oversized budgets.json"));
    }

    // Decode the original bytes first so duplicate keys cannot be collapsed.
    // Serde also accepts positional structs. Comparing JSON values rejects
    // those at every level without constraining object key order or whitespace.
    let policy: Policy =
        serde_json::from_slice(&bytes).map_err(|_| fail("invalid budgets.json"))?;
    if policy.ledger_id != ledger_id {
        return Err(fail("budget policy belongs to another ledger"));
    }
    if policy.version != 1
        || !pg::budgets::valid(&policy.teams)
        || serde_json::from_slice::<Value>(&bytes)? != serde_json::to_value(&policy)?
    {
        return Err(fail("invalid budgets.json"));
    }
    for binding in policy.teams.iter().flat_map(|team| &team.runners) {
        if !roster.get(&binding.runner).is_some_and(|account| {
            account.dedicated_runner()
                && account.compute_owner.as_deref() == Some(binding.owner.as_str())
        }) || !roster.get(&binding.owner).is_some_and(Account::member)
        {
            return Err(fail("budget runner or owner does not match roster"));
        }
    }
    Ok(Some(policy.teams))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const DB: &str = "1234567890abcdef1234567890abcdef";
    const RESET: &str =
        r#"{"version":1,"ledger_id":"1234567890abcdef1234567890abcdef","teams":[]}"#;
    fn load(dir: &Path, roster: &Roster) -> io::Result<Option<Vec<pg::budgets::Team>>> {
        super::load(dir, roster, DB)
    }
    const POLICY: &str = r#"{"teams":[{
        "team":"group-a","cells":2,"vcpu":2,"memory_mib":1536,"scratch_gib":2,
        "runners":[{"runner":"compute-one","owner":"user-one"}]
    }],"version":1,"ledger_id":"1234567890abcdef1234567890abcdef"}"#;

    fn accounts() -> Roster {
        serde_json::from_value(json!({
            "compute-one": {"role":"runner","kind":"service","quota":1,"compute_owner":"user-one"},
            "user-one": {"role":"member","kind":"user","quota":0},
            "user-two": {"role":"member","kind":"user","quota":0}
        }))
        .unwrap()
    }

    fn write(dir: &Path, contents: &str) {
        let path = dir.join("budgets.json");
        fs::write(&path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn absence_reset_and_configured_teams_are_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let roster = accounts();
        assert_eq!(load(root, &roster).unwrap(), None);
        write(root, RESET);
        assert_eq!(load(root, &roster).unwrap(), Some(vec![]));
        write(root, POLICY);
        assert!(super::load(root, &roster, &"0".repeat(32)).is_err());
        let teams = load(root, &roster).unwrap().unwrap();
        let expected: Value = serde_json::from_str(POLICY).unwrap();
        assert_eq!(serde_json::to_value(teams).unwrap(), expected["teams"]);
    }

    #[test]
    fn requires_strict_objects_at_every_level_and_valid_limits() {
        let dir = tempfile::tempdir().unwrap();
        let roster = accounts();
        let reject = |raw: &str| {
            write(dir.path(), raw);
            assert!(load(dir.path(), &roster).is_err(), "{raw}");
        };
        for field in [r#""version":1"#, r#""cells":2"#, r#""owner":"user-one""#] {
            for extra in [field, r#""unknown":1"#] {
                reject(&POLICY.replace(field, &format!("{field},{extra}")));
            }
        }
        reject(r#"[1,[]]"#);
        reject(
            r#"{"version":1,"teams":[
                ["group-a",2,2,1536,2,[{"runner":"compute-one","owner":"user-one"}]]
            ]}"#,
        );
        reject(&POLICY.replace(
            r#"{"runner":"compute-one","owner":"user-one"}"#,
            r#"["compute-one","user-one"]"#,
        ));
        reject(&POLICY.replace(r#""version":1"#, r#""version":2"#));
        reject(&POLICY.replace(r#""cells":2"#, r#""cells":0"#));
        reject(&format!("{RESET}{RESET}"));
    }

    #[test]
    fn requires_the_exact_dedicated_runner_and_member() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), POLICY);
        let reject = |roster: &Roster| assert!(load(dir.path(), roster).is_err());
        for name in ["user-one", "compute-one"] {
            let mut roster = accounts();
            roster.remove(name).unwrap();
            reject(&roster);
        }
        let mut roster = accounts();
        roster.get_mut("user-one").unwrap().role = Role::Viewer;
        reject(&roster);
        for owner in [None, Some("user-two".into())] {
            let mut roster = accounts();
            roster.get_mut("compute-one").unwrap().compute_owner = owner;
            reject(&roster);
        }
        let mut roster = accounts();
        roster.get_mut("compute-one").unwrap().kind = "user".into();
        reject(&roster);
    }

    #[test]
    fn checks_membership_and_roster_links_across_teams() {
        let dir = tempfile::tempdir().unwrap();
        let mut roster = accounts();
        let mut policy: Policy = serde_json::from_str(POLICY).unwrap();
        let mut second = policy.teams[0].clone();
        second.team = "group-b".into();
        policy.teams.push(second);
        write(dir.path(), &serde_json::to_string(&policy).unwrap());
        assert!(load(dir.path(), &roster).is_err());

        let binding = &mut policy.teams[1].runners[0];
        binding.runner = "compute-two".into();
        binding.owner = "user-two".into();
        write(dir.path(), &serde_json::to_string(&policy).unwrap());
        assert!(load(dir.path(), &roster).is_err());
        let mut runner = roster["compute-one"].clone();
        runner.compute_owner = Some("user-two".into());
        roster.insert("compute-two".into(), runner);
        assert_eq!(load(dir.path(), &roster).unwrap(), Some(policy.teams));
    }

    #[test]
    fn checks_file_identity_permissions_links_and_size() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = root.join("budgets.json");
        let alias = root.join("alias");
        let roster = Roster::new();
        let padded = format!("{RESET:<width$}", width = MAX_BYTES as usize);
        write(root, &padded);
        assert_eq!(load(root, &roster).unwrap(), Some(vec![]));
        let meta = path.metadata().unwrap();
        assert!(!trusted(&meta, meta.uid() ^ 1));
        write(root, &format!("{padded} "));
        assert!(load(root, &roster).is_err());
        write(root, RESET);
        for mode in [0o400, 0o640, 0o4600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(load(root, &roster).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        assert!(load(root, &roster).is_err());
        fs::remove_file(&path).unwrap();
        symlink(&alias, &path).unwrap();
        assert!(load(root, &roster).is_err());
        fs::remove_file(&alias).unwrap();
        assert!(load(root, &roster).is_err());
    }

    #[test]
    fn rejects_fifo_without_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("budgets.json");
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let root = dir.path().to_owned();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = thread::spawn(move || tx.send(load(&root, &Roster::new())).unwrap());
        let result = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("budget loader blocked on a FIFO");
        reader.join().unwrap();
        assert!(result.is_err());
    }
}
