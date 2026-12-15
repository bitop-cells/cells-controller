//! Local policy for one resource retained outside a Cell's lease. The
//! private controller and worker each have to agree on this exact binding.
use super::*;
#[cfg(any(feature = "volumes", feature = "snapshots", feature = "secrets"))]
use std::os::unix::fs::MetadataExt;

#[cfg(any(feature = "volumes", feature = "snapshots", feature = "secrets"))]
pub(super) fn load<T>(
    dir: &Path,
    file: &str,
    parse: impl FnOnce(&[u8]) -> Option<T>,
) -> io::Result<Option<T>> {
    let path = dir.join(file);
    let meta = match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || meta.uid() != dir.metadata()?.uid()
        || meta.len() > 512
    {
        return Err(fail("invalid reserved resource policy file"));
    }
    parse(&fs::read(path)?)
        .map(Some)
        .ok_or_else(|| fail("invalid reserved resource policy"))
}

pub(super) fn linked(roster: &Roster, runner: &str, owner: &str) -> bool {
    roster
        .get(runner)
        .is_some_and(|a| a.dedicated_runner() && a.compute_owner.as_deref() == Some(owner))
        && roster.get(owner).is_some_and(Account::member)
}

#[cfg(any(
    feature = "volumes",
    feature = "snapshots",
    feature = "secrets",
    feature = "schedules",
    feature = "handoff"
))]
pub(super) fn private_arm(hub: &Hub, host: &str) -> bool {
    hub.writer.is_some()
        && hub
            .sites
            .as_ref()
            .and_then(|sites| sites.get(host))
            .is_some_and(|s| s["arch"] == "arm64" && s["trust"] == "private")
}
