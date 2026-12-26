//! Resolving the optional `user` setting and dropping the privileges of a
//! spawned managed process to that user.
//!
//! The resolution happens in the parent process (`resolve_user`), where
//! allocating is safe; only the raw `setgroups`/`setgid`/`setuid` calls run in
//! the `pre_exec` hook, where they must stay async-signal-safe.

use std::path::PathBuf;

use anyhow::{Context, Result};

/// Identity resolved from a `user` setting, ready to be applied to a child.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct UserIdentity {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: Option<PathBuf>,
}

/// Trims a `user` setting and rejects empty values so a stray `user = ""`
/// in an oxfile does not silently mean "same user as the daemon".
pub(crate) fn normalize_user(value: Option<String>) -> Result<Option<String>> {
    let Some(user) = value else {
        return Ok(None);
    };
    let trimmed = user.trim().to_string();
    if trimmed.is_empty() {
        anyhow::bail!("user cannot be empty");
    }
    Ok(Some(trimmed))
}

/// Resolves a `user` setting, which is either a user name or a numeric user
/// id, into the concrete identity used to spawn the process.
///
/// Returns `Ok(None)` when the setting is absent or names the user the daemon
/// itself already runs as, in which case no privilege change is needed at all.
#[cfg(unix)]
pub(crate) fn resolve_user(user: Option<&str>) -> Result<Option<UserIdentity>> {
    let Some(user) = user else {
        return Ok(None);
    };

    // getpwnam_r/getpwuid_r report a missing account as an ENOENT error code
    // rather than an empty result, so normalize that into `Ok(None)` here.
    let lookup_entry = |lookup: nix::Result<Option<nix::unistd::User>>| -> Result<Option<nix::unistd::User>> {
        match lookup {
            Ok(entry) => Ok(entry),
            Err(nix::errno::Errno::ENOENT) => Ok(None),
            Err(err) => Err(anyhow::anyhow!(
                "failed to look up user `{user}`: {err}"
            )),
        }
    };

    let user_entry = if let Ok(uid) = user.parse::<u32>() {
        lookup_entry(nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)))
            .with_context(|| format!("failed to look up user id {uid}"))?
    } else {
        lookup_entry(nix::unistd::User::from_name(user))?
    };

    let Some(user_entry) = user_entry else {
        anyhow::bail!("unknown user `{user}`");
    };

    if user_entry.uid == nix::unistd::getuid() && user_entry.uid == nix::unistd::geteuid() {
        // Already running as that user: nothing to drop, and setgroups would
        // fail without CAP_SETGID even when switching to one's own groups.
        return Ok(None);
    }

    Ok(Some(UserIdentity {
        name: user_entry.name,
        uid: user_entry.uid.into(),
        gid: user_entry.gid.into(),
        home: Some(PathBuf::from(&user_entry.dir)),
    }))
}

/// Builds the `pre_exec` closure shared by every spawn site: it detaches the
/// child into its own process group (so stop/restart can target the full tree)
/// and, when a user was configured, drops to that user's gid/uid before the
/// exec, after clearing the supplementary groups.
///
/// The checks are deliberately ordered `setgroups` -> `setgid` -> `setuid`:
/// each privilege is dropped only after the ones still needed are used.
#[cfg(unix)]
pub(crate) fn make_pre_exec(identity: Option<UserIdentity>) -> impl FnMut() -> std::io::Result<()> + Send + 'static {
    move || {
        // SAFETY: raw identity and process-group syscalls, async-signal-safe
        // (no allocation, no locks) in the pre_exec hook of a forked child.
        unsafe {
            if nix::libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(identity) = identity.as_ref() {
                let gid = identity.gid as nix::libc::gid_t;
                let uid = identity.uid as nix::libc::uid_t;
                if nix::libc::setgroups(0, std::ptr::null()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if nix::libc::setgid(gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if nix::libc::setuid(uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }
}

/// Message appended when a privilege drop fails, pointing at the two ways a
/// non-root daemon can be allowed to spawn processes as other users.
pub(crate) const PRIVILEGE_HINT: &str =
    "switching to the configured user requires the daemon to run as root, \
     or the binary to be granted the capabilities (sudo setcap \
     cap_setuid,cap_setgid,cap_kill+eip <oxmgr-binary>)";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn resolve_user_accepts_name_and_numeric_id() {
        // When the test itself runs as root, `root` is the current user and
        // resolve_user returns None ("nothing to drop"); otherwise it must
        // resolve to uid/gid 0 either way the setting is written.
        let root_by_name = resolve_user(Some("root")).expect("root should resolve on unix");
        let root_by_id = resolve_user(Some("0")).expect("uid 0 should resolve on unix");
        if root_by_name.is_some() != root_by_id.is_some() {
            panic!("name and numeric lookups disagree: {root_by_name:?} vs {root_by_id:?}");
        }
        match (root_by_name, root_by_id) {
            (Some(name), Some(id)) => {
                assert_eq!(name.uid, 0);
                assert_eq!(name.gid, 0);
                assert_eq!(id.uid, 0);
                assert_eq!(
                    name.name, id.name,
                    "name and numeric lookups must agree on the account"
                );
            }
            (None, None) => { /* running as root already */ }
            _ => unreachable!("disagreement was rejected above"),
        }
    }

    #[test]
    #[cfg(unix)]
    fn resolve_user_rejects_unknown_user() {
        let err = resolve_user(Some("definitely-not-a-user-xyz"))
            .expect_err("unknown user should fail");
        assert!(format!("{err:#}").contains("unknown user"));
    }

    #[test]
    fn normalize_user_trims_and_rejects_empty() {
        assert_eq!(
            normalize_user(Some("  web  ".to_string())).unwrap(),
            Some("web".to_string())
        );
        assert!(normalize_user(Some("  ".to_string())).is_err());
        assert_eq!(normalize_user(None).unwrap(), None);
    }
}
