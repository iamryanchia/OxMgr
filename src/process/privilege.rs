//! Resolving the optional `user` setting and running a child as that user:
//! the identity switch, the working directory entered as that user, and the
//! environment taken from the user's own login session.
//!
//! The resolution happens in the daemon, where allocating is safe; only the
//! raw `setgroups`/`setgid`/`setuid`/`chdir` calls run in the `pre_exec` hook,
//! where they must stay async-signal-safe.

#[cfg(unix)]
use std::collections::HashMap;
#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use anyhow::{Context, Result};

/// How long the environment of a user's login session is reused before it is
/// captured again. The capture runs the user's shell, which takes seconds on
/// an interactive shell and would otherwise run on every start and restart.
#[cfg(unix)]
const SHELL_ENV_TTL: Duration = Duration::from_secs(5 * 60);

/// How long a failed capture is not repeated. Without it, a user whose shell
/// startup files hang would stall every start and restart of their processes
/// for the whole timeout, including a crash loop that restarts every few
/// seconds.
#[cfg(unix)]
const SHELL_ENV_FAILURE_TTL: Duration = Duration::from_secs(30);

/// How long the user's shell may take to report its environment.
#[cfg(unix)]
const SHELL_ENV_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest environment data accepted from the user's shell. One more byte is
/// read to tell "exactly this size" from "more than this size".
#[cfg(unix)]
const SHELL_ENV_MAX_BYTES: usize = 1024 * 1024;

/// `PATH` the user's shell starts with, before the user's own startup files
/// add to it.
#[cfg(unix)]
const SHELL_ENV_BASE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Variables that describe the shell session that reported the environment
/// rather than the user's own setup, and must not be passed on.
#[cfg(unix)]
const SHELL_ENV_DROP: &[&str] = &["PWD", "OLDPWD", "SHLVL", "_"];

/// Printed by the shell right before its environment, so everything the
/// interactive startup files write to stdout (prompt themes, greetings) can be
/// discarded.
#[cfg(unix)]
const SHELL_ENV_MARKER: &[u8] = b"OXMGR_SHELL_ENV_5b1c7e";

/// Read by the user's shell. `env -0` separates entries with NUL bytes so a
/// value that contains a newline survives.
#[cfg(unix)]
const SHELL_ENV_SCRIPT_NUL: &str = "echo OXMGR_SHELL_ENV_5b1c7e; env -0";

/// Used when the platform's `env` has no `-0`: one entry per line, so a value
/// that contains a newline is cut at the end of its first line.
///
/// Both scripts are sequences of simple commands on purpose: they must parse
/// in every login shell (bash, zsh, dash, fish, csh), not only in POSIX ones.
#[cfg(unix)]
const SHELL_ENV_SCRIPT_LINES: &str = "echo OXMGR_SHELL_ENV_5b1c7e; env";

/// Identity resolved from a `user` setting, ready to be applied to a child.
#[derive(Debug, Clone)]
#[cfg(unix)]
pub(crate) struct UserIdentity {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: Option<PathBuf>,
    /// The user's login shell, as recorded in the user database.
    pub shell: PathBuf,
    /// Whether the child has to change its user. It does not when the daemon
    /// already runs as the configured user.
    pub switching: bool,
}

/// What [`prepare_command`] arranged for a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(unix)]
pub(crate) struct PreparedCommand {
    /// The working directory is entered as the configured user, by the
    /// switch. The caller must then not set it on the command as well: that
    /// would enter it a second time, as the daemon's user and relative to the
    /// directory already entered.
    pub cwd_entered: bool,
    /// The command runs as a different user than the daemon.
    pub switches_user: bool,
}

/// Name of the user who owns a process, as shown for a running process.
/// It is the account name where the system has one for the owner, and the
/// user id itself otherwise.
pub(crate) fn user_name(uid: &sysinfo::Uid) -> String {
    sysinfo::Users::new_with_refreshed_list()
        .ok()
        .and_then(|users| {
            users
                .get_user_by_id(uid)
                .map(|user| user.name().to_string())
        })
        .unwrap_or_else(|| uid.to_string())
}

/// Trims a `user` setting and rejects empty values so a stray `user = ""`
/// in an oxfile does not silently mean "same user as the daemon".
#[cfg(unix)]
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
/// id, into the concrete identity used to run the child.
///
/// Returns `Ok(None)` only when the setting is absent. A setting that names
/// the daemon's own user is resolved as well, so that the child gets that
/// user's environment like any other configured user; only the identity
/// switch itself is then skipped.
///
/// A daemon that does not run as root cannot start a process as root:
/// whichever privilege lets it change user would otherwise turn that process
/// into a full root process.
#[cfg(unix)]
pub(crate) fn resolve_user(user: Option<&str>) -> Result<Option<UserIdentity>> {
    let Some(user) = user else {
        return Ok(None);
    };

    // getpwnam_r/getpwuid_r report a missing account as an ENOENT error code
    // rather than an empty result, so normalize that into `Ok(None)` here.
    let lookup_entry =
        |lookup: nix::Result<Option<nix::unistd::User>>| -> Result<Option<nix::unistd::User>> {
            match lookup {
                Ok(entry) => Ok(entry),
                Err(nix::errno::Errno::ENOENT) => Ok(None),
                Err(err) => Err(anyhow::anyhow!("failed to look up user `{user}`: {err}")),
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

    let root = nix::unistd::Uid::from_raw(0);
    if user_entry.uid == root && nix::unistd::geteuid() != root {
        anyhow::bail!(
            "user `{user}` is root and the daemon does not run as root; \
             a daemon that is not root cannot start a process as root"
        );
    }

    let daemon_uid = nix::unistd::getuid();
    let switching = user_entry.uid != daemon_uid || daemon_uid != nix::unistd::geteuid();

    Ok(Some(UserIdentity {
        name: user_entry.name,
        uid: user_entry.uid.as_raw(),
        gid: user_entry.gid.as_raw(),
        home: Some(PathBuf::from(&user_entry.dir)),
        shell: PathBuf::from(&user_entry.shell),
        switching,
    }))
}

/// Builds the `pre_exec` closure shared by every spawn site: it detaches the
/// child into its own process group (so stop/restart can target the full tree)
/// and, when the child has to change user, drops to that user's gid/uid, after
/// clearing the supplementary groups.
///
/// A `dir` is entered last, after the switch, as the configured user. That is
/// what makes a working directory inside that user's home directory usable:
/// the daemon's own user cannot enter it.
///
/// The identity calls are deliberately ordered `setgroups` -> `setgid` ->
/// `setuid`: each privilege is dropped only after the ones still needed are
/// used.
#[cfg(unix)]
pub(crate) fn make_pre_exec(
    identity: Option<UserIdentity>,
    dir: Option<CString>,
) -> impl FnMut() -> std::io::Result<()> + Send + 'static {
    move || {
        // SAFETY: raw syscalls only (no allocation, no locks), which is what
        // the pre_exec hook of a forked child requires.
        unsafe {
            if nix::libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(identity) = identity.as_ref().filter(|identity| identity.switching) {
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
            if let Some(dir) = dir.as_ref() {
                if nix::libc::chdir(dir.as_ptr()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
        }
        Ok(())
    }
}

/// Encodes a working directory for `chdir` in the child, where no memory may
/// be allocated.
#[cfg(unix)]
fn directory_for_chdir(dir: &Path) -> Result<CString> {
    let bytes = dir.as_os_str().as_bytes();
    anyhow::ensure!(
        !bytes.contains(&0),
        "working directory `{}` contains a NUL byte",
        dir.display()
    );
    Ok(CString::new(bytes)?)
}

/// The environment of the user's own login session, as their shell reports it.
///
/// The daemon's environment is never part of it: the shell runs as the user,
/// with only the account's `HOME`, `USER`, `LOGNAME`, `SHELL` and a base
/// `PATH`, so what comes back is what a login session of that user sets up.
/// The shell is started as a login and interactive shell, because that is how
/// a login session starts it and because path additions are usually kept in
/// the interactive startup files (`~/.zshrc`, `~/.bashrc`).
///
/// The result is reused for [`SHELL_ENV_TTL`]. A failure is remembered for
/// [`SHELL_ENV_FAILURE_TTL`] and not tried again in that time.
#[cfg(unix)]
pub(crate) async fn shell_environment(identity: &UserIdentity) -> Result<HashMap<String, String>> {
    let key = (identity.uid, identity.shell.clone());
    {
        let cache = shell_env_cache().lock().unwrap();
        if let Some((captured_at, entry)) = cache.get(&key) {
            match entry {
                ShellEnvEntry::Ready(env) if captured_at.elapsed() < SHELL_ENV_TTL => {
                    return Ok(env.clone());
                }
                ShellEnvEntry::Failed(reason) if captured_at.elapsed() < SHELL_ENV_FAILURE_TTL => {
                    anyhow::bail!(
                        "{reason} (the shell was not started again; a new attempt is made {} seconds after the failure)",
                        SHELL_ENV_FAILURE_TTL.as_secs()
                    );
                }
                _ => {}
            }
        }
    }

    let captured = capture_shell_environment(identity).await;
    let entry = match &captured {
        Ok(env) => ShellEnvEntry::Ready(env.clone()),
        Err(err) => ShellEnvEntry::Failed(format!("{err:#}")),
    };
    shell_env_cache()
        .lock()
        .unwrap()
        .insert(key, (Instant::now(), entry));
    captured
}

/// An environment reported by a user's login shell, or the reason none was.
#[cfg(unix)]
enum ShellEnvEntry {
    Ready(HashMap<String, String>),
    Failed(String),
}

/// Environments reported by login shells, keyed by user id and shell, with
/// the time of the capture.
#[cfg(unix)]
type ShellEnvCache = HashMap<(u32, PathBuf), (Instant, ShellEnvEntry)>;

#[cfg(unix)]
fn shell_env_cache() -> &'static Mutex<ShellEnvCache> {
    static CACHE: OnceLock<Mutex<ShellEnvCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(unix)]
async fn capture_shell_environment(identity: &UserIdentity) -> Result<HashMap<String, String>> {
    let shell_name = identity
        .shell
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    // The shell and the home directory are not checked here: this runs as the
    // daemon's user, which may be refused a look into the user's home where
    // both often live, such as a shell installed by Nix or Home Manager. The
    // shell is started as the user, who reports whether either is missing.
    if matches!(shell_name, "nologin" | "false") {
        anyhow::bail!(
            "user `{}` has no usable login shell ({})",
            identity.name,
            identity.shell.display()
        );
    }
    let home = identity
        .home
        .as_deref()
        .map(directory_for_chdir)
        .transpose()?;

    // `env -0` is tried first; only a platform whose `env` lacks `-0` reports
    // nothing for it.
    for script in [SHELL_ENV_SCRIPT_NUL, SHELL_ENV_SCRIPT_LINES] {
        let raw = run_login_shell(identity, home.as_ref(), script).await?;
        let env = parse_shell_environment(&raw);
        if env.contains_key("PATH") {
            return Ok(env);
        }
    }
    anyhow::bail!(
        "the login shell of user `{}` did not report an environment",
        identity.name
    )
}

/// Runs a script in the user's login shell (`<shell> -ilc`) and returns what
/// it printed.
///
/// The shell runs as the user, not as the daemon, or it would set up the
/// daemon user's environment. It starts where a login session starts, in the
/// user's home directory, which only the user can enter.
#[cfg(unix)]
async fn run_login_shell(
    identity: &UserIdentity,
    home: Option<&CString>,
    script: &'static str,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let mut command = tokio::process::Command::new(&identity.shell);
    unsafe {
        command.pre_exec(make_pre_exec(Some(identity.clone()), home.cloned()));
    }
    let mut child = command
        .args(["-ilc", script])
        .env_clear()
        .envs(login_base_environment(identity))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| {
            format!(
                "failed to start the login shell of user `{}`",
                identity.name
            )
        })?;
    let mut stdout = child.stdout.take().context("login shell has no stdout")?;
    let shell_pid = child.id().context("login shell has no pid")?;

    // Whatever ends this function early, on a timeout or because the task is
    // dropped, takes the shell's whole process group down, so nothing its
    // startup files started is left behind.
    let mut group = KillProcessGroupOnDrop(Some(shell_pid));

    let mut raw = Vec::new();
    let read = tokio::time::timeout(SHELL_ENV_TIMEOUT, async {
        let mut chunk = [0_u8; 8192];
        loop {
            let read = stdout
                .read(&mut chunk)
                .await
                .context("failed to read the environment reported by the login shell")?;
            if read == 0 {
                return Ok(());
            }
            let room = SHELL_ENV_MAX_BYTES + 1 - raw.len();
            raw.extend_from_slice(&chunk[..read.min(room)]);
            if raw.len() > SHELL_ENV_MAX_BYTES {
                anyhow::bail!("the login shell reported more than {SHELL_ENV_MAX_BYTES} bytes");
            }
        }
    })
    .await;
    let outcome = match read {
        Ok(outcome) => outcome,
        Err(_) => anyhow::bail!(
            "the login shell of user `{}` did not finish within {} seconds",
            identity.name,
            SHELL_ENV_TIMEOUT.as_secs()
        ),
    };

    group.disarm();
    kill_process_group(shell_pid);
    let _ = child.wait().await;
    outcome?;
    Ok(raw)
}

/// Kills a process group when dropped, unless disarmed: the group id is the
/// pid of the process that created it.
#[cfg(unix)]
struct KillProcessGroupOnDrop(Option<u32>);

#[cfg(unix)]
impl KillProcessGroupOnDrop {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

#[cfg(unix)]
impl Drop for KillProcessGroupOnDrop {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            kill_process_group(pid);
        }
    }
}

/// Sends `SIGKILL` to a process group, ignoring the result: the group may
/// have exited already.
#[cfg(unix)]
fn kill_process_group(pid: u32) {
    // SAFETY: signalling the process group of a child we created.
    unsafe {
        nix::libc::kill(-(pid as nix::libc::pid_t), nix::libc::SIGKILL);
    }
}

/// The variables a child gets before anything else is known about the
/// user's environment. Nothing of the daemon's own environment is included.
#[cfg(unix)]
fn login_base_environment(identity: &UserIdentity) -> [(String, String); 5] {
    [
        (
            "HOME".to_string(),
            identity
                .home
                .as_deref()
                .unwrap_or_else(|| Path::new(""))
                .to_string_lossy()
                .into_owned(),
        ),
        ("USER".to_string(), identity.name.clone()),
        ("LOGNAME".to_string(), identity.name.clone()),
        (
            "SHELL".to_string(),
            identity.shell.to_string_lossy().into_owned(),
        ),
        ("PATH".to_string(), SHELL_ENV_BASE_PATH.to_string()),
    ]
}

/// Extracts the user's variables from what the user's shell printed.
#[cfg(unix)]
fn parse_shell_environment(raw: &[u8]) -> HashMap<String, String> {
    let Some(marker_at) = raw
        .windows(SHELL_ENV_MARKER.len())
        .rposition(|window| window == SHELL_ENV_MARKER)
    else {
        return HashMap::new();
    };
    let body = &raw[marker_at + SHELL_ENV_MARKER.len()..];
    // The marker is a line of its own; stdout that does not end it is a shell
    // that did not run the script as written.
    let Some(line_end) = body.iter().position(|byte| *byte == b'\n') else {
        return HashMap::new();
    };
    let body = &body[line_end + 1..];
    let separator = if body.contains(&0) { 0 } else { b'\n' };

    body.split(|byte| *byte == separator)
        .filter_map(|entry| {
            let separator_at = entry.iter().position(|byte| *byte == b'=')?;
            let key = String::from_utf8_lossy(&entry[..separator_at]);
            let key = key.trim().to_string();
            if key.is_empty()
                || key.contains(['\n', '\r'])
                || SHELL_ENV_DROP.contains(&key.as_str())
                || key.starts_with("BASH_FUNC_")
            {
                return None;
            }
            let mut value = String::from_utf8_lossy(&entry[separator_at + 1..]).into_owned();
            if separator == b'\n' {
                // One entry per line: a line ending is not part of the value.
                while value.ends_with('\r') {
                    value.pop();
                }
            }
            Some((key, value))
        })
        .collect()
}

/// Prepares a command to run as the configured user: the child is switched to
/// that user in `pre_exec`, the working directory is entered as that user, and
/// its environment is the user's own rather than the daemon's.
///
/// The daemon's environment is not passed on. When `use_shell_env` is set, the
/// environment is the one the user's login session provides. Without it, or
/// when the user's shell cannot provide one (reported as a warning in the
/// log), only the account's `HOME`, `USER`, `LOGNAME`, `SHELL` and a base
/// `PATH` are set. The caller adds its own variables after calling this, and
/// those override what is set here; anything set on `command` before is
/// discarded.
///
/// A command without a configured user is left as it is.
#[cfg(unix)]
pub(crate) async fn prepare_command(
    command: &mut tokio::process::Command,
    identity: Option<UserIdentity>,
    use_shell_env: bool,
    process_name: &str,
    cwd: Option<&Path>,
) -> Result<PreparedCommand> {
    let Some(identity) = identity else {
        unsafe {
            command.pre_exec(make_pre_exec(None, None));
        }
        return Ok(PreparedCommand {
            cwd_entered: false,
            switches_user: false,
        });
    };

    command.env_clear().envs(login_base_environment(&identity));
    if use_shell_env {
        match shell_environment(&identity).await {
            Ok(env) => {
                command.envs(&env);
            }
            Err(err) => {
                tracing::warn!(
                    "process {process_name}: not using the shell environment of user `{}`: {err:#}",
                    identity.name
                );
            }
        }
    }
    let cwd_entered = cwd.is_some();
    let switches_user = identity.switching;
    let dir = match cwd {
        Some(cwd) => Some(directory_for_chdir(cwd)?),
        None => None,
    };
    unsafe {
        command.pre_exec(make_pre_exec(Some(identity), dir));
    }
    Ok(PreparedCommand {
        cwd_entered,
        switches_user,
    })
}

/// Message appended when a user switch is refused, pointing at the two ways a
/// daemon can be allowed to change user.
#[cfg(unix)]
pub(crate) const PRIVILEGE_HINT: &str =
    "switching to the configured user requires the daemon to run as root, or the \
     oxmgr binary to carry the capabilities (sudo setcap \
     cap_setuid,cap_setgid,cap_kill+eip <oxmgr-binary>); the binary must then not \
     be executable by users who may not start processes as others";

/// Turns a failed spawn into an error that says whether the user switch was
/// the cause.
///
/// The switch runs in the child before the working directory is entered and
/// the command is executed, so an `EPERM` here is the daemon being refused
/// the switch. Any other failure came after the switch succeeded, and the
/// switch is not the thing to fix; what is left is the working directory
/// (when `cwd_entered`) and the command itself, both reached as the
/// configured user.
#[cfg(unix)]
pub(crate) fn spawn_error(
    command: &str,
    user: &str,
    err: &std::io::Error,
    cwd_entered: bool,
) -> anyhow::Error {
    if err.raw_os_error() == Some(nix::libc::EPERM) {
        return anyhow::anyhow!(
            "failed to spawn {command} as user `{user}`: {err}; {PRIVILEGE_HINT}"
        );
    }
    if cwd_entered {
        return anyhow::anyhow!(
            "failed to spawn {command} as user `{user}`: {err}; the switch to user `{user}` \
             succeeded and no privilege is missing, so check that user `{user}` can enter \
             the working directory and execute this command (the executable and every \
             directory on its path)"
        );
    }
    anyhow::anyhow!(
        "failed to spawn {command} as user `{user}`: {err}; the switch to user `{user}` \
         succeeded and no privilege is missing, so check that user `{user}` can \
         execute this command (the executable and every directory on its path)"
    )
}

#[cfg(not(unix))]
mod other_platforms {
    use anyhow::Result;

    /// Trims a `user` setting and rejects empty values.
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
}

#[cfg(not(unix))]
pub(crate) use other_platforms::normalize_user;

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    #[cfg(unix)]
    fn resolve_user_refuses_root_for_a_daemon_that_is_not_root() {
        if nix::unistd::geteuid() == nix::unistd::Uid::from_raw(0) {
            // Nothing to refuse: a root daemon may start processes as root.
            return;
        }
        for root in ["root", "0"] {
            let err = resolve_user(Some(root)).expect_err("root must be refused");
            assert!(
                format!("{err:#}").contains("cannot start a process as root"),
                "{root}: {err:#}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn resolve_user_skips_the_switch_for_the_daemons_own_user() {
        let own = nix::unistd::User::from_uid(nix::unistd::getuid())
            .expect("lookup of the daemon's own user")
            .expect("the daemon's own user exists");
        let same = resolve_user(Some(&own.name))
            .expect("own user resolves")
            .expect("an explicit user is still resolved");
        assert!(!same.switching);
        assert_eq!(same.uid, own.uid.as_raw());
    }

    #[test]
    #[cfg(unix)]
    fn resolve_user_rejects_unknown_user() {
        let err =
            resolve_user(Some("definitely-not-a-user-xyz")).expect_err("unknown user should fail");
        assert!(format!("{err:#}").contains("unknown user"));
    }

    #[test]
    #[cfg(unix)]
    fn spawn_error_blames_privileges_only_for_eperm() {
        let eperm = std::io::Error::from_raw_os_error(nix::libc::EPERM);
        let denied = std::io::Error::from_raw_os_error(nix::libc::EACCES);

        let privilege_problem =
            |err: &std::io::Error| format!("{:#}", spawn_error("node server.js", "web", err, true));
        assert!(
            privilege_problem(&eperm).contains("cap_setuid,cap_setgid,cap_kill"),
            "{}",
            privilege_problem(&eperm)
        );

        let with_cwd = format!("{:#}", spawn_error("node server.js", "web", &denied, true));
        assert!(with_cwd.contains("no privilege is missing"), "{with_cwd}");
        assert!(
            with_cwd.contains("enter the working directory"),
            "{with_cwd}"
        );
        assert!(!with_cwd.contains("cap_setuid"), "{with_cwd}");

        let without_cwd = format!("{:#}", spawn_error("node server.js", "web", &denied, false));
        assert!(
            without_cwd.contains("no privilege is missing"),
            "{without_cwd}"
        );
        assert!(
            without_cwd.contains("execute this command"),
            "{without_cwd}"
        );
        assert!(!without_cwd.contains("working directory"), "{without_cwd}");
        assert!(!without_cwd.contains("cap_setuid"), "{without_cwd}");
    }

    #[test]
    #[cfg(unix)]
    fn parse_shell_environment_keeps_only_the_users_variables() {
        let marker = String::from_utf8(SHELL_ENV_MARKER.to_vec()).unwrap();
        let raw = format!(
            "\x1b[32mwelcome{marker}\r\nHOME=/home/web\0PATH=/home/web/bin:/usr/bin\0NOTE=a=b\nsecond line\0PWD=/tmp\0OLDPWD=/x\0SHLVL=2\0_=env\0BASH_FUNC_f%%=() {{\n}}\0\n"
        );
        let env = parse_shell_environment(raw.as_bytes());
        assert_eq!(
            env,
            HashMap::from([
                ("HOME".to_string(), "/home/web".to_string()),
                ("PATH".to_string(), "/home/web/bin:/usr/bin".to_string()),
                ("NOTE".to_string(), "a=b\nsecond line".to_string()),
            ])
        );

        // Without `env -0`, entries are one per line and `\r` is not part of the key.
        let lines = format!("{marker}\nHOME=/home/web\r\nPATH=/usr/bin\r\nNO_VALUE\r\n");
        let env = parse_shell_environment(lines.as_bytes());
        assert_eq!(
            env,
            HashMap::from([
                ("HOME".to_string(), "/home/web".to_string()),
                ("PATH".to_string(), "/usr/bin".to_string()),
            ])
        );

        assert!(parse_shell_environment(b"no marker here").is_empty());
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

    #[test]
    fn resolve_user_accepts_a_numeric_user_id() {
        let uid = nix::unistd::getuid();
        if nix::unistd::geteuid().is_root() {
            // Nothing to resolve here: root is refused only for a daemon
            // that does not run as root, which the previous test covers.
            return;
        }
        let identity = resolve_user(Some(&uid.to_string()))
            .unwrap()
            .expect("the daemon's own user id is resolved");
        assert_eq!(identity.uid, uid.as_raw());
        // The daemon already runs as this user, so there is nothing to switch.
        assert!(!identity.switching);
    }

    #[tokio::test]
    async fn prepare_command_keeps_the_daemons_environment_from_a_configured_user() {
        let user = nix::unistd::User::from_uid(nix::unistd::getuid())
            .unwrap()
            .expect("the daemon's user is in the user database")
            .name;
        let identity = resolve_user(Some(&user))
            .unwrap()
            .expect("the daemon's own user is resolved");
        // No identity switch, but the environment rules still apply.
        assert!(!identity.switching);

        let mut command = tokio::process::Command::new("true");
        command.env("OXMGR_DAEMON_ONLY", "leaked");
        let prepared = prepare_command(
            &mut command,
            Some(identity.clone()),
            false,
            "test",
            Some(Path::new("/")),
        )
        .await
        .unwrap();
        assert_eq!(
            prepared,
            PreparedCommand {
                cwd_entered: true,
                switches_user: false
            }
        );

        let env: HashMap<String, Option<String>> = command
            .as_std()
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(env.len(), 5, "{env:?}");
        assert!(env.contains_key("PATH"));
        assert!(env.contains_key("SHELL"));
        assert!(env.contains_key("LOGNAME"));
        assert_eq!(
            env.get("USER").and_then(|value| value.as_deref()),
            Some(identity.name.as_str())
        );
        let home = identity
            .home
            .as_deref()
            .unwrap_or_else(|| Path::new(""))
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            env.get("HOME").and_then(|value| value.as_deref()),
            Some(home.as_str())
        );
        assert!(!env.contains_key("OXMGR_DAEMON_ONLY"));
    }
}
