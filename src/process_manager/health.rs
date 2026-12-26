use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::process::Command;

use super::spawn::parse_command_line;
use crate::process::{HealthCheck, ManagedProcess};

pub(super) async fn execute_health_check(
    process: &ManagedProcess,
    check: &HealthCheck,
) -> Result<()> {
    let (command, args) = parse_command_line(&check.command)?;

    let mut command = Command::new(command);
    // A process that runs as a configured user has its health check run as
    // that user too, with that user's environment: the daemon's own user
    // cannot enter a working directory inside the user's home, and the check
    // usually calls a program installed by the user.
    #[cfg(unix)]
    let cwd_entered = {
        let identity =
            crate::process::privilege::resolve_user(process.user.as_deref()).map_err(|err| {
                anyhow::anyhow!(
                    "failed to resolve the user for the health check of {}: {err:#}",
                    process.name
                )
            })?;
        crate::process::privilege::prepare_command(
            &mut command,
            identity,
            process.shell_env,
            &process.name,
            process.cwd.as_deref(),
        )
        .await?
        .cwd_entered
    };
    #[cfg(not(unix))]
    let cwd_entered = false;
    let command = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .envs(&process.env);
    if !cwd_entered {
        let fallback = std::env::current_dir()?;
        command.current_dir(process.cwd.as_ref().unwrap_or(&fallback));
    }
    let mut child = command
        .spawn()
        .context("failed to spawn health-check command")?;

    match tokio::time::timeout(Duration::from_secs(check.timeout_secs.max(1)), child.wait()).await {
        Ok(wait_result) => {
            let status = wait_result.context("health-check wait failed")?;
            if status.success() {
                Ok(())
            } else {
                anyhow::bail!("health command exited with {:?}", status.code())
            }
        }
        Err(_) => {
            let _ = child.kill().await;
            anyhow::bail!("health command timed out after {}s", check.timeout_secs)
        }
    }
}
