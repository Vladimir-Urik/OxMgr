//! Access to the systemd manager of the current user.
//!
//! `systemctl --user` finds that manager through `XDG_RUNTIME_DIR`, which only
//! a login session sets. After `su`, under `sudo`, in cron or in a container
//! shell it is missing (or still names the previous user's directory), and every
//! call fails with "Failed to connect to user scope bus". The helpers here fill
//! it in from the effective user id.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use super::common::current_uid_string;

/// How long a user manager that lingering has just started may take to answer.
const USER_MANAGER_TIMEOUT: Duration = Duration::from_secs(10);

/// `systemctl --user`, pointed at the runtime directory of the effective user.
pub(super) fn systemctl_user() -> StdCommand {
    let mut command = StdCommand::new("systemctl");
    command.arg("--user");
    let runtime_dir = runtime_dir_override(
        std::env::var_os("XDG_RUNTIME_DIR"),
        &current_uid_string(),
        owner_uid,
    );
    if let Some(runtime_dir) = runtime_dir {
        command
            .env("XDG_RUNTIME_DIR", runtime_dir)
            // An inherited bus address belongs to the same foreign session.
            .env_remove("DBUS_SESSION_BUS_ADDRESS");
    }
    command
}

/// Enables lingering and waits until the user manager answers.
///
/// Lingering keeps the manager running without a login session, so it has to
/// come first: for a user who is not logged in it is what starts the manager.
pub(super) fn ensure_user_manager() -> Result<()> {
    let uid = current_uid_string();
    let linger = enable_linger(&uid);
    let wait = if linger.is_ok() {
        USER_MANAGER_TIMEOUT
    } else {
        Duration::ZERO
    };

    let deadline = Instant::now() + wait;
    let error = loop {
        let output = systemctl_user()
            .arg("show-environment")
            .output()
            .context("failed to run 'systemctl'")?;
        if output.status.success() {
            if let Err(err) = linger {
                eprintln!(
                    "warning: could not enable lingering ({err:#}); the service will stop when \
                     you log out. Run `sudo loginctl enable-linger {uid}` to keep it running."
                );
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            break String::from_utf8_lossy(&output.stderr).trim().to_string();
        }
        sleep(Duration::from_millis(200));
    };

    let linger_detail = match linger {
        Ok(()) => String::new(),
        Err(err) => format!("\nenabling lingering failed too: {err:#}"),
    };
    anyhow::bail!(
        "the systemd user manager of uid {uid} is not reachable: {error}{linger_detail}\n\
         Start it with `sudo loginctl enable-linger {uid}`, then run `oxmgr service install` again."
    )
}

fn enable_linger(uid: &str) -> Result<()> {
    // By id rather than `$USER`, which still names the previous user after `su`.
    let output = StdCommand::new("loginctl")
        .args(["enable-linger", uid])
        .output()
        .context("failed to run 'loginctl'")?;
    if !output.status.success() {
        anyhow::bail!("{}", String::from_utf8_lossy(&output.stderr).trim());
    }
    Ok(())
}

/// The runtime directory to use instead of the inherited one, or `None` when
/// the inherited one already belongs to this user.
fn runtime_dir_override(
    inherited: Option<OsString>,
    uid: &str,
    owner: impl Fn(&Path) -> Option<String>,
) -> Option<PathBuf> {
    let usable = inherited
        .filter(|value| !value.is_empty())
        .is_some_and(|value| owner(Path::new(&value)).as_deref() == Some(uid));
    (!usable).then(|| Path::new("/run/user").join(uid))
}

#[cfg(unix)]
fn owner_uid(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;

    std::fs::metadata(path)
        .ok()
        .map(|metadata| metadata.uid().to_string())
}

#[cfg(not(unix))]
fn owner_uid(_path: &Path) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::runtime_dir_override;
    use std::path::{Path, PathBuf};

    fn owner(path: &Path) -> Option<String> {
        match path.to_str() {
            Some("/run/user/1000") => Some("1000".to_string()),
            Some("/custom/runtime") => Some("1001".to_string()),
            _ => None,
        }
    }

    #[test]
    fn runtime_dir_is_derived_from_the_uid_when_unset_or_empty() {
        let expected = Some(PathBuf::from("/run/user/1001"));
        assert_eq!(runtime_dir_override(None, "1001", owner), expected);
        assert_eq!(
            runtime_dir_override(Some("".into()), "1001", owner),
            expected
        );
    }

    #[test]
    fn runtime_dir_of_another_user_or_a_missing_one_is_replaced() {
        let expected = Some(PathBuf::from("/run/user/1001"));
        for inherited in ["/run/user/1000", "/run/user/gone"] {
            assert_eq!(
                runtime_dir_override(Some(inherited.into()), "1001", owner),
                expected
            );
        }
    }

    #[test]
    fn own_runtime_dir_is_kept() {
        assert_eq!(
            runtime_dir_override(Some("/custom/runtime".into()), "1001", owner),
            None
        );
    }
}
