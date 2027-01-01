use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use serial_test::serial;

struct TestEnv {
    home: PathBuf,
    daemon_addr: String,
    api_addr: String,
    extra_env: Vec<(String, String)>,
}

static COMMAND_SEQ: AtomicU64 = AtomicU64::new(0);

impl TestEnv {
    fn new(prefix: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock failure")
            .as_nanos();
        let home = std::env::temp_dir().join(format!("oxmgr-e2e-{prefix}-{nonce}"));
        fs::create_dir_all(&home).expect("failed to create temporary home");

        Self {
            home,
            daemon_addr: free_local_addr(),
            // Keep the HTTP API off the per-user default port so tests never
            // collide with a daemon the developer is already running.
            api_addr: free_local_addr(),
            extra_env: Vec::new(),
        }
    }

    fn with_env(mut self, key: &str, value: &str) -> Self {
        self.extra_env.push((key.to_string(), value.to_string()));
        self
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxmgr"));
        command
            .args(args)
            .env("OXMGR_HOME", &self.home)
            .env("OXMGR_DAEMON_ADDR", &self.daemon_addr)
            .env("OXMGR_API_ADDR", &self.api_addr)
            .env("OXMGR_LOG_MAX_SIZE_MB", "1")
            .env("OXMGR_LOG_MAX_FILES", "3")
            .env("OXMGR_LOG_MAX_DAYS", "1")
            .env_remove("OXMGR_DASHBOARD")
            .env_remove("OXMGR_DASHBOARD_USER")
            .env_remove("OXMGR_DASHBOARD_PASS")
            .envs(self.extra_env.iter().map(|(k, v)| (k, v)));
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with(args, None)
    }

    fn run_in_dir(&self, args: &[&str], cwd: &Path) -> Output {
        self.run_with(args, Some(cwd))
    }

    fn run_with(&self, args: &[&str], cwd: Option<&Path>) -> Output {
        let command_id = COMMAND_SEQ.fetch_add(1, Ordering::Relaxed);
        let stdout_path = self.home.join(format!("cmd-{command_id}.stdout.log"));
        let stderr_path = self.home.join(format!("cmd-{command_id}.stderr.log"));
        let stdout_file = fs::File::create(&stdout_path).expect("failed to create stdout capture");
        let stderr_file = fs::File::create(&stderr_path).expect("failed to create stderr capture");

        let mut command = self.command(args);
        command
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }

        let mut child = command.spawn().expect("failed to spawn oxmgr command");

        let timeout = Duration::from_secs(60);
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    let status = child.wait().expect("failed to wait for oxmgr command");
                    return read_command_output(status, &stdout_path, &stderr_path);
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let status = child
                            .wait()
                            .expect("failed to wait for timed out oxmgr command");
                        let output = read_command_output(status, &stdout_path, &stderr_path);
                        panic!(
                            "oxmgr command timed out after {:?}: {:?}\nstdout:\n{}\nstderr:\n{}",
                            timeout,
                            args,
                            String::from_utf8_lossy(&output.stdout),
                            String::from_utf8_lossy(&output.stderr)
                        );
                    }
                    sleep(Duration::from_millis(100));
                }
                Err(err) => {
                    panic!("failed while waiting for oxmgr command {:?}: {err}", args);
                }
            }
        }
    }

    fn run_vec(&self, args: Vec<String>) -> Output {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run(&refs)
    }

    fn write_file(&self, relative: &str, contents: &str) -> PathBuf {
        let path = self.home.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("failed to create parent directory");
        }
        fs::write(&path, contents).expect("failed to write fixture file");
        path
    }
}

fn free_local_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind random port");
    let port = listener
        .local_addr()
        .expect("failed to resolve local addr")
        .port();
    format!("127.0.0.1:{port}")
}

fn read_command_output(status: ExitStatus, stdout_path: &Path, stderr_path: &Path) -> Output {
    let stdout = fs::read(stdout_path).expect("failed to read captured stdout");
    let stderr = fs::read(stderr_path).expect("failed to read captured stderr");
    let _ = fs::remove_file(stdout_path);
    let _ = fs::remove_file(stderr_path);

    Output {
        status,
        stdout,
        stderr,
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = self.run(&["daemon", "stop"]);
        let _ = fs::remove_dir_all(&self.home);
    }
}

fn wait_until<F>(timeout: Duration, mut predicate: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return true;
        }
        sleep(Duration::from_millis(150));
    }
    predicate()
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn normalize_path_for_compare(path: &Path) -> String {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    normalize_path_text_for_compare(&canonical.to_string_lossy())
}

fn normalize_path_text_for_compare(value: &str) -> String {
    let trimmed = value.trim().trim_matches('"');
    let canonical = fs::canonicalize(trimmed).unwrap_or_else(|_| PathBuf::from(trimmed));
    let rendered = canonical.to_string_lossy();

    #[cfg(windows)]
    {
        rendered
            .trim_start_matches(r"\\?\")
            .replace('/', "\\")
            .to_ascii_lowercase()
    }

    #[cfg(not(windows))]
    {
        rendered.into_owned()
    }
}

fn logs_contain_cwd_env_marker(log_output: &str, expected_cwd: &str, env_value: &str) -> bool {
    log_output.lines().any(|line| {
        let Some((cwd, logged_env_value)) = line.rsplit_once('|') else {
            return false;
        };

        if logged_env_value.trim() != env_value {
            return false;
        }

        let raw_cwd = cwd.trim();
        if normalize_path_text_for_compare(raw_cwd) == expected_cwd {
            return true;
        }

        // Log lines may be prefixed as "<timestamp>: <payload>" when log_date_format is set.
        if let Some((_, prefixed_cwd)) = raw_cwd.split_once(": ") {
            return normalize_path_text_for_compare(prefixed_cwd) == expected_cwd;
        }

        false
    })
}

fn status_field_value<'a>(status_output: &'a str, field: &str) -> Option<&'a str> {
    status_output.lines().find_map(|line| {
        let (label, value) = line.split_once(':')?;
        (label.trim() == field).then_some(value.trim())
    })
}

fn escape_toml_string(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn output_contains(output: &Output, needle: &str) -> bool {
    String::from_utf8_lossy(&output.stdout).contains(needle)
        || String::from_utf8_lossy(&output.stderr).contains(needle)
}

#[cfg(windows)]
fn sleep_command(seconds: u64) -> String {
    format!("powershell -NoProfile -Command \"Start-Sleep -Seconds {seconds}\"")
}

#[cfg(not(windows))]
fn sleep_command(seconds: u64) -> String {
    format!("sh -c 'sleep {seconds}'")
}

#[cfg(windows)]
fn echo_and_sleep_command(marker: &str, seconds: u64) -> String {
    format!(
        "powershell -NoProfile -Command \"Write-Output {marker}; Start-Sleep -Seconds {seconds}\""
    )
}

#[cfg(not(windows))]
fn echo_and_sleep_command(marker: &str, seconds: u64) -> String {
    format!("sh -c 'echo {marker}; sleep {seconds}'")
}

#[cfg(windows)]
fn echo_two_lines_and_sleep_command(first: &str, second: &str, seconds: u64) -> String {
    format!(
        "powershell -NoProfile -Command \"Write-Output {first}; Write-Output {second}; Start-Sleep -Seconds {seconds}\""
    )
}

#[cfg(not(windows))]
fn echo_two_lines_and_sleep_command(first: &str, second: &str, seconds: u64) -> String {
    format!("sh -c 'printf \"%s\\n%s\\n\" \"{first}\" \"{second}\"; sleep {seconds}'")
}

#[cfg(windows)]
fn print_pwd_and_env_then_sleep_command(env_key: &str, seconds: u64) -> String {
    format!(
        "powershell -NoProfile -Command \"$cwd = (Get-Location).Path; $value = [Environment]::GetEnvironmentVariable('{env_key}'); Write-Output \\\"$cwd|$value\\\"; Start-Sleep -Seconds {seconds}\""
    )
}

#[cfg(not(windows))]
fn print_pwd_and_env_then_sleep_command(env_key: &str, seconds: u64) -> String {
    format!("sh -c 'printf \"%s|%s\\n\" \"$PWD\" \"${{{env_key}}}\"; sleep {seconds}'")
}

fn parse_pid_from_status(output: &str) -> Option<u32> {
    output.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim() != "PID" {
            return None;
        }
        let value = value.trim();
        if value == "-" {
            None
        } else {
            value.parse::<u32>().ok()
        }
    })
}

fn wait_for_pid(env: &TestEnv, target: &str, timeout: Duration) -> Option<u32> {
    let mut pid = None;
    let found = wait_until(timeout, || {
        let output = env.run(&["status", target]);
        if !output.status.success() {
            return false;
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        pid = parse_pid_from_status(&stdout);
        pid.is_some()
    });

    if found {
        pid
    } else {
        None
    }
}

#[cfg(windows)]
fn force_kill_pid(pid: u32) {
    let status = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .status()
        .expect("failed to run taskkill");
    assert!(status.success(), "taskkill failed for pid {pid}: {status}");
}

#[cfg(not(windows))]
fn force_kill_pid(pid: u32) {
    let status = Command::new("kill")
        .args(["-9", &pid.to_string()])
        .status()
        .expect("failed to run kill -9");
    assert!(status.success(), "kill -9 failed for pid {pid}: {status}");
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_process_lifecycle() {
    let env = TestEnv::new("lifecycle");
    let command = sleep_command(15);

    let start = env.run_vec(vec![
        "start".to_string(),
        command,
        "--name".to_string(),
        "e2e".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );

    let list = env.run(&["list"]);
    assert!(
        list.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(
        list_stdout.contains("e2e"),
        "unexpected list output: {list_stdout}"
    );

    let restart = env.run(&["restart", "e2e"]);
    assert!(
        restart.status.success(),
        "restart failed: {}",
        String::from_utf8_lossy(&restart.stderr)
    );

    let stop = env.run(&["stop", "e2e"]);
    assert!(
        stop.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );

    let delete = env.run(&["delete", "e2e"]);
    assert!(
        delete.status.success(),
        "delete failed: {}",
        String::from_utf8_lossy(&delete.stderr)
    );
}

/// Ctrl-C and a closing terminal signal the whole foreground process group of
/// the CLI command that happened to start the daemon.
#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
#[cfg(unix)]
fn e2e_daemon_survives_signals_to_the_cli_process_group() {
    use nix::sys::signal::{killpg, Signal};
    use nix::unistd::Pid;
    use std::os::unix::process::CommandExt;

    for signal in [Signal::SIGINT, Signal::SIGHUP] {
        let env = TestEnv::new("detached");
        let mut start = env
            .command(&["start", &sleep_command(60), "--name", "detached"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .expect("failed to spawn oxmgr start");
        let group = Pid::from_raw(start.id() as i32);
        assert!(start.wait().expect("failed to wait for start").success());
        let pid = wait_for_pid(&env, "detached", Duration::from_secs(10));
        assert!(pid.is_some(), "process did not start");

        // Fails with ESRCH when, as intended, nothing is left in the group.
        let _ = killpg(group, signal);
        sleep(Duration::from_secs(1));

        let daemon_alive = std::net::TcpStream::connect(&env.daemon_addr).is_ok();
        let pid_after = wait_for_pid(&env, "detached", Duration::from_secs(10));
        let _ = env.run(&["delete", "detached"]);
        let _ = env.run(&["daemon", "stop"]);

        assert!(daemon_alive, "{signal} to the CLI's group ended the daemon");
        assert_eq!(pid, pid_after, "{signal} restarted the managed process");
    }
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_restart_all_and_config_lifecycle_targets() {
    let env = TestEnv::new("lifecycle-config-targets");
    let command = escape_toml_string(&sleep_command(25));
    let oxfile_path = env.write_file(
        "fixtures/oxfile.lifecycle.toml",
        &format!(
            r#"version = 1

[[apps]]
name = "web"
command = "{command}"
restart_policy = "never"
stop_timeout_secs = 1

[[apps]]
name = "worker"
command = "{command}"
restart_policy = "never"
stop_timeout_secs = 1
"#
        ),
    );

    let apply = env.run_vec(vec!["apply".to_string(), path_string(&oxfile_path)]);
    assert!(
        apply.status.success(),
        "apply failed: {}",
        String::from_utf8_lossy(&apply.stderr)
    );

    let first_web_pid =
        wait_for_pid(&env, "web", Duration::from_secs(8)).expect("expected web pid after apply");
    let first_worker_pid = wait_for_pid(&env, "worker", Duration::from_secs(8))
        .expect("expected worker pid after apply");

    let restart_all = env.run(&["restart", "all"]);
    assert!(
        restart_all.status.success(),
        "restart all failed: {}",
        String::from_utf8_lossy(&restart_all.stderr)
    );

    let web_restarted = wait_until(Duration::from_secs(8), || {
        let output = env.run(&["status", "web"]);
        output.status.success()
            && parse_pid_from_status(&String::from_utf8_lossy(&output.stdout))
                != Some(first_web_pid)
    });
    assert!(
        web_restarted,
        "expected web pid to change after restart all"
    );

    let worker_restarted = wait_until(Duration::from_secs(8), || {
        let output = env.run(&["status", "worker"]);
        output.status.success()
            && parse_pid_from_status(&String::from_utf8_lossy(&output.stdout))
                != Some(first_worker_pid)
    });
    assert!(
        worker_restarted,
        "expected worker pid to change after restart all"
    );

    let stop_from_config = env.run_vec(vec!["stop".to_string(), path_string(&oxfile_path)]);
    assert!(
        stop_from_config.status.success(),
        "stop from config failed: {}",
        String::from_utf8_lossy(&stop_from_config.stderr)
    );

    for name in ["web", "worker"] {
        let output = env.run(&["status", name]);
        assert!(
            output.status.success(),
            "status failed for {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("Status:      stopped"),
            "expected {name} to be stopped, got:\n{stdout}"
        );
    }

    let delete_from_config = env.run_vec(vec!["delete".to_string(), path_string(&oxfile_path)]);
    assert!(
        delete_from_config.status.success(),
        "delete from config failed: {}",
        String::from_utf8_lossy(&delete_from_config.stderr)
    );

    for name in ["web", "worker"] {
        let output = env.run(&["status", name]);
        assert!(
            !output.status.success(),
            "expected {name} to be deleted, got stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_validate_oxfile() {
    let env = TestEnv::new("validate");
    let oxfile = format!(
        "{}/docs/examples/oxfile.web-stack.toml",
        env!("CARGO_MANIFEST_DIR")
    );

    let output = env.run(&["validate", &oxfile]);
    assert!(
        output.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Config validation: OK") && stdout.contains("Format: oxfile.toml"),
        "unexpected validate output: {stdout}"
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_validate_accepts_ecosystem_json_input() {
    let env = TestEnv::new("validate-ecosystem-json");
    let ecosystem_path = env.write_file(
        "ecosystem.config.json",
        r#"{"apps":[{"name":"api","script":"server.js"}]}"#,
    );
    let output = env.run_vec(vec!["validate".to_string(), path_string(&ecosystem_path)]);

    assert!(
        output.status.success(),
        "validate failed for ecosystem input: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Config validation: OK") && stdout.contains("Format: ecosystem config"),
        "unexpected validate output\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_validate_accepts_ecosystem_js_input() {
    let env = TestEnv::new("validate-ecosystem-js");
    let ecosystem_path = env.write_file(
        "ecosystem.config.js",
        r#"
module.exports = {
  apps: [
    {
      name: "api",
      cmd: "node server.js",
      cwd: "/srv/api",
      watch: ["src"],
      ignore_watch: ["node_modules"],
      watch_delay: 1000,
      health_cmd: "curl -fsS http://127.0.0.1:3000/health",
      wait_ready: true,
      listen_timeout: 5000
    }
  ]
};
"#,
    );
    let output = env.run_vec(vec!["validate".to_string(), path_string(&ecosystem_path)]);

    assert!(
        output.status.success(),
        "validate failed for ecosystem js input: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Config validation: OK") && stdout.contains("Format: ecosystem config"),
        "unexpected validate output\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_convert_ecosystem_to_oxfile_and_validate() {
    let env = TestEnv::new("convert");
    let ecosystem_payload = json!({
        "apps": [
            {
                "name": "converted-app",
                "cmd": sleep_command(20),
                "autorestart": false,
                "max_restarts": 0,
                "stop_timeout": 1
            }
        ]
    });
    let ecosystem_path = env.write_file(
        "fixtures/ecosystem.config.json",
        &serde_json::to_string_pretty(&ecosystem_payload)
            .expect("failed to serialize ecosystem fixture"),
    );
    let oxfile_path = env.home.join("fixtures/oxfile.converted.toml");

    let convert = env.run_vec(vec![
        "convert".to_string(),
        path_string(&ecosystem_path),
        "--out".to_string(),
        path_string(&oxfile_path),
    ]);
    assert!(
        convert.status.success(),
        "convert failed: {}",
        String::from_utf8_lossy(&convert.stderr)
    );

    let generated =
        fs::read_to_string(&oxfile_path).expect("converted oxfile should exist and be readable");
    assert!(
        generated.contains("version = 1") && generated.contains("name = \"converted-app\""),
        "unexpected converted oxfile:\n{generated}"
    );

    let validate = env.run_vec(vec!["validate".to_string(), path_string(&oxfile_path)]);
    assert!(
        validate.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&validate.stderr)
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_apply_is_idempotent() {
    let env = TestEnv::new("apply-idempotent");
    let command = escape_toml_string(&sleep_command(25));
    let oxfile = format!(
        r#"version = 1

[[apps]]
name = "idempotent-app"
command = "{command}"
restart_policy = "never"
max_restarts = 0
stop_timeout_secs = 1
"#
    );
    let oxfile_path = env.write_file("fixtures/oxfile.idempotent.toml", &oxfile);

    let first_apply = env.run_vec(vec!["apply".to_string(), path_string(&oxfile_path)]);
    assert!(
        first_apply.status.success(),
        "first apply failed: {}",
        String::from_utf8_lossy(&first_apply.stderr)
    );
    let first_stdout = String::from_utf8_lossy(&first_apply.stdout);
    assert!(
        first_stdout.contains("Apply complete:") && first_stdout.contains("1 created"),
        "unexpected first apply output: {first_stdout}"
    );

    let second_apply = env.run_vec(vec!["apply".to_string(), path_string(&oxfile_path)]);
    assert!(
        second_apply.status.success(),
        "second apply failed: {}",
        String::from_utf8_lossy(&second_apply.stderr)
    );
    let second_stdout = String::from_utf8_lossy(&second_apply.stdout);
    assert!(
        second_stdout.contains("Apply complete:") && second_stdout.contains("1 unchanged"),
        "apply was not idempotent, output: {second_stdout}"
    );

    let _ = env.run(&["delete", "idempotent-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_apply_accepts_multiple_config_files() {
    let env = TestEnv::new("apply-multi-file");
    let command = escape_toml_string(&sleep_command(25));
    let core_path = env.write_file(
        "fixtures/oxfile.core.toml",
        &format!(
            r#"version = 1

[[apps]]
name = "db"
command = "{command}"
restart_policy = "never"
stop_timeout_secs = 1
"#
        ),
    );
    let worker_path = env.write_file(
        "fixtures/oxfile.worker.toml",
        &format!(
            r#"version = 1

[[apps]]
name = "worker"
command = "{command}"
restart_policy = "never"
stop_timeout_secs = 1
depends_on = ["db"]
"#
        ),
    );

    let validate = env.run_vec(vec![
        "validate".to_string(),
        path_string(&core_path),
        path_string(&worker_path),
    ]);
    assert!(
        validate.status.success(),
        "validate failed: {}",
        String::from_utf8_lossy(&validate.stderr)
    );
    let validate_stdout = String::from_utf8_lossy(&validate.stdout);
    assert!(
        validate_stdout.contains("Config validation: OK")
            && validate_stdout.contains("Format: multiple configs")
            && validate_stdout.contains("Apps: 2")
            && validate_stdout.contains("Expanded Processes: 2"),
        "unexpected validate output: {validate_stdout}"
    );

    let apply = env.run_vec(vec![
        "apply".to_string(),
        path_string(&core_path),
        path_string(&worker_path),
    ]);
    assert!(
        apply.status.success(),
        "apply failed: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_stdout = String::from_utf8_lossy(&apply.stdout);
    assert!(
        apply_stdout.contains("Apply complete:") && apply_stdout.contains("2 created"),
        "unexpected apply output: {apply_stdout}"
    );

    wait_for_pid(&env, "db", Duration::from_secs(8)).expect("expected db pid after apply");
    wait_for_pid(&env, "worker", Duration::from_secs(8)).expect("expected worker pid after apply");

    let list = env.run(&["list"]);
    assert!(
        list.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(
        list_stdout.contains("db") && list_stdout.contains("worker"),
        "unexpected list output: {list_stdout}"
    );

    let _ = env.run(&["delete", "db"]);
    let _ = env.run(&["delete", "worker"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_reload_replaces_pid() {
    let env = TestEnv::new("reload");
    let command = sleep_command(30);
    let start = env.run_vec(vec![
        "start".to_string(),
        command,
        "--name".to_string(),
        "reload-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );

    let old_pid = wait_for_pid(&env, "reload-app", Duration::from_secs(8))
        .expect("expected pid after starting process");

    let reload = env.run(&["reload", "reload-app"]);
    assert!(
        reload.status.success(),
        "reload failed: {}",
        String::from_utf8_lossy(&reload.stderr)
    );

    let mut new_pid = None;
    let replaced = wait_until(Duration::from_secs(8), || {
        let output = env.run(&["status", "reload-app"]);
        if !output.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        new_pid = parse_pid_from_status(&stdout);
        new_pid.is_some() && new_pid != Some(old_pid) && stdout.contains("Status:      running")
    });
    assert!(
        replaced,
        "expected reload to replace pid (old={old_pid}, new={new_pid:?})"
    );

    let _ = env.run(&["delete", "reload-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_crash_auto_restart_replaces_pid() {
    let env = TestEnv::new("crash-restart");
    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(30),
        "--name".to_string(),
        "crash-app".to_string(),
        "--restart".to_string(),
        "on-failure".to_string(),
        "--max-restarts".to_string(),
        "5".to_string(),
        "--restart-delay".to_string(),
        "0".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );

    let old_pid = wait_for_pid(&env, "crash-app", Duration::from_secs(8))
        .expect("expected crash-app pid after startup");
    force_kill_pid(old_pid);

    let mut new_pid = None;
    let mut last_status = String::new();
    let restarted = wait_until(Duration::from_secs(8), || {
        let output = env.run(&["status", "crash-app"]);
        if !output.status.success() {
            last_status = format!(
                "stdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return false;
        }

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        last_status = stdout.clone();
        new_pid = parse_pid_from_status(&stdout);
        new_pid.is_some() && new_pid != Some(old_pid) && stdout.contains("Status:      running")
    });
    assert!(
        restarted,
        "expected auto-restart to replace pid after crash (old={old_pid}, new={new_pid:?})\n{last_status}"
    );

    let _ = env.run(&["delete", "crash-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_logs_show_stdout_content() {
    let env = TestEnv::new("logs");
    let marker = "OXMGR_E2E_LOG_MARKER";
    let command = echo_and_sleep_command(marker, 15);
    let start = env.run_vec(vec![
        "start".to_string(),
        command,
        "--name".to_string(),
        "logs-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );

    let found = wait_until(Duration::from_secs(8), || {
        let logs = env.run(&["logs", "logs-app", "--lines", "50"]);
        if !logs.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&logs.stdout);
        stdout.contains(marker)
    });
    assert!(found, "expected marker to be present in logs output");

    let _ = env.run(&["delete", "logs-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_apply_prune_removes_unmanaged_process() {
    let env = TestEnv::new("apply-prune");

    let start_orphan = env.run_vec(vec![
        "start".to_string(),
        sleep_command(25),
        "--name".to_string(),
        "orphan-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start_orphan.status.success(),
        "failed to start orphan app: {}",
        String::from_utf8_lossy(&start_orphan.stderr)
    );
    wait_for_pid(&env, "orphan-app", Duration::from_secs(8))
        .expect("expected orphan app pid after startup");

    let oxfile = format!(
        r#"version = 1

[[apps]]
name = "managed-app"
command = "{command}"
restart_policy = "never"
max_restarts = 0
stop_timeout_secs = 1
"#,
        command = escape_toml_string(&sleep_command(25))
    );
    let oxfile_path = env.write_file("fixtures/oxfile.prune.toml", &oxfile);

    let apply = env.run_vec(vec![
        "apply".to_string(),
        path_string(&oxfile_path),
        "--prune".to_string(),
    ]);
    assert!(
        apply.status.success(),
        "apply --prune failed: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let apply_stdout = String::from_utf8_lossy(&apply.stdout);
    assert!(
        apply_stdout.contains("Apply complete:")
            && apply_stdout.contains("1 created")
            && apply_stdout.contains("1 pruned"),
        "unexpected apply --prune output: {apply_stdout}"
    );

    wait_for_pid(&env, "managed-app", Duration::from_secs(8))
        .expect("expected managed app pid after apply");

    let orphan_removed = wait_until(Duration::from_secs(8), || {
        let status = env.run(&["status", "orphan-app"]);
        !status.status.success()
    });
    assert!(orphan_removed, "expected orphan-app to be pruned");

    let list = env.run(&["list"]);
    assert!(
        list.status.success(),
        "list failed after apply --prune: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(
        list_stdout.contains("managed-app") && !list_stdout.contains("orphan-app"),
        "unexpected list output after prune: {list_stdout}"
    );

    let _ = env.run(&["delete", "managed-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_export_import_bundle_roundtrip() {
    let env = TestEnv::new("bundle-roundtrip");

    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(25),
        "--name".to_string(),
        "bundle-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
        "--namespace".to_string(),
        "bundle-ns".to_string(),
        "--max-memory-mb".to_string(),
        "64".to_string(),
        "--max-cpu-percent".to_string(),
        "25".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "bundle-app", Duration::from_secs(8))
        .expect("expected bundle-app pid after startup");

    let bundle_path = env.home.join("exports/bundle-app.oxpkg");
    let export = env.run_vec(vec![
        "export".to_string(),
        "bundle-app".to_string(),
        "--out".to_string(),
        path_string(&bundle_path),
    ]);
    assert!(
        export.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&export.stderr)
    );
    let export_stdout = String::from_utf8_lossy(&export.stdout);
    assert!(
        export_stdout.contains("Exported service bundle:")
            && export_stdout.contains(&path_string(&bundle_path)),
        "unexpected export output: {export_stdout}"
    );
    let bundle_bytes = fs::read(&bundle_path).expect("expected exported bundle to exist");
    assert!(
        !bundle_bytes.is_empty(),
        "expected exported bundle to contain data"
    );

    let delete_original = env.run(&["delete", "bundle-app"]);
    assert!(
        delete_original.status.success(),
        "failed to delete original bundle-app: {}",
        String::from_utf8_lossy(&delete_original.stderr)
    );

    let import = env.run_vec(vec!["import".to_string(), path_string(&bundle_path)]);
    assert!(
        import.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&import.stderr)
    );
    let import_stdout = String::from_utf8_lossy(&import.stdout);
    assert!(
        import_stdout.contains("Imported: 1 started, 0 failed"),
        "unexpected import output: {import_stdout}"
    );
    wait_for_pid(&env, "bundle-app", Duration::from_secs(8))
        .expect("expected bundle-app pid after import");

    let status = env.run(&["status", "bundle-app"]);
    assert!(
        status.status.success(),
        "status failed after import: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_stdout.contains("bundle-ns")
            && status_stdout.contains("memory=64 MB")
            && status_stdout.contains("cpu=25.0%")
            && status_stdout.contains("Policy:      never"),
        "unexpected imported status output:\n{status_stdout}"
    );

    let _ = env.run(&["delete", "bundle-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_start_applies_cwd_env_namespace_and_limits() {
    let env = TestEnv::new("start-options");
    let working_dir = env.home.join("workspace/service-a");
    fs::create_dir_all(&working_dir).expect("failed to create working directory fixture");

    let env_key = "OXMGR_E2E_MARKER";
    let env_value = "cwd-env-check";
    let start = env.run_vec(vec![
        "start".to_string(),
        print_pwd_and_env_then_sleep_command(env_key, 20),
        "--name".to_string(),
        "options-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
        "--cwd".to_string(),
        path_string(&working_dir),
        "--env".to_string(),
        format!("{env_key}={env_value}"),
        "--namespace".to_string(),
        "ops".to_string(),
        "--max-memory-mb".to_string(),
        "96".to_string(),
        "--max-cpu-percent".to_string(),
        "12.5".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start with options failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "options-app", Duration::from_secs(8))
        .expect("expected options-app pid after startup");

    let status = env.run(&["status", "options-app"]);
    assert!(
        status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_stdout.contains("Namespace:") && status_stdout.contains("ops"),
        "namespace missing from status output:\n{status_stdout}"
    );
    let expected_cwd = normalize_path_for_compare(&working_dir);
    let actual_cwd = status_field_value(&status_stdout, "Working Dir")
        .expect("Working Dir missing from status output");
    assert!(
        normalize_path_text_for_compare(actual_cwd) == expected_cwd,
        "working dir missing from status output:\n{status_stdout}"
    );
    assert!(
        status_stdout.contains("Limits:")
            && status_stdout.contains("memory=96 MB")
            && status_stdout.contains("cpu=12.5%"),
        "limits missing from status output:\n{status_stdout}"
    );

    let mut last_logs = String::new();
    let found_log_line = wait_until(Duration::from_secs(8), || {
        let logs = env.run(&["logs", "options-app", "--lines", "50"]);
        if !logs.status.success() {
            last_logs = format!(
                "stdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&logs.stdout),
                String::from_utf8_lossy(&logs.stderr)
            );
            return false;
        }
        let stdout = String::from_utf8_lossy(&logs.stdout).into_owned();
        last_logs = format!(
            "stdout:\n{}\nstderr:\n{}",
            stdout,
            String::from_utf8_lossy(&logs.stderr)
        );
        logs_contain_cwd_env_marker(&stdout, &expected_cwd, env_value)
    });
    assert!(
        found_log_line,
        "expected cwd/env marker in logs for {expected_cwd}|{env_value}\n{last_logs}"
    );

    let _ = env.run(&["delete", "options-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_start_defaults_cwd_to_invocation_directory() {
    let env = TestEnv::new("start-default-cwd");
    let working_dir = env.home.join("workspace/service-b");
    fs::create_dir_all(&working_dir).expect("failed to create working directory fixture");

    let env_key = "OXMGR_E2E_DEFAULT_CWD";
    let env_value = "cwd-default-check";
    let start = env.run_in_dir(
        &[
            "start",
            &print_pwd_and_env_then_sleep_command(env_key, 20),
            "--name",
            "default-cwd-app",
            "--restart",
            "never",
            "--stop-timeout",
            "1",
            "--env",
            &format!("{env_key}={env_value}"),
        ],
        &working_dir,
    );
    assert!(
        start.status.success(),
        "start with implicit cwd failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "default-cwd-app", Duration::from_secs(8))
        .expect("expected default-cwd-app pid after startup");

    let status = env.run(&["status", "default-cwd-app"]);
    assert!(
        status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    let expected_cwd = normalize_path_for_compare(&working_dir);
    let actual_cwd = status_field_value(&status_stdout, "Working Dir")
        .expect("Working Dir missing from status output");
    assert!(
        normalize_path_text_for_compare(actual_cwd) == expected_cwd,
        "working dir missing from status output:\n{status_stdout}"
    );

    let mut last_logs = String::new();
    let found_log_line = wait_until(Duration::from_secs(8), || {
        let logs = env.run(&["logs", "default-cwd-app", "--lines", "50"]);
        if !logs.status.success() {
            last_logs = format!(
                "stdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&logs.stdout),
                String::from_utf8_lossy(&logs.stderr)
            );
            return false;
        }
        let stdout = String::from_utf8_lossy(&logs.stdout).into_owned();
        last_logs = format!(
            "stdout:\n{}\nstderr:\n{}",
            stdout,
            String::from_utf8_lossy(&logs.stderr)
        );
        logs_contain_cwd_env_marker(&stdout, &expected_cwd, env_value)
    });
    assert!(
        found_log_line,
        "expected cwd/env marker in logs for {expected_cwd}|{env_value}\n{last_logs}"
    );

    let _ = env.run(&["delete", "default-cwd-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
#[cfg(not(windows))]
fn e2e_start_reuse_port_flag() {
    let env = TestEnv::new("reuse-port");
    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(20),
        "--name".to_string(),
        "reuse-port-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--reuse-port".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start with --reuse-port failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "reuse-port-app", Duration::from_secs(8))
        .expect("expected reuse-port-app pid after startup");

    let status = env.run(&["status", "reuse-port-app"]);
    assert!(
        status.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_stdout.contains("Reuse Port") && status_stdout.contains("enabled"),
        "reuse port missing from status output:\n{status_stdout}"
    );

    let _ = env.run(&["delete", "reuse-port-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
#[cfg(not(windows))]
fn e2e_pre_reload_cmd_runs_on_reload() {
    let env = TestEnv::new("pre-reload-cmd");
    let marker_path = env.home.join("pre-reload/marker.txt");
    let marker_parent = marker_path.parent().expect("marker should have parent dir");
    fs::create_dir_all(marker_parent).expect("failed to create marker dir");
    if marker_path.exists() {
        fs::remove_file(&marker_path).expect("failed to cleanup marker file");
    }

    let pre_cmd = format!("sh -c \"echo pre_reload > {}\"", path_string(&marker_path));

    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(20),
        "--name".to_string(),
        "pre-reload-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--pre-reload-cmd".to_string(),
        pre_cmd,
    ]);
    assert!(
        start.status.success(),
        "start with --pre-reload-cmd failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "pre-reload-app", Duration::from_secs(8))
        .expect("expected pre-reload-app pid after startup");

    assert!(
        !marker_path.exists(),
        "marker file should not exist before reload"
    );

    let reload = env.run(&["reload", "pre-reload-app"]);
    assert!(
        reload.status.success(),
        "reload failed: {}",
        String::from_utf8_lossy(&reload.stderr)
    );

    let created = wait_until(Duration::from_secs(8), || marker_path.exists());
    assert!(created, "marker file was not created by pre_reload_cmd");

    let _ = env.run(&["delete", "pre-reload-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
#[cfg(windows)]
fn e2e_pre_reload_cmd_runs_on_reload_windows() {
    let env = TestEnv::new("pre-reload-cmd-win");
    let marker_path = env.home.join("pre-reload/marker.txt");
    let marker_parent = marker_path.parent().expect("marker should have parent dir");
    fs::create_dir_all(marker_parent).expect("failed to create marker dir");
    if marker_path.exists() {
        fs::remove_file(&marker_path).expect("failed to cleanup marker file");
    }

    let marker_path_str = path_string(&marker_path);
    let pre_cmd = format!("echo pre_reload > {marker_path_str}");

    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(20),
        "--name".to_string(),
        "pre-reload-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--pre-reload-cmd".to_string(),
        pre_cmd,
    ]);
    assert!(
        start.status.success(),
        "start with --pre-reload-cmd failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "pre-reload-app", Duration::from_secs(8))
        .expect("expected pre-reload-app pid after startup");

    assert!(
        !marker_path.exists(),
        "marker file should not exist before reload"
    );

    let reload = env.run(&["reload", "pre-reload-app"]);
    assert!(
        reload.status.success(),
        "reload failed: {}",
        String::from_utf8_lossy(&reload.stderr)
    );

    let created = wait_until(Duration::from_secs(8), || marker_path.exists());
    assert!(created, "marker file was not created by pre_reload_cmd");

    let _ = env.run(&["delete", "pre-reload-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_validate_profile_and_only_reports_expanded_processes() {
    let env = TestEnv::new("validate-profile-only");
    let oxfile = format!(
        "{}/docs/examples/oxfile.profiles.toml",
        env!("CARGO_MANIFEST_DIR")
    );

    let output = env.run(&["validate", &oxfile, "--env", "prod", "--only", "api"]);
    assert!(
        output.status.success(),
        "validate with profile/only failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Config validation: OK")
            && stdout.contains("Profile: prod")
            && stdout.contains("Apps: 1")
            && stdout.contains("Format: oxfile.toml")
            && stdout.contains("Expanded Processes: 4"),
        "unexpected validate profile/only output:\n{stdout}"
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_validate_rejects_only_filter_without_matches() {
    let env = TestEnv::new("validate-only-miss");
    let oxfile = format!(
        "{}/docs/examples/oxfile.profiles.toml",
        env!("CARGO_MANIFEST_DIR")
    );

    let output = env.run(&["validate", &oxfile, "--only", "missing-app"]);
    assert!(
        !output.status.success(),
        "validate unexpectedly succeeded for missing --only match"
    );
    assert!(
        output_contains(&output, "no apps matched --only filter (missing-app)"),
        "unexpected validate --only failure\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_validate_rejects_invalid_cluster_command() {
    let env = TestEnv::new("validate-bad-cluster");
    let oxfile = env.write_file(
        "fixtures/oxfile.bad-cluster.toml",
        r#"version = 1

[[apps]]
name = "bad-cluster"
command = "python worker.py"
cluster_mode = true
cluster_instances = 2
"#,
    );

    let output = env.run_vec(vec!["validate".to_string(), path_string(&oxfile)]);
    assert!(
        !output.status.success(),
        "validate unexpectedly succeeded for invalid cluster command"
    );
    assert!(
        output_contains(&output, "cluster_mode but command is not Node.js"),
        "unexpected invalid cluster validation output\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_import_oxfile_profile_and_only_expands_instances() {
    let env = TestEnv::new("import-profile-only");
    let sleep = escape_toml_string(&sleep_command(25));
    let oxfile = format!(
        r#"version = 1

[[apps]]
name = "api"
command = "{sleep}"
restart_policy = "never"
max_restarts = 0
stop_timeout_secs = 1

[apps.profiles.prod]
instances = 2
namespace = "blue"

[apps.profiles.prod.env]
MODE = "prod"

[[apps]]
name = "worker"
command = "{sleep}"
restart_policy = "never"
max_restarts = 0
stop_timeout_secs = 1

[apps.profiles.prod]
disabled = true
"#
    );
    let oxfile_path = env.write_file("fixtures/oxfile.import-profile.toml", &oxfile);

    let import = env.run_vec(vec![
        "import".to_string(),
        path_string(&oxfile_path),
        "--env".to_string(),
        "prod".to_string(),
        "--only".to_string(),
        "api-0,api-1".to_string(),
    ]);
    assert!(
        import.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&import.stderr)
    );
    let import_stdout = String::from_utf8_lossy(&import.stdout);
    assert!(
        import_stdout.contains("Imported: 2 started, 0 failed"),
        "unexpected import output:\n{import_stdout}"
    );

    for target in ["api-0", "api-1"] {
        wait_for_pid(&env, target, Duration::from_secs(8))
            .unwrap_or_else(|| panic!("expected {target} pid after import"));
    }

    let list = env.run(&["list"]);
    assert!(
        list.status.success(),
        "list failed after import: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(
        list_stdout.contains("api-0")
            && list_stdout.contains("api-1")
            && !list_stdout.contains("worker"),
        "unexpected import list output:\n{list_stdout}"
    );

    let status = env.run(&["status", "api-0"]);
    assert!(
        status.status.success(),
        "status failed for imported api-0: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        status_stdout.contains("Namespace:") && status_stdout.contains("blue"),
        "expected namespace from profile in imported process status:\n{status_stdout}"
    );

    for target in ["api-0", "api-1"] {
        let _ = env.run(&["delete", target]);
    }
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_export_rejects_existing_output_file() {
    let env = TestEnv::new("export-existing-file");
    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(25),
        "--name".to_string(),
        "export-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "export-app", Duration::from_secs(8))
        .expect("expected export-app pid after startup");

    let bundle_path = env.write_file("exports/existing.oxpkg", "already here");
    let export = env.run_vec(vec![
        "export".to_string(),
        "export-app".to_string(),
        "--out".to_string(),
        path_string(&bundle_path),
    ]);
    assert!(
        !export.status.success(),
        "export unexpectedly succeeded despite existing output file"
    );
    assert!(
        output_contains(&export, "failed to create bundle file"),
        "unexpected export failure output\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&export.stdout),
        String::from_utf8_lossy(&export.stderr)
    );

    let _ = env.run(&["delete", "export-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_doctor_reports_running_daemon_and_processes() {
    let env = TestEnv::new("doctor");
    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(20),
        "--name".to_string(),
        "doctor-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "doctor-app", Duration::from_secs(8))
        .expect("expected doctor-app pid after startup");

    let doctor = env.run(&["doctor"]);
    assert!(
        doctor.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let stdout = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        stdout.contains("Oxmgr doctor")
            && stdout.contains("[OK] daemon_ping")
            && stdout.contains("[OK] daemon_list")
            && stdout.contains("1 managed process(es)"),
        "unexpected doctor output:\n{stdout}"
    );

    let _ = env.run(&["delete", "doctor-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_start_rejects_cluster_instances_without_cluster() {
    let env = TestEnv::new("start-bad-cluster");
    let output = env.run_vec(vec![
        "start".to_string(),
        sleep_command(10),
        "--name".to_string(),
        "bad-cluster".to_string(),
        "--cluster-instances".to_string(),
        "2".to_string(),
    ]);

    assert!(
        !output.status.success(),
        "start unexpectedly succeeded without --cluster"
    );
    assert!(
        output_contains(&output, "--cluster-instances requires --cluster"),
        "unexpected cluster validation output\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_list_empty_prints_no_managed_processes() {
    let env = TestEnv::new("list-empty");
    let list = env.run(&["list"]);
    assert!(
        list.status.success(),
        "list failed on empty env: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let stdout = String::from_utf8_lossy(&list.stdout);
    assert!(
        stdout.contains("No managed processes."),
        "unexpected empty list output:\n{stdout}"
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_list_json_emits_array_of_processes() {
    let env = TestEnv::new("list-json");

    // Empty environment: --json must emit a valid empty JSON array and exit cleanly.
    let empty = env.run(&["ls", "--json"]);
    assert!(
        empty.status.success(),
        "ls --json failed on empty env: {}",
        String::from_utf8_lossy(&empty.stderr)
    );
    let empty_stdout = String::from_utf8_lossy(&empty.stdout);
    let empty_value: serde_json::Value =
        serde_json::from_str(empty_stdout.trim()).expect("expected valid JSON for empty list");
    assert!(
        empty_value.is_array(),
        "expected JSON array for empty list, got:\n{empty_stdout}"
    );
    assert!(
        empty_value.as_array().unwrap().is_empty(),
        "expected empty JSON array, got:\n{empty_stdout}"
    );

    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(25),
        "--name".to_string(),
        "json-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "json-app", Duration::from_secs(8))
        .expect("expected json-app pid after startup");

    let list = env.run(&["ls", "--json"]);
    assert!(
        list.status.success(),
        "ls --json failed: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let processes: Vec<serde_json::Value> =
        serde_json::from_str(&String::from_utf8_lossy(&list.stdout))
            .expect("expected stdout to be a JSON array of processes");

    let json_app = processes
        .iter()
        .find(|p| p.get("name").and_then(|v| v.as_str()) == Some("json-app"))
        .unwrap_or_else(|| panic!("json-app missing from JSON output:\n{processes:?}"));
    for field in [
        "id",
        "name",
        "command",
        "status",
        "pid",
        "cpu_percent",
        "memory_bytes",
        "restart_count",
        "cluster_mode",
        "health_status",
    ] {
        assert!(
            json_app.get(field).is_some(),
            "JSON process record missing field `{field}`: {json_app}"
        );
    }
    assert_eq!(
        json_app["name"].as_str(),
        Some("json-app"),
        "unexpected name field: {json_app}"
    );

    // Plain `ls` (no --json) still renders the human-readable table, not JSON.
    let table = env.run(&["ls"]);
    assert!(
        table.status.success(),
        "ls table failed: {}",
        String::from_utf8_lossy(&table.stderr)
    );
    let table_stdout = String::from_utf8_lossy(&table.stdout);
    assert!(
        table_stdout.contains("NAME") && table_stdout.contains("json-app"),
        "expected human-readable table headers and process name, got:\n{table_stdout}"
    );

    let _ = env.run(&["delete", "json-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_stop_clears_pid_and_marks_process_stopped() {
    let env = TestEnv::new("stop-status");
    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(25),
        "--name".to_string(),
        "stop-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    wait_for_pid(&env, "stop-app", Duration::from_secs(8))
        .expect("expected stop-app pid after startup");

    let stop = env.run(&["stop", "stop-app"]);
    assert!(
        stop.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    assert!(
        output_contains(&stop, "stopped stop-app"),
        "unexpected stop output\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&stop.stdout),
        String::from_utf8_lossy(&stop.stderr)
    );

    let status = env.run(&["status", "stop-app"]);
    assert!(
        status.status.success(),
        "status failed after stop: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        stdout.contains("Status:      stopped") && stdout.contains("PID:         -"),
        "unexpected stopped status output:\n{stdout}"
    );

    let list = env.run(&["list"]);
    assert!(
        list.status.success(),
        "list failed after stop: {}",
        String::from_utf8_lossy(&list.stderr)
    );
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(
        list_stdout.contains("stop-app") && list_stdout.contains("stopped"),
        "unexpected list output after stop:\n{list_stdout}"
    );

    let _ = env.run(&["delete", "stop-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_doctor_warns_when_daemon_not_running() {
    let env = TestEnv::new("doctor-no-daemon");
    let doctor = env.run(&["doctor"]);
    assert!(
        doctor.status.success(),
        "doctor failed unexpectedly: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let stdout = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        stdout.contains("Oxmgr doctor")
            && stdout.contains("[WARN] daemon_ping")
            && stdout.contains("daemon not reachable")
            && stdout.contains("Summary:")
            && stdout.contains("warning(s), 0 failure(s)"),
        "unexpected doctor no-daemon output:\n{stdout}"
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_daemon_stop_reports_not_running_when_idle() {
    let env = TestEnv::new("daemon-stop-idle");
    let output = env.run(&["daemon", "stop"]);
    assert!(
        output.status.success(),
        "daemon stop should succeed when idle: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Daemon is not running."),
        "unexpected daemon stop output:\n{stdout}"
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_apply_profile_with_all_apps_disabled_reports_no_apps() {
    let env = TestEnv::new("apply-no-apps");
    let oxfile = env.write_file(
        "fixtures/oxfile.no-apps.toml",
        &format!(
            r#"version = 1

[[apps]]
name = "disabled-app"
command = "{command}"
restart_policy = "never"
max_restarts = 0
stop_timeout_secs = 1

[apps.profiles.prod]
disabled = true
"#,
            command = escape_toml_string(&sleep_command(10))
        ),
    );

    let apply = env.run_vec(vec![
        "apply".to_string(),
        path_string(&oxfile),
        "--env".to_string(),
        "prod".to_string(),
    ]);
    assert!(
        apply.status.success(),
        "apply should succeed when profile disables all apps: {}",
        String::from_utf8_lossy(&apply.stderr)
    );
    let stdout = String::from_utf8_lossy(&apply.stdout);
    assert!(
        stdout.contains("No apps found in"),
        "unexpected apply no-apps output:\n{stdout}"
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_logs_lines_returns_only_tail() {
    let env = TestEnv::new("logs-tail");
    let first = "OXMGR_E2E_FIRST";
    let second = "OXMGR_E2E_SECOND";
    let start = env.run_vec(vec![
        "start".to_string(),
        echo_two_lines_and_sleep_command(first, second, 15),
        "--name".to_string(),
        "tail-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
        "--stop-timeout".to_string(),
        "1".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );

    let found = wait_until(Duration::from_secs(8), || {
        let logs = env.run(&["logs", "tail-app", "--lines", "1"]);
        if !logs.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&logs.stdout);
        stdout.contains(second) && !stdout.contains(first)
    });
    assert!(found, "expected logs --lines 1 to show only the tail line");

    let _ = env.run(&["delete", "tail-app"]);
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_missing_target_commands_report_process_not_found() {
    let env = TestEnv::new("missing-targets");
    let commands = [
        vec!["status".to_string(), "missing-app".to_string()],
        vec!["logs".to_string(), "missing-app".to_string()],
        vec!["stop".to_string(), "missing-app".to_string()],
        vec!["restart".to_string(), "missing-app".to_string()],
        vec!["reload".to_string(), "missing-app".to_string()],
        vec!["delete".to_string(), "missing-app".to_string()],
        vec!["export".to_string(), "missing-app".to_string()],
    ];

    for args in commands {
        let output = env.run_vec(args.clone());
        assert!(
            !output.status.success(),
            "command unexpectedly succeeded for missing target: {:?}",
            args
        );
        assert!(
            output_contains(&output, "process not found: missing-app"),
            "unexpected missing-target output for {:?}\nstdout:\n{}\nstderr:\n{}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_reports_daemon_startup_failure_when_endpoint_is_occupied() {
    let env = TestEnv::new("daemon-endpoint-busy");
    // A listener that never answers pings stands in for a stale socket left
    // behind by a killed daemon.
    let squatter = TcpListener::bind(&env.daemon_addr).expect("failed to occupy daemon address");

    let started = Instant::now();
    let list = env.run(&["list"]);
    let elapsed = started.elapsed();
    let stderr = String::from_utf8_lossy(&list.stderr);

    assert!(
        !list.status.success(),
        "list should fail while daemon address is occupied"
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "startup failure should be reported promptly, took {elapsed:?}"
    );
    assert!(
        stderr.contains("daemon exited during startup")
            && stderr.contains("failed to bind daemon endpoint")
            && stderr.contains(&env.daemon_addr),
        "expected the daemon's bind error in stderr, got:\n{stderr}"
    );
    assert!(
        env.home.join("logs").join("daemon.log").exists(),
        "daemon output should be kept in logs/daemon.log"
    );

    drop(squatter);
    let list = env.run(&["list"]);
    assert!(
        list.status.success(),
        "daemon should start once the address is free: {}",
        String::from_utf8_lossy(&list.stderr)
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_daemon_starts_when_api_port_is_occupied() {
    let env = TestEnv::new("api-port-busy");
    let _squatter = TcpListener::bind(&env.api_addr).expect("failed to occupy API address");

    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(25),
        "--name".to_string(),
        "api-busy-app".to_string(),
        "--restart".to_string(),
        "never".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start should succeed without the HTTP API: {}",
        String::from_utf8_lossy(&start.stderr)
    );

    let log = fs::read_to_string(env.home.join("logs").join("daemon.log"))
        .expect("daemon.log should exist");
    assert!(
        log.contains("failed to bind webhook API endpoint") && log.contains(&env.api_addr),
        "daemon.log should explain the disabled API, got:\n{log}"
    );
}

struct HttpReply {
    status: u16,
    head: String,
    body: String,
}

impl HttpReply {
    fn header(&self, name: &str) -> Option<&str> {
        let prefix = format!("{}:", name.to_ascii_lowercase());
        self.head
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .map(str::trim)
    }
}

/// Minimal HTTP/1.1 client for the daemon API (it always closes the connection).
fn http_request(addr: &str, method: &str, path: &str, headers: &[(&str, &str)]) -> HttpReply {
    http_request_with_body(addr, method, path, headers, "")
}

fn http_request_with_body(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> HttpReply {
    use std::io::{Read, Write};

    let mut stream = std::net::TcpStream::connect(addr).expect("failed to connect to daemon API");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("failed to set read timeout");
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        request.push_str(&format!("Host: {addr}\r\n"));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream
        .write_all(request.as_bytes())
        .expect("failed to send HTTP request");
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .expect("failed to read HTTP response");
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("malformed HTTP response: {raw}"));
    HttpReply {
        status,
        head: head.to_ascii_lowercase(),
        body: body.to_string(),
    }
}

type DashboardSocket = tungstenite::WebSocket<std::net::TcpStream>;

/// Opens the dashboard WebSocket with the given extra headers (Origin, Cookie).
fn open_dashboard_socket(
    addr: &str,
    headers: &[(&str, &str)],
) -> Result<DashboardSocket, tungstenite::Error> {
    use tungstenite::client::IntoClientRequest;
    use tungstenite::http::HeaderValue;

    let mut request = format!("ws://{addr}/api/ws")
        .into_client_request()
        .expect("valid WebSocket URL");
    for (name, value) in headers {
        request.headers_mut().insert(
            tungstenite::http::HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    let stream = std::net::TcpStream::connect(addr).expect("failed to connect to daemon API");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("failed to set read timeout");
    match tungstenite::client(request, stream) {
        Ok((socket, _)) => Ok(socket),
        Err(tungstenite::HandshakeError::Failure(err)) => Err(err),
        Err(tungstenite::HandshakeError::Interrupted(_)) => {
            panic!("blocking handshake interrupted")
        }
    }
}

/// Reads JSON text messages until `predicate` accepts one or `timeout` passes.
fn wait_for_message<F>(
    socket: &mut DashboardSocket,
    timeout: Duration,
    mut predicate: F,
) -> serde_json::Value
where
    F: FnMut(&serde_json::Value) -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match socket.read() {
            Ok(tungstenite::Message::Text(text)) => {
                let value: serde_json::Value =
                    serde_json::from_str(text.as_str()).expect("server sends JSON");
                if predicate(&value) {
                    return value;
                }
            }
            Ok(_) => {}
            Err(err) => panic!("WebSocket closed while waiting for a message: {err}"),
        }
    }
    panic!("no matching WebSocket message within {timeout:?}");
}

fn rejected_status(result: Result<DashboardSocket, tungstenite::Error>) -> u16 {
    match result {
        Ok(_) => panic!("WebSocket upgrade should have been rejected"),
        Err(tungstenite::Error::Http(response)) => response.status().as_u16(),
        Err(err) => panic!("unexpected WebSocket error: {err}"),
    }
}

fn start_dashboard_app(env: &TestEnv, name: &str) {
    let start = env.run_vec(vec![
        "start".to_string(),
        sleep_command(30),
        "--name".to_string(),
        name.to_string(),
        "--restart".to_string(),
        "never".to_string(),
    ]);
    assert!(
        start.status.success(),
        "start failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_web_dashboard_is_disabled_by_default() {
    let env = TestEnv::new("dashboard-off");
    start_dashboard_app(&env, "dash-off");

    for path in ["/", "/assets/app.js", "/api/processes", "/api/session"] {
        let reply = http_request(&env.api_addr, "GET", path, &[]);
        assert_eq!(
            reply.status, 404,
            "{path} should be disabled: {}",
            reply.body
        );
    }
    let reply = http_request(
        &env.api_addr,
        "POST",
        "/api/processes/dash-off/stop",
        &[("X-Oxmgr-Request", "1")],
    );
    assert_eq!(
        reply.status, 404,
        "actions should be disabled: {}",
        reply.body
    );
    let origin = format!("http://{}", env.api_addr);
    assert_eq!(
        rejected_status(open_dashboard_socket(
            &env.api_addr,
            &[("Origin", origin.as_str())]
        )),
        404
    );

    let metrics = http_request(&env.api_addr, "GET", "/metrics", &[]);
    assert_eq!(metrics.status, 200, "metrics must stay available");
    assert!(
        metrics.body.contains("dash-off"),
        "metrics body:\n{}",
        metrics.body
    );

    // Git hosts send push payloads far larger than the sign-in body limit; the
    // webhook must still get an HTTP answer instead of a dropped connection.
    let payload = format!(
        r#"{{"ref":"refs/heads/main","padding":"{}"}}"#,
        "x".repeat(64 * 1024)
    );
    let webhook = http_request_with_body(
        &env.api_addr,
        "POST",
        "/pull/dash-off",
        &[("Content-Type", "application/json")],
        &payload,
    );
    assert_eq!(
        webhook.status, 401,
        "webhook without secret: {}",
        webhook.body
    );

    let ui = env.run(&["ui", "web", "--no-open"]);
    assert!(
        !ui.status.success(),
        "ui web should fail while the dashboard is off"
    );
    assert!(
        String::from_utf8_lossy(&ui.stderr).contains("OXMGR_DASHBOARD=1"),
        "ui web should explain how to enable the dashboard: {}",
        String::from_utf8_lossy(&ui.stderr)
    );
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_web_dashboard_streams_over_websocket_and_guards_actions() {
    let env = TestEnv::new("dashboard-on").with_env("OXMGR_DASHBOARD", "1");
    start_dashboard_app(&env, "dash-app");
    let origin = format!("http://{}", env.api_addr);

    let page = http_request(&env.api_addr, "GET", "/", &[]);
    assert_eq!(page.status, 200, "dashboard page: {}", page.body);
    assert!(
        page.body.contains("/assets/app.js"),
        "app shell must load the bundle"
    );
    let csp = page.header("content-security-policy").unwrap_or_default();
    assert!(
        csp.contains("script-src 'self'") && !csp.contains("unsafe-inline"),
        "CSP: {csp}"
    );
    assert_eq!(page.header("x-frame-options"), Some("deny"));
    let script = http_request(&env.api_addr, "GET", "/assets/app.js", &[]);
    assert_eq!(script.status, 200);
    assert!(script.head.contains("content-type: text/javascript"));

    let rebinding = http_request(&env.api_addr, "GET", "/", &[("Host", "evil.example")]);
    assert_eq!(rebinding.status, 403, "foreign Host must be rejected");

    assert_eq!(
        rejected_status(open_dashboard_socket(&env.api_addr, &[])),
        403,
        "WebSocket without Origin"
    );
    assert_eq!(
        rejected_status(open_dashboard_socket(
            &env.api_addr,
            &[("Origin", "http://evil.example")]
        )),
        403,
        "cross-site WebSocket hijacking must be rejected"
    );

    let mut socket = open_dashboard_socket(&env.api_addr, &[("Origin", origin.as_str())])
        .expect("same-origin WebSocket should connect");
    let hello = wait_for_message(&mut socket, Duration::from_secs(5), |m| {
        m["type"] == "hello"
    });
    assert!(hello["version"].is_string());
    let list = wait_for_message(&mut socket, Duration::from_secs(5), |m| {
        m["type"] == "processes"
    });
    let app = list["data"]
        .as_array()
        .and_then(|items| items.iter().find(|p| p["name"] == "dash-app"))
        .unwrap_or_else(|| panic!("dash-app missing from {list}"))
        .clone();
    assert!(
        app["env"].as_object().is_some_and(|env| env.is_empty()),
        "env must be redacted"
    );
    let pid_before = app["pid"].as_u64().expect("running app has a pid");

    let csrf = http_request(
        &env.api_addr,
        "POST",
        "/api/processes/dash-app/restart",
        &[],
    );
    assert_eq!(
        csrf.status, 403,
        "action without X-Oxmgr-Request must be rejected"
    );
    let cross = http_request(
        &env.api_addr,
        "POST",
        "/api/processes/dash-app/restart",
        &[("X-Oxmgr-Request", "1"), ("Origin", "http://evil.example")],
    );
    assert_eq!(cross.status, 403, "cross-origin action must be rejected");

    let restart = http_request(
        &env.api_addr,
        "POST",
        "/api/processes/dash-app/restart",
        &[("X-Oxmgr-Request", "1"), ("Origin", origin.as_str())],
    );
    assert_eq!(restart.status, 200, "restart: {}", restart.body);

    let event = wait_for_message(&mut socket, Duration::from_secs(10), |m| {
        m["type"] == "event" && m["data"]["process"]["name"] == "dash-app"
    });
    assert!(
        event["data"]["event"]
            .as_str()
            .is_some_and(|name| name.starts_with("process:")),
        "lifecycle event expected, got {event}"
    );
    wait_for_message(&mut socket, Duration::from_secs(10), |m| {
        m["type"] == "processes"
            && m["data"].as_array().is_some_and(|items| {
                items.iter().any(|p| {
                    p["name"] == "dash-app"
                        && p["pid"].as_u64().is_some_and(|pid| pid != pid_before)
                })
            })
    });
    let _ = socket.close(None);

    let stop = http_request(
        &env.api_addr,
        "POST",
        "/api/processes/dash-app/stop",
        &[("X-Oxmgr-Request", "1")],
    );
    assert_eq!(stop.status, 200, "stop: {}", stop.body);
    let status = env.run(&["status", "dash-app"]);
    assert!(
        String::from_utf8_lossy(&status.stdout)
            .to_ascii_lowercase()
            .contains("stopped"),
        "process should be stopped: {}",
        String::from_utf8_lossy(&status.stdout)
    );

    // The dashboard's Start button sends restart for a stopped process.
    let start = http_request(
        &env.api_addr,
        "POST",
        "/api/processes/dash-app/restart",
        &[("X-Oxmgr-Request", "1")],
    );
    assert_eq!(start.status, 200, "start: {}", start.body);
    let detail = http_request(&env.api_addr, "GET", "/api/processes/dash-app", &[]);
    assert!(
        detail.body.contains(r#""status":"running""#),
        "{}",
        detail.body
    );
    assert_eq!(detail.header("cache-control"), Some("no-store"));

    let ui = env.run(&["ui", "web", "--no-open"]);
    assert!(
        ui.status.success(),
        "ui web: {}",
        String::from_utf8_lossy(&ui.stderr)
    );
    assert!(String::from_utf8_lossy(&ui.stdout).contains(&env.api_addr));
}

#[test]
#[ignore = "end-to-end: spawns a real daemon; run with `cargo test --test e2e_cli -- --ignored`"]
#[serial]
fn e2e_web_dashboard_sign_in_session_and_authenticated_websocket() {
    let env = TestEnv::new("dashboard-auth")
        .with_env("OXMGR_DASHBOARD", "1")
        .with_env("OXMGR_DASHBOARD_USER", "admin")
        .with_env("OXMGR_DASHBOARD_PASS", "s3cret");
    start_dashboard_app(&env, "dash-auth");
    let origin = format!("http://{}", env.api_addr);
    let csrf = ("X-Oxmgr-Request", "1");

    // The app shell renders the sign-in screen, so it loads without a session.
    assert_eq!(http_request(&env.api_addr, "GET", "/", &[]).status, 200);
    let session = http_request(&env.api_addr, "GET", "/api/session", &[]);
    assert_eq!(session.status, 401);
    assert!(
        session.body.contains(r#""auth_required":true"#),
        "{}",
        session.body
    );

    let anonymous = http_request(&env.api_addr, "GET", "/api/processes", &[]);
    assert_eq!(anonymous.status, 401);
    assert!(
        anonymous.header("www-authenticate").is_none(),
        "no browser Basic Auth popup; the app renders its own sign-in"
    );
    assert_eq!(
        rejected_status(open_dashboard_socket(
            &env.api_addr,
            &[("Origin", origin.as_str())]
        )),
        401,
        "WebSocket needs a session"
    );

    let wrong = http_request_with_body(
        &env.api_addr,
        "POST",
        "/api/login",
        &[csrf],
        r#"{"username":"admin","password":"wrong"}"#,
    );
    assert_eq!(wrong.status, 401);
    let no_csrf = http_request_with_body(
        &env.api_addr,
        "POST",
        "/api/login",
        &[],
        r#"{"username":"admin","password":"s3cret"}"#,
    );
    assert_eq!(no_csrf.status, 403, "login without X-Oxmgr-Request");

    let login = http_request_with_body(
        &env.api_addr,
        "POST",
        "/api/login",
        &[csrf, ("Origin", origin.as_str())],
        r#"{"username":"admin","password":"s3cret","remember":true}"#,
    );
    assert_eq!(login.status, 200, "login: {}", login.body);
    let set_cookie = login.header("set-cookie").expect("session cookie");
    assert!(set_cookie.contains("httponly") && set_cookie.contains("samesite=strict"));
    // Header values were lower-cased by the helper; the token is hex, so it survives.
    let cookie = set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();

    let session = http_request(
        &env.api_addr,
        "GET",
        "/api/session",
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(session.status, 200);
    let list = http_request(
        &env.api_addr,
        "GET",
        "/api/processes",
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(list.status, 200);
    assert!(list.body.contains("dash-auth"));

    let mut socket = open_dashboard_socket(
        &env.api_addr,
        &[("Origin", origin.as_str()), ("Cookie", cookie.as_str())],
    )
    .expect("signed-in WebSocket should connect");
    wait_for_message(&mut socket, Duration::from_secs(5), |m| {
        m["type"] == "processes"
    });

    // Basic Auth keeps working for scripts. admin:s3cret
    let basic = http_request(
        &env.api_addr,
        "GET",
        "/api/processes",
        &[("Authorization", "Basic YWRtaW46czNjcmV0")],
    );
    assert_eq!(basic.status, 200);

    let logout = http_request(
        &env.api_addr,
        "POST",
        "/api/logout",
        &[csrf, ("Cookie", cookie.as_str())],
    );
    assert_eq!(logout.status, 200);
    let after = http_request(
        &env.api_addr,
        "GET",
        "/api/processes",
        &[("Cookie", cookie.as_str())],
    );
    assert_eq!(after.status, 401, "revoked session must not authorize");

    // The open socket notices the revoked session and closes.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut closed = false;
    while Instant::now() < deadline {
        match socket.read() {
            Ok(tungstenite::Message::Close(_)) | Err(_) => {
                closed = true;
                break;
            }
            Ok(_) => {}
        }
    }
    assert!(closed, "WebSocket should close after sign-out");

    let metrics = http_request(&env.api_addr, "GET", "/metrics", &[]);
    assert_eq!(metrics.status, 200, "metrics stay public");
}
