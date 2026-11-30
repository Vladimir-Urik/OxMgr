//! Core process-domain types shared across the CLI, daemon, storage, and
//! configuration layers.

use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

mod fingerprint;

/// Default number of daemon-triggered restarts allowed inside the crash-loop
/// window before Oxmgr stops retrying automatically.
pub const DEFAULT_CRASH_RESTART_LIMIT: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Automatic restart behaviour applied after a managed process exits.
pub enum RestartPolicy {
    /// Restart after every exit, including clean exits.
    Always,
    /// Restart only when the process exits unsuccessfully.
    OnFailure,
    /// Never restart automatically.
    Never,
}

impl std::fmt::Display for RestartPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            RestartPolicy::Always => "always",
            RestartPolicy::OnFailure => "on-failure",
            RestartPolicy::Never => "never",
        };
        write!(f, "{value}")
    }
}

impl RestartPolicy {
    /// Returns whether this policy permits a restart for the given exit result.
    pub fn should_restart(&self, exited_successfully: bool) -> bool {
        match self {
            RestartPolicy::Always => true,
            RestartPolicy::OnFailure => !exited_successfully,
            RestartPolicy::Never => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Persisted runtime status reported for a managed process.
pub enum ProcessStatus {
    /// The process is currently running.
    Running,
    /// The process is not running and is not scheduled to restart immediately.
    Stopped,
    /// The process exited unexpectedly and has not yet been recovered.
    Crashed,
    /// The daemon is in the middle of restarting the process.
    Restarting,
    /// The daemon could not start or manage the process successfully.
    Errored,
    /// A scheduled job that is waiting for its next run.
    Scheduled,
}

impl std::fmt::Display for ProcessStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            ProcessStatus::Running => "running",
            ProcessStatus::Stopped => "stopped",
            ProcessStatus::Crashed => "crashed",
            ProcessStatus::Restarting => "restarting",
            ProcessStatus::Errored => "errored",
            ProcessStatus::Scheduled => "scheduled",
        };
        write!(f, "{value}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// Desired steady-state requested by the user or configuration.
pub enum DesiredState {
    /// The process should be running whenever policy permits it.
    Running,
    /// The process should remain stopped until explicitly started again.
    Stopped,
}

impl std::fmt::Display for DesiredState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            DesiredState::Running => "running",
            DesiredState::Stopped => "stopped",
        };
        write!(f, "{value}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
/// Result of the most recent health-check evaluation.
pub enum HealthStatus {
    /// No health verdict is available yet.
    #[default]
    Unknown,
    /// The last completed health check succeeded.
    Healthy,
    /// The last completed health check failed or timed out.
    Unhealthy,
}

impl std::fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            HealthStatus::Unknown => "unknown",
            HealthStatus::Healthy => "healthy",
            HealthStatus::Unhealthy => "unhealthy",
        };
        write!(f, "{value}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
/// External command used by the daemon to determine whether a process is healthy.
pub struct HealthCheck {
    pub command: String,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub max_failures: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
/// Optional runtime limits and isolation flags associated with a process.
pub struct ResourceLimits {
    #[serde(default)]
    pub max_memory_mb: Option<u64>,
    #[serde(default)]
    pub max_cpu_percent: Option<f32>,
    #[serde(default)]
    pub cgroup_enforce: bool,
    #[serde(default)]
    pub deny_gpu: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// User-supplied process definition before the daemon assigns runtime identity
/// and concrete log files.
pub struct StartProcessSpec {
    pub command: String,
    pub name: Option<String>,
    #[serde(default)]
    pub pre_reload_cmd: Option<String>,
    pub restart_policy: RestartPolicy,
    pub max_restarts: u32,
    #[serde(default = "default_crash_restart_limit")]
    pub crash_restart_limit: u32,
    pub cwd: Option<PathBuf>,
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub health_check: Option<HealthCheck>,
    #[serde(default)]
    pub stop_signal: Option<String>,
    pub stop_timeout_secs: u64,
    pub restart_delay_secs: u64,
    pub start_delay_secs: u64,
    #[serde(default)]
    pub watch: bool,
    #[serde(default)]
    pub watch_paths: Vec<PathBuf>,
    #[serde(default)]
    pub ignore_watch: Vec<String>,
    #[serde(default)]
    pub watch_delay_secs: u64,
    #[serde(default)]
    pub cluster_mode: bool,
    #[serde(default)]
    pub cluster_instances: Option<u32>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub resource_limits: Option<ResourceLimits>,
    #[serde(default)]
    pub git_repo: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub pull_secret_hash: Option<String>,
    #[serde(default)]
    pub reuse_port: bool,
    #[serde(default)]
    pub wait_ready: bool,
    #[serde(default = "default_ready_timeout_secs")]
    pub ready_timeout_secs: u64,
    #[serde(default)]
    pub log_date_format: Option<String>,
    #[serde(default)]
    pub unified_logs: bool,
    #[serde(default)]
    pub cron_restart: Option<String>,
    /// Cron expression that turns the process into a scheduled job: it is not
    /// kept running, it is started at each occurrence and runs to completion.
    #[serde(default)]
    pub schedule: Option<String>,
    #[serde(default)]
    pub stdout_log_override: Option<PathBuf>,
    #[serde(default)]
    pub stderr_log_override: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Full runtime record maintained by the daemon for each managed process.
///
/// This structure combines the original process specification with generated
/// identifiers, runtime metrics, log locations, and bookkeeping required for
/// restart and health-check logic.
pub struct ManagedProcess {
    pub id: u64,
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    #[serde(default)]
    pub pre_reload_cmd: Option<String>,
    pub cwd: Option<PathBuf>,
    pub env: HashMap<String, String>,
    pub restart_policy: RestartPolicy,
    pub max_restarts: u32,
    pub restart_count: u32,
    #[serde(default = "default_crash_restart_limit")]
    pub crash_restart_limit: u32,
    #[serde(default)]
    pub auto_restart_history: Vec<u64>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub git_repo: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub pull_secret_hash: Option<String>,
    #[serde(default)]
    pub reuse_port: bool,
    #[serde(default)]
    pub stop_signal: Option<String>,
    #[serde(default = "default_stop_timeout_secs")]
    pub stop_timeout_secs: u64,
    #[serde(default)]
    pub restart_delay_secs: u64,
    #[serde(default)]
    pub restart_backoff_cap_secs: u64,
    #[serde(default)]
    pub restart_backoff_reset_secs: u64,
    #[serde(default)]
    pub restart_backoff_attempt: u32,
    #[serde(default)]
    pub start_delay_secs: u64,
    #[serde(default)]
    pub watch: bool,
    #[serde(default)]
    pub watch_paths: Vec<PathBuf>,
    #[serde(default)]
    pub ignore_watch: Vec<String>,
    #[serde(default)]
    pub watch_delay_secs: u64,
    #[serde(default)]
    pub cluster_mode: bool,
    #[serde(default)]
    pub cluster_instances: Option<u32>,
    #[serde(default)]
    pub resource_limits: Option<ResourceLimits>,
    #[serde(default)]
    pub cgroup_path: Option<String>,
    pub pid: Option<u32>,
    pub status: ProcessStatus,
    pub desired_state: DesiredState,
    pub last_exit_code: Option<i32>,
    pub stdout_log: PathBuf,
    pub stderr_log: PathBuf,
    #[serde(default)]
    pub health_check: Option<HealthCheck>,
    #[serde(default)]
    pub health_status: HealthStatus,
    #[serde(default)]
    pub health_failures: u32,
    #[serde(default)]
    pub last_health_check: Option<u64>,
    #[serde(default)]
    pub next_health_check: Option<u64>,
    #[serde(default)]
    pub last_health_error: Option<String>,
    /// Last error message from crash or failed start (stderr tail).
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub wait_ready: bool,
    #[serde(default = "default_ready_timeout_secs")]
    pub ready_timeout_secs: u64,
    #[serde(default)]
    pub cpu_percent: f32,
    #[serde(default)]
    pub memory_bytes: u64,
    #[serde(default)]
    pub last_metrics_at: Option<u64>,
    #[serde(default)]
    pub last_started_at: Option<u64>,
    #[serde(default)]
    pub last_stopped_at: Option<u64>,
    #[serde(default)]
    pub config_fingerprint: String,
    #[serde(default)]
    pub log_date_format: Option<String>,
    #[serde(default)]
    pub unified_logs: bool,
    #[serde(default)]
    pub cron_restart: Option<String>,
    #[serde(skip)]
    pub next_cron_restart: Option<u64>,
    /// Cron expression for scheduled jobs (see `StartProcessSpec::schedule`).
    #[serde(default)]
    pub schedule: Option<String>,
    /// Next time a scheduled job runs (epoch seconds).
    #[serde(default)]
    pub next_run_at: Option<u64>,
    /// Most recent runs of a scheduled job, newest last.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub job_runs: Vec<JobRun>,
}

/// How many finished runs a scheduled job keeps.
pub const JOB_RUN_HISTORY: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
/// What started a run of a scheduled job.
pub enum JobTrigger {
    /// The cron schedule came due.
    Schedule,
    /// A user started it with `oxmgr restart` (or the dashboard).
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
/// One finished run of a scheduled job.
pub struct JobRun {
    pub started_at: u64,
    pub finished_at: u64,
    pub duration_secs: u64,
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    pub success: bool,
    pub trigger: JobTrigger,
}

impl ManagedProcess {
    /// Whether this process is a scheduled job rather than a long-running service.
    pub fn is_job(&self) -> bool {
        self.schedule.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Event sent back to the process manager when a child process exits.
pub struct ProcessExitEvent {
    pub name: String,
    pub pid: u32,
    pub exit_code: Option<i32>,
    /// POSIX signal name that killed the process, e.g. `"SIGSEGV"`. `None` on
    /// Windows or when the process exited normally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<String>,
    pub success: bool,
    pub wait_error: bool,
}

impl ManagedProcess {
    /// Returns a compact label suitable for user-facing messages.
    pub fn target_label(&self) -> String {
        format!("{} ({})", self.name, self.id)
    }
}

/// Returns the default crash-loop threshold used when older persisted state
/// does not include an explicit value.
pub fn default_crash_restart_limit() -> u32 {
    DEFAULT_CRASH_RESTART_LIMIT
}

fn default_stop_timeout_secs() -> u64 {
    5
}

pub fn default_ready_timeout_secs() -> u64 {
    30
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use super::{
        default_crash_restart_limit, default_ready_timeout_secs, default_stop_timeout_secs,
        DesiredState, HealthCheck, HealthStatus, ManagedProcess, ProcessStatus, ResourceLimits,
        RestartPolicy, StartProcessSpec, DEFAULT_CRASH_RESTART_LIMIT,
    };

    #[test]
    fn restart_policy_always_restarts_on_success_and_failure() {
        assert!(RestartPolicy::Always.should_restart(true));
        assert!(RestartPolicy::Always.should_restart(false));
    }

    #[test]
    fn restart_policy_on_failure_only_restarts_failed_processes() {
        assert!(!RestartPolicy::OnFailure.should_restart(true));
        assert!(RestartPolicy::OnFailure.should_restart(false));
    }

    #[test]
    fn restart_policy_never_does_not_restart() {
        assert!(!RestartPolicy::Never.should_restart(true));
        assert!(!RestartPolicy::Never.should_restart(false));
    }

    #[test]
    fn display_impls_use_expected_strings() {
        assert_eq!(RestartPolicy::Always.to_string(), "always");
        assert_eq!(RestartPolicy::OnFailure.to_string(), "on-failure");
        assert_eq!(RestartPolicy::Never.to_string(), "never");

        assert_eq!(ProcessStatus::Running.to_string(), "running");
        assert_eq!(ProcessStatus::Stopped.to_string(), "stopped");
        assert_eq!(ProcessStatus::Crashed.to_string(), "crashed");
        assert_eq!(ProcessStatus::Restarting.to_string(), "restarting");
        assert_eq!(ProcessStatus::Errored.to_string(), "errored");

        assert_eq!(HealthStatus::Unknown.to_string(), "unknown");
        assert_eq!(HealthStatus::Healthy.to_string(), "healthy");
        assert_eq!(HealthStatus::Unhealthy.to_string(), "unhealthy");
    }

    #[test]
    fn health_status_default_is_unknown() {
        assert_eq!(HealthStatus::default(), HealthStatus::Unknown);
    }

    #[test]
    fn managed_process_target_label_contains_name_and_id() {
        let process = fixture_process();
        assert_eq!(process.target_label(), "api (42)");
    }

    #[test]
    fn stop_timeout_default_is_five_seconds() {
        assert_eq!(default_stop_timeout_secs(), 5);
    }

    #[test]
    fn crash_restart_limit_default_is_three() {
        assert_eq!(default_crash_restart_limit(), 3);
        assert_eq!(DEFAULT_CRASH_RESTART_LIMIT, 3);
    }

    #[test]
    fn config_fingerprint_matches_between_start_spec_and_managed_process() {
        let mut env = HashMap::new();
        env.insert("NODE_ENV".to_string(), "production".to_string());

        let health_check = Some(HealthCheck {
            command: "curl -f http://127.0.0.1:3000/health".to_string(),
            interval_secs: 10,
            timeout_secs: 2,
            max_failures: 3,
        });
        let resource_limits = Some(ResourceLimits {
            max_memory_mb: Some(512),
            max_cpu_percent: Some(75.0),
            cgroup_enforce: true,
            deny_gpu: false,
        });

        let spec = StartProcessSpec {
            command: "node server.js --port 3000".to_string(),
            name: Some("api".to_string()),
            pre_reload_cmd: Some("npm run build".to_string()),
            restart_policy: RestartPolicy::OnFailure,
            max_restarts: 5,
            crash_restart_limit: DEFAULT_CRASH_RESTART_LIMIT,
            cwd: Some(PathBuf::from("/srv/api")),
            env: env.clone(),
            health_check: health_check.clone(),
            stop_signal: Some("SIGTERM".to_string()),
            stop_timeout_secs: 15,
            restart_delay_secs: 4,
            start_delay_secs: 2,
            watch: true,
            watch_paths: vec![PathBuf::from("src")],
            ignore_watch: vec!["node_modules".to_string()],
            watch_delay_secs: 2,
            cluster_mode: true,
            cluster_instances: Some(2),
            namespace: Some("prod".to_string()),
            resource_limits: resource_limits.clone(),
            git_repo: Some("https://example.com/repo.git".to_string()),
            git_ref: Some("main".to_string()),
            pull_secret_hash: Some("abc123".to_string()),
            reuse_port: true,
            wait_ready: true,
            ready_timeout_secs: 45,
            log_date_format: None,
            unified_logs: false,
            cron_restart: None,
            schedule: None,
            stdout_log_override: None,
            stderr_log_override: None,
        };

        let mut process = fixture_process();
        process.command = "node".to_string();
        process.args = vec![
            "server.js".to_string(),
            "--port".to_string(),
            "3000".to_string(),
        ];
        process.cwd = spec.cwd.clone();
        process.env = env;
        process.pre_reload_cmd = spec.pre_reload_cmd.clone();
        process.max_restarts = spec.max_restarts;
        process.health_check = health_check;
        process.stop_timeout_secs = spec.stop_timeout_secs;
        process.restart_delay_secs = spec.restart_delay_secs;
        process.start_delay_secs = spec.start_delay_secs;
        process.watch = spec.watch;
        process.watch_paths = spec.watch_paths.clone();
        process.ignore_watch = spec.ignore_watch.clone();
        process.watch_delay_secs = spec.watch_delay_secs;
        process.cluster_mode = spec.cluster_mode;
        process.cluster_instances = spec.cluster_instances;
        process.namespace = spec.namespace.clone();
        process.resource_limits = resource_limits;
        process.git_repo = spec.git_repo.clone();
        process.git_ref = spec.git_ref.clone();
        process.pull_secret_hash = spec.pull_secret_hash.clone();
        process.reuse_port = spec.reuse_port;
        process.wait_ready = spec.wait_ready;
        process.ready_timeout_secs = spec.ready_timeout_secs;
        process.log_date_format = spec.log_date_format.clone();
        process.unified_logs = spec.unified_logs;
        process.cron_restart = spec.cron_restart.clone();

        assert_eq!(spec.config_fingerprint(), process.config_fingerprint());
    }

    #[test]
    fn config_fingerprint_is_stable_across_env_insertion_order() {
        let mut env_a = HashMap::new();
        env_a.insert("PORT".to_string(), "3000".to_string());
        env_a.insert("NODE_ENV".to_string(), "production".to_string());

        let mut env_b = HashMap::new();
        env_b.insert("NODE_ENV".to_string(), "production".to_string());
        env_b.insert("PORT".to_string(), "3000".to_string());

        let mut spec_a = fixture_start_spec();
        spec_a.env = env_a;

        let mut spec_b = fixture_start_spec();
        spec_b.env = env_b;

        assert_eq!(spec_a.config_fingerprint(), spec_b.config_fingerprint());
    }

    #[test]
    fn config_fingerprint_falls_back_to_raw_command_when_shell_parsing_fails() {
        let mut broken = fixture_start_spec();
        broken.command = "node \"unterminated".to_string();

        let mut changed = fixture_start_spec();
        changed.command = "node \"unterminated extra".to_string();

        assert_ne!(broken.config_fingerprint(), changed.config_fingerprint());
    }

    #[test]
    fn config_fingerprint_changes_when_resource_limits_change() {
        let mut baseline = fixture_start_spec();
        baseline.resource_limits = Some(ResourceLimits {
            max_memory_mb: Some(512),
            max_cpu_percent: Some(50.0),
            cgroup_enforce: false,
            deny_gpu: false,
        });

        let mut changed = baseline.clone();
        changed.resource_limits = Some(ResourceLimits {
            max_memory_mb: Some(1024),
            max_cpu_percent: Some(50.0),
            cgroup_enforce: false,
            deny_gpu: false,
        });

        assert_ne!(baseline.config_fingerprint(), changed.config_fingerprint());
    }

    #[test]
    fn redacted_for_transport_clears_sensitive_fields_and_populates_fingerprint() {
        let mut process = fixture_process();
        process
            .env
            .insert("API_KEY".to_string(), "secret".to_string());
        process.pull_secret_hash = Some("top-secret".to_string());

        let redacted = process.redacted_for_transport();

        assert!(redacted.env.is_empty());
        assert_eq!(redacted.pull_secret_hash.as_deref(), Some("<redacted>"));
        assert_eq!(redacted.config_fingerprint, process.config_fingerprint());
    }

    #[test]
    fn redacted_for_transport_preserves_existing_fingerprint_without_mutating_original() {
        let mut process = fixture_process();
        process.config_fingerprint = "precomputed".to_string();
        process
            .env
            .insert("TOKEN".to_string(), "secret".to_string());
        process.pull_secret_hash = Some("hashed-secret".to_string());

        let redacted = process.redacted_for_transport();

        assert_eq!(redacted.config_fingerprint, "precomputed");
        assert!(redacted.env.is_empty());
        assert_eq!(redacted.pull_secret_hash.as_deref(), Some("<redacted>"));

        assert_eq!(process.config_fingerprint, "precomputed");
        assert_eq!(process.env.get("TOKEN").map(String::as_str), Some("secret"));
        assert_eq!(process.pull_secret_hash.as_deref(), Some("hashed-secret"));
    }

    #[test]
    fn refresh_config_fingerprint_updates_stored_value() {
        let mut process = fixture_process();
        process.config_fingerprint = "stale".to_string();

        process.refresh_config_fingerprint();

        assert_eq!(process.config_fingerprint, process.config_fingerprint());
        assert_ne!(process.config_fingerprint, "stale");
    }

    fn fixture_process() -> ManagedProcess {
        ManagedProcess {
            id: 42,
            name: "api".to_string(),
            command: "node".to_string(),
            args: vec!["server.js".to_string()],
            pre_reload_cmd: None,
            cwd: None,
            env: HashMap::new(),
            restart_policy: RestartPolicy::OnFailure,
            max_restarts: 10,
            restart_count: 0,
            crash_restart_limit: DEFAULT_CRASH_RESTART_LIMIT,
            auto_restart_history: Vec::new(),
            namespace: None,
            git_repo: None,
            git_ref: None,
            pull_secret_hash: None,
            reuse_port: false,
            stop_signal: Some("SIGTERM".to_string()),
            stop_timeout_secs: 5,
            restart_delay_secs: 0,
            restart_backoff_cap_secs: 0,
            restart_backoff_reset_secs: 0,
            restart_backoff_attempt: 0,
            start_delay_secs: 0,
            watch: false,
            watch_paths: Vec::new(),
            ignore_watch: Vec::new(),
            watch_delay_secs: 0,
            cluster_mode: false,
            cluster_instances: None,
            resource_limits: None,
            cgroup_path: None,
            pid: Some(1234),
            status: ProcessStatus::Running,
            desired_state: DesiredState::Running,
            last_exit_code: None,
            stdout_log: PathBuf::from("/tmp/api.out.log"),
            stderr_log: PathBuf::from("/tmp/api.err.log"),
            health_check: None,
            health_status: HealthStatus::Unknown,
            health_failures: 0,
            last_health_check: None,
            next_health_check: None,
            last_health_error: None,
            wait_ready: false,
            ready_timeout_secs: default_ready_timeout_secs(),
            cpu_percent: 0.0,
            memory_bytes: 0,
            last_metrics_at: None,
            last_started_at: None,
            last_stopped_at: None,
            config_fingerprint: String::new(),
            log_date_format: Some("%Y-%m-%d %H:%M:%S".to_string()),
            unified_logs: false,
            cron_restart: None,
            next_cron_restart: None,
            schedule: None,
            next_run_at: None,
            job_runs: Vec::new(),
            last_error: None,
        }
    }

    fn fixture_start_spec() -> StartProcessSpec {
        StartProcessSpec {
            command: "node server.js".to_string(),
            name: Some("api".to_string()),
            pre_reload_cmd: None,
            restart_policy: RestartPolicy::OnFailure,
            max_restarts: 10,
            crash_restart_limit: DEFAULT_CRASH_RESTART_LIMIT,
            cwd: Some(PathBuf::from("/srv/api")),
            env: HashMap::new(),
            health_check: None,
            stop_signal: Some("SIGTERM".to_string()),
            stop_timeout_secs: 5,
            restart_delay_secs: 0,
            start_delay_secs: 0,
            watch: false,
            watch_paths: Vec::new(),
            ignore_watch: Vec::new(),
            watch_delay_secs: 0,
            cluster_mode: false,
            cluster_instances: None,
            namespace: None,
            resource_limits: None,
            git_repo: None,
            git_ref: None,
            pull_secret_hash: None,
            reuse_port: false,
            wait_ready: false,
            ready_timeout_secs: default_ready_timeout_secs(),
            log_date_format: None,
            unified_logs: false,
            cron_restart: None,
            schedule: None,
            stdout_log_override: None,
            stderr_log_override: None,
        }
    }
}
