//! CLI argument definitions and helpers for translating user input into
//! runtime data structures.

use std::collections::HashMap;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::process::{HealthCheck, ResourceLimits, RestartPolicy};

const BUILD_VERSION: &str = env!("OXMGR_BUILD_VERSION");
const HELP_TEMPLATE: &str = "\
{before-help}{name} {version}
{about-with-newline}
USAGE:
  {usage}

COMMANDS:
{subcommands}

OPTIONS:
{options}
{after-help}
";
const HELP_AFTER: &str = "\
Quick Command Map
  Runtime:
    runtime, list/ls/ps, status, ui, logs/log
  Lifecycle:
    start, stop, restart/rs, reload, pull, delete/rm
  Config:
    import, export, apply, validate, convert
  Platform:
    service, startup, daemon, doctor
  Deploy:
    deploy

Compatibility Aliases
  list    -> ls, ps
  delete  -> rm
  restart -> rs
  logs    -> log

Examples
  oxmgr ps
  oxmgr rs api
  oxmgr log api -f
  oxmgr rm api
";

#[derive(Debug, Parser)]
#[command(
    name = "oxmgr",
    version = BUILD_VERSION,
    about = "Oxmgr process manager",
    help_template = HELP_TEMPLATE,
    after_help = HELP_AFTER
)]
/// Top-level parser for the `oxmgr` command-line interface.
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
/// User-facing commands supported by the `oxmgr` binary.
pub enum Commands {
    /// Start and register a new managed process.
    Start(Box<StartCommand>),
    /// Stop a managed process by name or numeric identifier.
    Stop { target: String },
    #[command(visible_alias = "rs")]
    /// Restart a managed process by name or numeric identifier.
    Restart { target: String },
    #[command(visible_alias = "rl")]
    /// Reload a managed process with minimal downtime when possible.
    Reload { target: String },
    /// Pull updates from the configured Git repository and apply them when changed.
    Pull { target: Option<String> },
    #[command(visible_alias = "rm")]
    /// Delete a managed process and its persisted metadata.
    Delete { target: String },
    #[command(visible_aliases = ["ls", "ps"])]
    /// List all managed processes and their current runtime status.
    List {
        /// Emit the process list as a JSON array instead of the human-readable table.
        #[arg(long)]
        json: bool,
    },
    /// Open the interactive user interface (terminal or web).
    Ui {
        #[command(subcommand)]
        command: Option<UiCommand>,
        /// Refresh interval in milliseconds (for terminal UI).
        #[arg(long, default_value_t = 800)]
        interval_ms: u64,
    },
    #[command(visible_alias = "log")]
    /// Print recent logs for a managed process.
    Logs {
        /// Process name, numeric id, or 'all' to print logs for every process.
        target: Option<String>,
        #[arg(short = 'f', long)]
        follow: bool,
        #[arg(long, default_value_t = 100)]
        lines: usize,
    },
    /// Show a detailed status view for one managed process.
    Status { target: String },
    /// Import process definitions from an oxfile, PM2 ecosystem file, or bundle.
    Import {
        source: String,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Export one managed process into an `.oxpkg` bundle.
    Export {
        target: String,
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
    /// Apply an oxfile declaratively against the local daemon state.
    Apply {
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
        #[arg(long)]
        prune: bool,
    },
    /// Convert a PM2 ecosystem file into an oxfile.
    Convert {
        input: PathBuf,
        #[arg(long, short = 'o', default_value = "oxfile.toml")]
        out: PathBuf,
        #[arg(long)]
        env: Option<String>,
    },
    /// Validate an oxfile without mutating daemon state.
    Validate {
        #[arg(required = true, num_args = 1..)]
        paths: Vec<PathBuf>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
    },
    /// Execute PM2-style deployment commands from a deploy configuration.
    Deploy {
        #[arg(long, short = 'c')]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        force: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run local environment and installation diagnostics.
    Doctor,
    /// Configure and test crash and job notifications (Slack, Discord, Telegram, ntfy, webhooks).
    Notify {
        #[command(subcommand)]
        command: NotifyCommand,
    },
    /// Stream live events from the daemon event bus.
    Events {
        /// Only show events for this process name.
        #[arg(long, short = 'p')]
        process: Option<String>,
        /// Event name patterns to subscribe to (e.g. `process:*`, `log:out`).
        /// Can be specified multiple times. Defaults to all events.
        #[arg(long = "filter", short = 'f', action = clap::ArgAction::Append)]
        filter: Vec<String>,
        /// Print raw JSON instead of the formatted human-readable output.
        #[arg(long)]
        json: bool,
    },
    /// Run processes in foreground mode (pm2-runtime style) without daemonization.
    Runtime {
        path: PathBuf,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
    },
    /// Print startup integration instructions for the current platform.
    Startup {
        #[arg(long, value_enum, default_value_t = InitSystem::Auto)]
        system: InitSystem,
    },
    /// Install, remove, or inspect the system service wrapper for the daemon.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
        #[arg(long, value_enum, default_value_t = InitSystem::Auto)]
        system: InitSystem,
    },
    /// Run or stop the local daemon process directly.
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
}

#[derive(Debug, Clone, Args)]
/// CLI payload for starting and registering a new managed process.
pub struct StartCommand {
    pub command: String,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long, value_enum, default_value_t = RestartArg::OnFailure)]
    pub restart: RestartArg,
    #[arg(long, default_value_t = 10)]
    pub max_restarts: u32,
    #[arg(long, default_value_t = 3)]
    pub crash_restart_limit: u32,
    #[arg(long)]
    pub cwd: Option<PathBuf>,
    #[arg(long = "env", value_parser = parse_env_var)]
    pub env: Vec<(String, String)>,
    #[arg(long = "health-cmd")]
    pub health_cmd: Option<String>,
    #[arg(long = "health-interval", default_value_t = 30)]
    pub health_interval: u64,
    #[arg(long = "health-timeout", default_value_t = 5)]
    pub health_timeout: u64,
    #[arg(long = "health-max-failures", default_value_t = 3)]
    pub health_max_failures: u32,
    #[arg(long = "kill-signal")]
    pub kill_signal: Option<String>,
    #[arg(long = "stop-timeout", default_value_t = 5)]
    pub stop_timeout: u64,
    #[arg(long = "restart-delay", default_value_t = 0)]
    pub restart_delay: u64,
    #[arg(long = "start-delay", default_value_t = 0)]
    pub start_delay: u64,
    #[arg(long, default_value_t = false)]
    pub watch: bool,
    #[arg(long = "watch-path")]
    pub watch_path: Vec<PathBuf>,
    #[arg(long = "ignore-watch")]
    pub ignore_watch: Vec<String>,
    #[arg(long = "watch-delay", default_value_t = 0)]
    pub watch_delay: u64,
    #[arg(long, default_value_t = false)]
    pub cluster: bool,
    #[arg(long = "cluster-instances")]
    pub cluster_instances: Option<u32>,
    #[arg(long)]
    pub namespace: Option<String>,
    #[arg(long = "max-memory-mb")]
    pub max_memory_mb: Option<u64>,
    #[arg(long = "max-cpu-percent")]
    pub max_cpu_percent: Option<f32>,
    #[arg(long = "cgroup-enforce", default_value_t = false)]
    pub cgroup_enforce: bool,
    #[arg(long = "deny-gpu", default_value_t = false)]
    pub deny_gpu: bool,
    #[arg(long = "pre-reload-cmd")]
    pub pre_reload_cmd: Option<String>,
    #[arg(long = "reuse-port", default_value_t = false)]
    pub reuse_port: bool,
    #[arg(long = "wait-ready", default_value_t = false)]
    pub wait_ready: bool,
    #[arg(long = "ready-timeout", default_value_t = 30)]
    pub ready_timeout: u64,
    #[arg(long = "log-date-format", default_value = "%Y-%m-%d %H:%M:%S")]
    pub log_date_format: Option<String>,
    #[arg(long = "cron-restart")]
    pub cron_restart: Option<String>,
    /// Run the command as a scheduled job instead of a service: it is started
    /// at each occurrence of this cron expression and runs to completion
    /// (five fields, or six with seconds first). Example: "0 3 * * *".
    #[arg(long = "schedule", value_name = "CRON")]
    pub schedule: Option<String>,
}

#[derive(Debug, Subcommand)]
/// Subcommands for notification channels in `notify.toml`.
pub enum NotifyCommand {
    /// Show the configured channels and which events they receive.
    List,
    /// Send a sample notification to every channel (or one) to check the setup.
    Test {
        /// Only this channel.
        #[arg(long)]
        channel: Option<String>,
        /// Which sample to send: crashed, errored, unhealthy, recovered,
        /// restarting, job_failed or job_succeeded.
        #[arg(long, default_value = "crashed")]
        event: String,
    },
}

#[derive(Debug, Subcommand)]
/// Direct subcommands for controlling the daemon process itself.
pub enum DaemonCommand {
    /// Run the daemon in the foreground.
    Run,
    /// Ask a running daemon to stop gracefully.
    Stop,
}

#[derive(Debug, Subcommand)]
/// Subcommands for the UI command.
pub enum UiCommand {
    /// Open the terminal-based interactive dashboard (default).
    Tui,
    /// Open the daemon's web dashboard (needs OXMGR_DASHBOARD=1 on the daemon).
    Web {
        /// Print the dashboard URL without opening a browser.
        #[arg(long)]
        no_open: bool,
    },
}

#[derive(Debug, Subcommand)]
/// Operations for integrating the daemon with the host service manager.
pub enum ServiceCommand {
    /// Install the service definition for the selected init system.
    Install,
    /// Remove the service definition for the selected init system.
    Uninstall,
    /// Inspect whether the service is installed and/or running.
    Status,
}

#[derive(Debug, Copy, Clone, ValueEnum)]
/// Restart policies accepted by the CLI.
pub enum RestartArg {
    /// Always restart after exit, regardless of exit code.
    Always,
    /// Restart only after a non-zero or otherwise unsuccessful exit.
    OnFailure,
    /// Never restart automatically.
    Never,
}

#[derive(Debug, Copy, Clone, ValueEnum)]
/// Init systems supported by Oxmgr service-management commands.
pub enum InitSystem {
    /// Detect the most suitable init system for the current platform.
    Auto,
    /// Use `systemd` integration on Linux.
    Systemd,
    /// Use `launchd` integration on macOS.
    Launchd,
    /// Use Windows Task Scheduler integration.
    TaskScheduler,
}

impl From<RestartArg> for RestartPolicy {
    fn from(value: RestartArg) -> Self {
        match value {
            RestartArg::Always => RestartPolicy::Always,
            RestartArg::OnFailure => RestartPolicy::OnFailure,
            RestartArg::Never => RestartPolicy::Never,
        }
    }
}

/// Converts repeated `KEY=VALUE` pairs into a map, keeping the last value for
/// duplicate keys.
pub fn env_pairs_to_map(items: Vec<(String, String)>) -> HashMap<String, String> {
    items.into_iter().collect()
}

/// Builds a health-check configuration while enforcing minimum non-zero
/// interval, timeout, and failure thresholds.
pub fn build_health_check(
    health_cmd: Option<String>,
    health_interval: u64,
    health_timeout: u64,
    health_max_failures: u32,
) -> Option<HealthCheck> {
    health_cmd.map(|command| HealthCheck {
        command,
        interval_secs: health_interval.max(1),
        timeout_secs: health_timeout.max(1),
        max_failures: health_max_failures.max(1),
    })
}

/// Builds resource-limit settings and returns `None` when every limit is
/// effectively disabled.
pub fn build_resource_limits(
    max_memory_mb: Option<u64>,
    max_cpu_percent: Option<f32>,
    cgroup_enforce: bool,
    deny_gpu: bool,
) -> Option<ResourceLimits> {
    if max_memory_mb.is_none() && max_cpu_percent.is_none() && !cgroup_enforce && !deny_gpu {
        None
    } else {
        Some(ResourceLimits {
            max_memory_mb,
            max_cpu_percent,
            cgroup_enforce,
            deny_gpu,
        })
    }
}

fn parse_env_var(value: &str) -> Result<(String, String), String> {
    let Some((key, val)) = value.split_once('=') else {
        return Err("environment variable must look like KEY=VALUE".to_string());
    };

    if key.is_empty() {
        return Err("environment variable key cannot be empty".to_string());
    }

    Ok((key.to_string(), val.to_string()))
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use std::path::PathBuf;

    use super::{
        build_health_check, build_resource_limits, env_pairs_to_map, parse_env_var, Cli, Commands,
        RestartArg,
    };
    use crate::process::RestartPolicy;

    #[test]
    fn parse_env_var_accepts_values_with_equals_sign() {
        let parsed = parse_env_var("DATABASE_URL=postgres://a:b@localhost/db?sslmode=disable")
            .expect("expected valid KEY=VALUE format");
        assert_eq!(parsed.0, "DATABASE_URL");
        assert_eq!(
            parsed.1,
            "postgres://a:b@localhost/db?sslmode=disable".to_string()
        );
    }

    #[test]
    fn parse_env_var_rejects_missing_separator() {
        let err = parse_env_var("NO_EQUALS").expect_err("expected parser failure");
        assert!(
            err.contains("KEY=VALUE"),
            "unexpected parse error message: {err}"
        );
    }

    #[test]
    fn parse_env_var_rejects_empty_key() {
        let err = parse_env_var("=value").expect_err("expected parser failure");
        assert!(
            err.contains("key cannot be empty"),
            "unexpected parse error message: {err}"
        );
    }

    #[test]
    fn env_pairs_to_map_keeps_last_value_for_duplicate_key() {
        let env = env_pairs_to_map(vec![
            ("PORT".to_string(), "3000".to_string()),
            ("PORT".to_string(), "8080".to_string()),
            ("HOST".to_string(), "127.0.0.1".to_string()),
        ]);

        assert_eq!(env.len(), 2);
        assert_eq!(env.get("PORT").map(String::as_str), Some("8080"));
        assert_eq!(env.get("HOST").map(String::as_str), Some("127.0.0.1"));
    }

    #[test]
    fn build_health_check_normalizes_minimum_thresholds() {
        let check =
            build_health_check(Some("curl -f http://localhost/health".to_string()), 0, 0, 0)
                .expect("expected health check to be present");

        assert_eq!(check.interval_secs, 1);
        assert_eq!(check.timeout_secs, 1);
        assert_eq!(check.max_failures, 1);
    }

    #[test]
    fn build_health_check_returns_none_when_command_is_missing() {
        assert!(build_health_check(None, 30, 5, 3).is_none());
    }

    #[test]
    fn build_resource_limits_returns_none_without_any_limits() {
        assert!(build_resource_limits(None, None, false, false).is_none());
    }

    #[test]
    fn build_resource_limits_includes_flags_without_numeric_limits() {
        let limits = build_resource_limits(None, None, true, true)
            .expect("expected resource limits to be present");
        assert_eq!(limits.max_memory_mb, None);
        assert_eq!(limits.max_cpu_percent, None);
        assert!(limits.cgroup_enforce);
        assert!(limits.deny_gpu);
    }

    #[test]
    fn restart_arg_maps_to_restart_policy() {
        assert_eq!(
            RestartPolicy::from(RestartArg::Always),
            RestartPolicy::Always
        );
        assert_eq!(
            RestartPolicy::from(RestartArg::OnFailure),
            RestartPolicy::OnFailure
        );
        assert_eq!(RestartPolicy::from(RestartArg::Never), RestartPolicy::Never);
    }

    #[test]
    fn clap_start_command_parses_env_flags() {
        let cli = Cli::try_parse_from([
            "oxmgr",
            "start",
            "node server.js",
            "--name",
            "api",
            "--env",
            "A=1",
            "--env",
            "B=two",
            "--restart",
            "never",
        ])
        .expect("expected CLI parsing success");

        match cli.command {
            Commands::Start(start) => {
                assert_eq!(start.name.as_deref(), Some("api"));
                assert_eq!(
                    start.env,
                    vec![
                        ("A".to_string(), "1".to_string()),
                        ("B".to_string(), "two".to_string())
                    ]
                );
                assert!(matches!(start.restart, RestartArg::Never));
            }
            _ => panic!("expected start subcommand"),
        }
    }

    #[test]
    fn clap_start_command_parses_watch_and_readiness_flags() {
        let cli = Cli::try_parse_from([
            "oxmgr",
            "start",
            "node server.js",
            "--name",
            "api",
            "--watch",
            "--watch-path",
            "src",
            "--watch-path",
            "config",
            "--ignore-watch",
            "node_modules",
            "--watch-delay",
            "2",
            "--health-cmd",
            "curl -fsS http://127.0.0.1:3000/health",
            "--wait-ready",
            "--ready-timeout",
            "9",
        ])
        .expect("expected CLI parsing success");

        match cli.command {
            Commands::Start(start) => {
                assert_eq!(start.name.as_deref(), Some("api"));
                assert!(start.watch);
                assert_eq!(
                    start.watch_path,
                    vec![PathBuf::from("src"), PathBuf::from("config")]
                );
                assert_eq!(start.ignore_watch, vec!["node_modules".to_string()]);
                assert_eq!(start.watch_delay, 2);
                assert!(start.wait_ready);
                assert_eq!(start.ready_timeout, 9);
            }
            _ => panic!("expected start subcommand"),
        }
    }

    #[test]
    fn clap_parses_doctor_command() {
        let cli = Cli::try_parse_from(["oxmgr", "doctor"]).expect("expected CLI parsing success");
        assert!(matches!(cli.command, Commands::Doctor));
    }

    #[test]
    fn clap_parses_list_aliases_ls_and_ps() {
        let ls = Cli::try_parse_from(["oxmgr", "ls"]).expect("expected ls alias parsing success");
        match ls.command {
            Commands::List { json } => assert!(!json, "json should default to false"),
            _ => panic!("expected list subcommand"),
        }

        let ps = Cli::try_parse_from(["oxmgr", "ps"]).expect("expected ps alias parsing success");
        assert!(matches!(ps.command, Commands::List { json: false }));
    }

    #[test]
    fn clap_parses_list_json_flag() {
        let cli = Cli::try_parse_from(["oxmgr", "ls", "--json"])
            .expect("expected ls --json parsing success");
        assert!(matches!(cli.command, Commands::List { json: true }));

        let cli = Cli::try_parse_from(["oxmgr", "list", "--json"])
            .expect("expected list --json parsing success");
        assert!(matches!(cli.command, Commands::List { json: true }));
    }

    #[test]
    fn clap_parses_restart_alias_rs() {
        let cli = Cli::try_parse_from(["oxmgr", "rs", "api"]).expect("expected rs alias parsing");
        match cli.command {
            Commands::Restart { target } => assert_eq!(target, "api"),
            _ => panic!("expected restart subcommand"),
        }
    }

    #[test]
    fn clap_parses_reload_alias_rl() {
        let cli = Cli::try_parse_from(["oxmgr", "rl", "api"]).expect("expected rl alias parsing");
        match cli.command {
            Commands::Reload { target } => assert_eq!(target, "api"),
            _ => panic!("expected reload subcommand"),
        }
    }

    #[test]
    fn clap_parses_delete_alias_rm() {
        let cli = Cli::try_parse_from(["oxmgr", "rm", "api"]).expect("expected rm alias parsing");
        match cli.command {
            Commands::Delete { target } => assert_eq!(target, "api"),
            _ => panic!("expected delete subcommand"),
        }
    }

    #[test]
    fn clap_parses_logs_alias_log_with_follow_flag() {
        let cli =
            Cli::try_parse_from(["oxmgr", "log", "api", "-f"]).expect("expected log alias parsing");
        match cli.command {
            Commands::Logs {
                target,
                follow,
                lines,
            } => {
                assert_eq!(target, Some("api".to_string()));
                assert!(follow);
                assert_eq!(lines, 100);
            }
            _ => panic!("expected logs subcommand"),
        }
    }

    #[test]
    fn clap_parses_pull_with_and_without_target() {
        let all =
            Cli::try_parse_from(["oxmgr", "pull"]).expect("expected pull parsing without target");
        match all.command {
            Commands::Pull { target } => assert!(target.is_none()),
            _ => panic!("expected pull subcommand"),
        }

        let one = Cli::try_parse_from(["oxmgr", "pull", "api"])
            .expect("expected pull parsing with target");
        match one.command {
            Commands::Pull { target } => assert_eq!(target.as_deref(), Some("api")),
            _ => panic!("expected pull subcommand"),
        }
    }

    #[test]
    fn clap_parses_deploy_with_positional_tokens() {
        let cli = Cli::try_parse_from([
            "oxmgr",
            "deploy",
            "ecosystem.config.js",
            "production",
            "setup",
        ])
        .expect("expected deploy parsing success");

        match cli.command {
            Commands::Deploy {
                config,
                force,
                args,
            } => {
                assert!(config.is_none());
                assert!(!force);
                assert_eq!(
                    args,
                    vec![
                        "ecosystem.config.js".to_string(),
                        "production".to_string(),
                        "setup".to_string()
                    ]
                );
            }
            _ => panic!("expected deploy subcommand"),
        }
    }

    #[test]
    fn clap_parses_deploy_with_config_flag_and_force() {
        let cli = Cli::try_parse_from([
            "oxmgr",
            "deploy",
            "--config",
            "ecosystem.config.js",
            "--force",
            "production",
            "update",
        ])
        .expect("expected deploy parsing success");

        match cli.command {
            Commands::Deploy {
                config,
                force,
                args,
            } => {
                assert_eq!(
                    config,
                    Some(std::path::PathBuf::from("ecosystem.config.js"))
                );
                assert!(force);
                assert_eq!(args, vec!["production".to_string(), "update".to_string()]);
            }
            _ => panic!("expected deploy subcommand"),
        }
    }

    #[test]
    fn clap_parses_import_with_sha256_pin() {
        let cli = Cli::try_parse_from([
            "oxmgr",
            "import",
            "https://example.com/api.oxpkg",
            "--sha256",
            "0de9dbf5a7b951f684d5d2be08150795ee93fe01d0c246960534721dd30595f7",
            "--only",
            "api,worker",
        ])
        .expect("expected import parsing success");

        match cli.command {
            Commands::Import {
                source,
                env,
                only,
                sha256,
            } => {
                assert_eq!(source, "https://example.com/api.oxpkg");
                assert!(env.is_none());
                assert_eq!(only, vec!["api".to_string(), "worker".to_string()]);
                assert_eq!(
                    sha256.as_deref(),
                    Some("0de9dbf5a7b951f684d5d2be08150795ee93fe01d0c246960534721dd30595f7")
                );
            }
            _ => panic!("expected import subcommand"),
        }
    }

    #[test]
    fn clap_parses_export_with_output_path() {
        let cli = Cli::try_parse_from(["oxmgr", "export", "api", "--out", "./bundle.oxpkg"])
            .expect("expected export parsing success");

        match cli.command {
            Commands::Export { target, out } => {
                assert_eq!(target, "api");
                assert_eq!(out, Some(std::path::PathBuf::from("./bundle.oxpkg")));
            }
            _ => panic!("expected export subcommand"),
        }
    }

    #[test]
    fn clap_parses_apply_with_multiple_paths() {
        let cli = Cli::try_parse_from([
            "oxmgr",
            "apply",
            "core.toml",
            "worker.toml",
            "--env",
            "prod",
            "--only",
            "api,worker",
            "--prune",
        ])
        .expect("expected apply parsing success");

        match cli.command {
            Commands::Apply {
                paths,
                env,
                only,
                prune,
            } => {
                assert_eq!(
                    paths,
                    vec![
                        std::path::PathBuf::from("core.toml"),
                        std::path::PathBuf::from("worker.toml")
                    ]
                );
                assert_eq!(env.as_deref(), Some("prod"));
                assert_eq!(only, vec!["api".to_string(), "worker".to_string()]);
                assert!(prune);
            }
            _ => panic!("expected apply subcommand"),
        }
    }

    #[test]
    fn clap_parses_runtime_with_env_and_only_filters() {
        let cli = Cli::try_parse_from([
            "oxmgr",
            "runtime",
            "oxfile.toml",
            "--env",
            "prod",
            "--only",
            "api,worker",
        ])
        .expect("expected runtime parsing success");

        match cli.command {
            Commands::Runtime { path, env, only } => {
                assert_eq!(path, std::path::PathBuf::from("oxfile.toml"));
                assert_eq!(env.as_deref(), Some("prod"));
                assert_eq!(only, vec!["api".to_string(), "worker".to_string()]);
            }
            _ => panic!("expected runtime subcommand"),
        }
    }

    #[test]
    fn clap_parses_validate_with_multiple_paths() {
        let cli = Cli::try_parse_from([
            "oxmgr",
            "validate",
            "core.toml",
            "worker.toml",
            "--env",
            "prod",
            "--only",
            "api,worker",
        ])
        .expect("expected validate parsing success");

        match cli.command {
            Commands::Validate { paths, env, only } => {
                assert_eq!(
                    paths,
                    vec![
                        std::path::PathBuf::from("core.toml"),
                        std::path::PathBuf::from("worker.toml")
                    ]
                );
                assert_eq!(env.as_deref(), Some("prod"));
                assert_eq!(only, vec!["api".to_string(), "worker".to_string()]);
            }
            _ => panic!("expected validate subcommand"),
        }
    }
}
