use anyhow::{Context, Result};

use crate::config::AppConfig;
use crate::ipc::{send_request, IpcRequest};
use crate::ui;

use super::common::expect_ok;

pub(crate) async fn run(config: &AppConfig, target: String) -> Result<()> {
    let response = send_request(config, &IpcRequest::Status { target }).await?;
    let response = expect_ok(response)?;

    let process = response
        .process
        .context("daemon returned no process for status command")?;

    print_field("ID", process.id);
    print_field("Name", &process.name);
    print_field("Status", ui::status_value(&process.status));
    print_field(
        "PID",
        process
            .pid
            .map_or_else(|| "-".to_string(), |pid| pid.to_string()),
    );
    print_field(
        "Uptime",
        ui::format_process_uptime(&process.status, process.last_started_at),
    );
    print_field(
        "Restarts",
        format!("{}/{}", process.restart_count, process.max_restarts),
    );
    print_field(
        "Crash Loop",
        if process.crash_restart_limit == 0 {
            "disabled".to_string()
        } else {
            format!("{} auto restarts / 5m", process.crash_restart_limit)
        },
    );
    let watch_value = if process.watch {
        if process.watch_paths.is_empty() {
            "enabled (cwd)".to_string()
        } else {
            format!("enabled ({})", process.watch_paths.len())
        }
    } else {
        "disabled".to_string()
    };
    print_field("Watch", watch_value);
    if process.watch {
        if !process.watch_paths.is_empty() {
            let paths = process
                .watch_paths
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            print_field("Watch Paths", paths);
        }
        if !process.ignore_watch.is_empty() {
            print_field("Ignore Watch", process.ignore_watch.join(", "));
        }
        print_field("Watch Delay", format!("{}s", process.watch_delay_secs));
    }
    print_field(
        "Cluster",
        if process.cluster_mode {
            process
                .cluster_instances
                .map(|instances| format!("enabled ({instances} workers)"))
                .unwrap_or_else(|| "enabled (auto workers)".to_string())
        } else {
            "disabled".to_string()
        },
    );
    if let Some(schedule) = process.schedule.as_deref() {
        print_field("Schedule", schedule);
        print_field("Next Run", ui::format_until(process.next_run_at));
        if let Some(run) = process.job_runs.last() {
            let outcome = if run.success { "ok" } else { "failed" };
            let exit = run
                .exit_code
                .map_or_else(|| "-".to_string(), |code| code.to_string());
            print_field(
                "Last Run",
                format!("{outcome}, exit {exit}, {}s", run.duration_secs),
            );
        }
    }
    print_field("Policy", process.restart_policy.to_string());
    if let Some(namespace) = process.namespace.as_deref() {
        print_field("Namespace", namespace);
    }
    if let Some(git_repo) = process.git_repo.as_deref() {
        print_field("Git Repo", git_repo);
    }
    if let Some(git_ref) = process.git_ref.as_deref() {
        print_field("Git Ref", git_ref);
    }
    print_field(
        "Pull Hook",
        if process.pull_secret_hash.is_some() {
            "enabled"
        } else {
            "disabled"
        },
    );
    print_field(
        "Reuse Port",
        if process.reuse_port {
            "enabled"
        } else {
            "disabled"
        },
    );
    print_field("Health", ui::health_value(&process.health_status));
    print_field(
        "Wait Ready",
        if process.wait_ready {
            "enabled"
        } else {
            "disabled"
        },
    );
    if process.wait_ready {
        print_field("Ready Timeout", format!("{}s", process.ready_timeout_secs));
    }
    if let Some(last_error) = process.last_health_error.as_deref() {
        print_field("Health Last", last_error);
    }
    print_field("CPU", format!("{:.1}%", process.cpu_percent));
    print_field(
        "RAM",
        format!("{} MB", process.memory_bytes / (1024 * 1024)),
    );
    if let Some(limits) = process.resource_limits.as_ref() {
        print_field(
            "Limits",
            format!(
                "memory={} cpu={} cgroup_enforce={} deny_gpu={}",
                limits
                    .max_memory_mb
                    .map_or_else(|| "-".to_string(), |v| format!("{v} MB")),
                limits
                    .max_cpu_percent
                    .map_or_else(|| "-".to_string(), |v| format!("{v:.1}%")),
                limits.cgroup_enforce,
                limits.deny_gpu
            ),
        );
    }
    if let Some(cgroup_path) = process.cgroup_path.as_deref() {
        print_field("Cgroup", cgroup_path);
    }
    let command = if process.args.is_empty() {
        process.command.clone()
    } else {
        format!("{} {}", process.command, process.args.join(" "))
    };
    print_field("Command", command);
    print_field(
        "Working Dir",
        process
            .cwd
            .map_or_else(|| "-".to_string(), |cwd| cwd.display().to_string()),
    );
    print_field("Stdout Log", process.stdout_log.display().to_string());
    print_field("Stderr Log", process.stderr_log.display().to_string());

    Ok(())
}

fn print_field(label: &str, value: impl std::fmt::Display) {
    let left = format!("{label}:");
    println!("{} {}", ui::label(&format!("{left:<12}")), value);
}
