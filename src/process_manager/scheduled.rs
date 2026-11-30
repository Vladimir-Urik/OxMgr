//! Scheduled jobs: processes started at each occurrence of a cron expression
//! that run to completion instead of being kept alive.

use anyhow::Result;
use tracing::{error, info, warn};

use super::restart::now_epoch_secs;
use super::{reset_auto_restart_state, ProcessManager};
use crate::events::{BusEvent, EventProcessInfo};
use crate::process::{
    DesiredState, HealthStatus, JobRun, JobTrigger, ManagedProcess, ProcessExitEvent,
    ProcessStatus, JOB_RUN_HISTORY,
};

/// Rejects settings that make no sense for a process that is not kept running.
pub(super) fn validate_job_settings(
    app: &str,
    has_cron_restart: bool,
    watch: bool,
    cluster_mode: bool,
) -> Result<()> {
    if has_cron_restart {
        anyhow::bail!("{app}: a scheduled job cannot also set cron_restart; use schedule alone");
    }
    if watch {
        anyhow::bail!("{app}: a scheduled job cannot use watch mode");
    }
    if cluster_mode {
        anyhow::bail!("{app}: a scheduled job cannot run in cluster mode");
    }
    Ok(())
}

fn next_run(process: &ManagedProcess, after: u64) -> Option<u64> {
    let expr = process.schedule.as_deref()?;
    match crate::schedule::next_occurrence(expr, Some(after)) {
        Ok(at) => Some(at),
        Err(err) => {
            warn!(
                "cannot schedule the next run of job {}: {err}",
                process.name
            );
            None
        }
    }
}

impl ProcessManager {
    /// Registers a new job without starting it: it waits for its first
    /// occurrence.
    pub(super) fn register_job(&mut self, mut process: ManagedProcess) -> Result<ManagedProcess> {
        process.status = ProcessStatus::Scheduled;
        process.desired_state = DesiredState::Running;
        process.pid = None;
        process.last_started_at = None;
        process.next_run_at = next_run(&process, now_epoch_secs());
        info!(
            "scheduled job {} ({})",
            process.target_label(),
            process.schedule.as_deref().unwrap_or_default()
        );
        self.processes.insert(process.name.clone(), process.clone());
        self.save()?;
        Ok(process)
    }

    /// Starts every job whose next run is due. A job that is still running
    /// from the previous occurrence skips this one.
    pub(super) async fn run_due_jobs(&mut self) -> Result<()> {
        let now = now_epoch_secs();
        let mut due: Vec<String> = self
            .processes
            .values()
            .filter(|process| {
                process.is_job()
                    && process.desired_state == DesiredState::Running
                    && process.next_run_at.is_some_and(|at| at <= now)
            })
            .map(|process| process.name.clone())
            .collect();
        due.sort();

        for name in due {
            let Some(process) = self.processes.get_mut(&name) else {
                continue;
            };
            process.next_run_at = next_run(process, now);
            if process.status == ProcessStatus::Running {
                warn!("job {name} is still running; skipping this scheduled run");
                continue;
            }

            info!("starting scheduled run of job {name}");
            let info = EventProcessInfo::from(&*process);
            self.job_triggers.insert(name.clone(), JobTrigger::Schedule);
            self.emit(BusEvent::process_started(info));
            if let Err(err) = self.spawn_existing(&name).await {
                error!("scheduled run of job {name} failed to start: {err}");
                self.job_triggers.remove(&name);
                if let Some(process) = self.processes.get_mut(&name) {
                    let message = format!("scheduled run failed to start: {err}");
                    record_run(process, now, now, None, None, false, JobTrigger::Schedule);
                    process.status = ProcessStatus::Scheduled;
                    process.last_error = Some(message.clone());
                    let info = EventProcessInfo::from(&*process);
                    let next_run_at = process.next_run_at;
                    let run = process.job_runs.last().cloned();
                    if let Some(run) = run {
                        self.emit(BusEvent::job_finished(
                            info,
                            &run,
                            next_run_at,
                            vec![message],
                        ));
                    }
                }
                self.save()?;
            }
        }
        Ok(())
    }

    /// Records the outcome of a job run and parks the job until its next
    /// occurrence. Jobs are never auto-restarted: a failed run is reported and
    /// the next occurrence runs as usual.
    pub(super) fn finish_job_run(
        &mut self,
        mut process: ManagedProcess,
        event: &ProcessExitEvent,
        now: u64,
        stderr_tail: Vec<String>,
    ) -> Result<()> {
        let trigger = self
            .job_triggers
            .remove(&process.name)
            .unwrap_or(JobTrigger::Manual);
        let started_at = process.last_started_at.unwrap_or(now);
        let success = event.success && !event.wait_error;
        record_run(
            &mut process,
            started_at,
            now,
            event.exit_code,
            event.signal.clone(),
            success,
            trigger,
        );

        process.status = ProcessStatus::Scheduled;
        process.restart_backoff_attempt = 0;
        process.health_status = HealthStatus::Unknown;
        process.next_health_check = None;
        reset_auto_restart_state(&mut process);
        if process.next_run_at.is_none_or(|at| at <= now) {
            process.next_run_at = next_run(&process, now);
        }
        process.last_error = if success {
            None
        } else if stderr_tail.is_empty() {
            Some(match (event.exit_code, &event.signal) {
                (_, Some(signal)) => format!("job run was killed by {signal}"),
                (Some(code), None) => format!("job run exited with code {code}"),
                (None, None) => "job run failed".to_string(),
            })
        } else {
            Some(stderr_tail.join("\n"))
        };

        if let Some(run) = process.job_runs.last() {
            info!(
                "job {} finished in {}s ({})",
                process.name,
                run.duration_secs,
                if success { "ok" } else { "failed" }
            );
            self.emit(BusEvent::job_finished(
                EventProcessInfo::from(&process),
                run,
                process.next_run_at,
                stderr_tail,
            ));
        }
        self.processes.insert(process.name.clone(), process);
        self.save()
    }
}

fn record_run(
    process: &mut ManagedProcess,
    started_at: u64,
    finished_at: u64,
    exit_code: Option<i32>,
    signal: Option<String>,
    success: bool,
    trigger: JobTrigger,
) {
    process.job_runs.push(JobRun {
        started_at,
        finished_at,
        duration_secs: finished_at.saturating_sub(started_at),
        exit_code,
        signal,
        success,
        trigger,
    });
    let excess = process.job_runs.len().saturating_sub(JOB_RUN_HISTORY);
    process.job_runs.drain(..excess);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn job_settings_reject_service_only_options() {
        assert!(validate_job_settings("backup", true, false, false).is_err());
        assert!(validate_job_settings("backup", false, true, false).is_err());
        assert!(validate_job_settings("backup", false, false, true).is_err());
        assert!(validate_job_settings("backup", false, false, false).is_ok());
    }
}
