use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use url::Url;

use crate::bundle::{decode_bundle, looks_like_bundle, max_bundle_bytes};
use crate::config::AppConfig;
use crate::ecosystem::EcosystemProcessSpec;
use crate::hash::sha256_hex;
use crate::ipc::{send_request, IpcRequest};
use crate::oxfile;
use crate::process::StartProcessSpec;

pub(crate) async fn run(
    config: &AppConfig,
    source: String,
    env: Option<String>,
    only: Vec<String>,
    sha256: Option<String>,
) -> Result<()> {
    let mut start_specs = if is_remote_source(&source) {
        if sha256.is_none() {
            eprintln!(
                "warning: importing remote bundle without --sha256 pin; integrity pinning is recommended"
            );
        }
        load_remote_bundle_specs(&source, sha256.as_deref()).await?
    } else {
        load_local_specs(&source, env.as_deref())?
    };

    if !only.is_empty() {
        start_specs.retain(|spec| {
            spec.name
                .as_ref()
                .map(|name| only.iter().any(|selected| selected == name))
                .unwrap_or(false)
        });
    }

    if start_specs.is_empty() {
        println!("No apps found in {source}");
        return Ok(());
    }

    let mut success = 0_usize;
    let mut failed = Vec::new();

    for spec in start_specs {
        let response = send_request(
            config,
            &IpcRequest::Start {
                spec: Box::new(spec),
            },
        )
        .await?;

        if response.ok {
            success += 1;
            println!("{}", response.message);
        } else {
            failed.push(response.message);
        }
    }

    println!("Imported: {} started, {} failed", success, failed.len());
    if !failed.is_empty() {
        for message in failed {
            eprintln!("- {}", message);
        }
        anyhow::bail!("import finished with failures");
    }

    Ok(())
}

pub(crate) fn load_import_specs(
    path: &Path,
    env: Option<&str>,
) -> Result<Vec<EcosystemProcessSpec>> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase());

    match extension.as_deref() {
        Some("toml") => oxfile::load_with_profile(path, env),
        _ => crate::ecosystem::load_with_profile(path, env),
    }
}

pub(crate) fn load_import_specs_from_paths(
    paths: &[PathBuf],
    env: Option<&str>,
) -> Result<Vec<EcosystemProcessSpec>> {
    let mut combined = Vec::new();

    for path in paths {
        let mut specs = load_import_specs(path, env)
            .with_context(|| format!("failed to load config {}", path.display()))?;
        combined.append(&mut specs);
    }

    Ok(combined)
}

fn load_local_specs(source: &str, env: Option<&str>) -> Result<Vec<StartProcessSpec>> {
    let path = PathBuf::from(source);
    if !path.exists() {
        anyhow::bail!("import source not found: {}", path.display());
    }
    if !path.is_file() {
        anyhow::bail!("import source is not a file: {}", path.display());
    }

    let metadata = fs::metadata(&path)
        .with_context(|| format!("failed to read metadata for {}", path.display()))?;
    let has_bundle_extension = path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.eq_ignore_ascii_case("oxpkg"))
        .unwrap_or(false);

    if has_bundle_extension && metadata.len() as usize > max_bundle_bytes() + 128 {
        anyhow::bail!(
            "bundle file {} is too large ({} bytes > {} bytes)",
            path.display(),
            metadata.len(),
            max_bundle_bytes() + 128
        );
    }

    if metadata.len() as usize <= max_bundle_bytes() + 128 {
        let bytes = fs::read(&path)
            .with_context(|| format!("failed to read import source {}", path.display()))?;
        if looks_like_bundle(&bytes) {
            return decode_bundle(&bytes).with_context(|| {
                format!(
                    "failed to decode exported service bundle {}",
                    path.display()
                )
            });
        }
        if has_bundle_extension {
            anyhow::bail!(
                "file {} has .oxpkg extension but does not contain a valid oxmgr bundle",
                path.display()
            );
        }
    }

    let specs = load_import_specs(&path, env)?;
    let ordered = order_specs_for_start(specs);
    Ok(expand_ecosystem_specs(ordered))
}

async fn load_remote_bundle_specs(
    source: &str,
    sha256: Option<&str>,
) -> Result<Vec<StartProcessSpec>> {
    let url = parse_secure_remote_url(source)?;
    let bytes = download_remote_bundle(&url).await?;

    if bytes.is_empty() {
        anyhow::bail!("remote import payload is empty");
    }

    if let Some(pin) = sha256 {
        verify_sha256(&bytes, pin)?;
    }

    if !looks_like_bundle(&bytes) {
        anyhow::bail!("remote imports only support oxmgr exported bundle files");
    }

    decode_bundle(&bytes).with_context(|| format!("failed to decode remote bundle from {url}"))
}

async fn download_remote_bundle(url: &Url) -> Result<Vec<u8>> {
    let mut command = Command::new("curl");
    command
        .arg("--fail")
        .arg("--silent")
        .arg("--show-error")
        .arg("--location")
        .arg("--max-redirs")
        .arg("5")
        .arg("--proto")
        .arg("=https")
        .arg("--proto-redir")
        .arg("=https")
        .arg("--max-time")
        .arg("30")
        .arg("--connect-timeout")
        .arg("10")
        .arg(url.as_str())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            anyhow::bail!(
                "curl is required for remote imports but is not available in PATH on this machine"
            );
        }
        Err(err) => {
            return Err(err).with_context(|| format!("failed to start curl for {url}"));
        }
    };

    let stdout = child
        .stdout
        .take()
        .context("failed to capture curl stdout for remote import")?;
    let bytes = read_with_limit(stdout, max_bundle_bytes(), &mut child).await?;
    let output = child
        .wait_with_output()
        .await
        .with_context(|| format!("failed waiting for curl to finish for {url}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("failed to download {url} via curl: {}", stderr.trim());
    }

    Ok(bytes)
}

async fn read_with_limit<R>(
    mut reader: R,
    max_bytes: usize,
    child: &mut tokio::process::Child,
) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 8192];

    loop {
        let read = reader
            .read(&mut chunk)
            .await
            .context("failed reading remote import payload")?;
        if read == 0 {
            break;
        }

        if buffer.len().saturating_add(read) > max_bytes {
            let _ = child.kill().await;
            anyhow::bail!(
                "remote import exceeds max allowed size of {} bytes",
                max_bytes
            );
        }

        buffer.extend_from_slice(&chunk[..read]);
    }

    Ok(buffer)
}

fn parse_secure_remote_url(source: &str) -> Result<Url> {
    let url = Url::parse(source).context("invalid remote import URL")?;
    if url.scheme() != "https" {
        anyhow::bail!("remote imports require https:// URLs");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("remote import URL must not include credentials");
    }
    if url.host().is_none() {
        anyhow::bail!("remote import URL is missing host");
    }
    if url.fragment().is_some() {
        anyhow::bail!("remote import URL must not include a fragment");
    }
    Ok(url)
}

fn verify_sha256(payload: &[u8], expected_hex: &str) -> Result<()> {
    let normalized = expected_hex.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|ch| ch.is_ascii_hexdigit()) {
        anyhow::bail!("--sha256 must be a 64-character hexadecimal SHA-256 digest");
    }

    let actual = sha256_hex(payload);
    if actual != normalized {
        anyhow::bail!("remote import checksum mismatch for --sha256 pin");
    }
    Ok(())
}

fn is_remote_source(source: &str) -> bool {
    source.starts_with("https://") || source.starts_with("http://")
}

fn expand_ecosystem_specs(specs: Vec<EcosystemProcessSpec>) -> Vec<StartProcessSpec> {
    let mut result = Vec::new();

    for spec in specs {
        let instances = spec.instances.max(1);
        for idx in 0..instances {
            let mut env = spec.env.clone();
            if instances > 1 {
                let key = spec
                    .instance_var
                    .clone()
                    .unwrap_or_else(|| "NODE_APP_INSTANCE".to_string());
                env.insert(key, idx.to_string());
            }

            let name = match (&spec.name, instances) {
                (Some(base), count) if count > 1 => Some(format!("{base}-{idx}")),
                (Some(base), _) => Some(base.clone()),
                (None, _) => None,
            };

            result.push(StartProcessSpec {
                command: spec.command.clone(),
                name,
                pre_reload_cmd: spec.pre_reload_cmd.clone(),
                restart_policy: spec.restart_policy.clone(),
                max_restarts: spec.max_restarts,
                crash_restart_limit: spec.crash_restart_limit,
                cwd: spec.cwd.clone(),
                env,
                health_check: spec.health_check.clone(),
                stop_signal: spec.stop_signal.clone(),
                stop_timeout_secs: spec.stop_timeout_secs.max(1),
                restart_delay_secs: spec.restart_delay_secs,
                start_delay_secs: spec.start_delay_secs,
                watch: spec.watch,
                watch_paths: spec.watch_paths.clone(),
                ignore_watch: spec.ignore_watch.clone(),
                watch_delay_secs: spec.watch_delay_secs,
                cluster_mode: spec.cluster_mode,
                cluster_instances: spec.cluster_instances,
                namespace: spec.namespace.clone(),
                resource_limits: spec.resource_limits.clone(),
                git_repo: spec.git_repo.clone(),
                git_ref: spec.git_ref.clone(),
                pull_secret_hash: spec.pull_secret_hash.clone(),
                reuse_port: spec.reuse_port,
                wait_ready: spec.wait_ready,
                ready_timeout_secs: spec.ready_timeout_secs,
                log_date_format: spec.log_date_format.clone(),
                unified_logs: spec.unified_logs,
                cron_restart: spec.cron_restart.clone(),
                schedule: spec.schedule.clone(),
                stdout_log_override: spec.stdout_log_override.clone(),
                stderr_log_override: spec.stderr_log_override.clone(),
            });
        }
    }

    result
}

pub(crate) fn order_specs_for_start(specs: Vec<EcosystemProcessSpec>) -> Vec<EcosystemProcessSpec> {
    let mut by_name = HashMap::new();
    for (idx, spec) in specs.iter().enumerate() {
        if let Some(name) = &spec.name {
            by_name.insert(name.clone(), idx);
        }
    }

    let mut indegree = vec![0_usize; specs.len()];
    let mut edges = vec![Vec::<usize>::new(); specs.len()];

    for (idx, spec) in specs.iter().enumerate() {
        for dependency in &spec.depends_on {
            if let Some(dep_idx) = by_name.get(dependency) {
                edges[*dep_idx].push(idx);
                indegree[idx] = indegree[idx].saturating_add(1);
            }
        }
    }

    let mut remaining: HashSet<usize> = (0..specs.len()).collect();
    let mut ordered_indices = Vec::with_capacity(specs.len());

    while !remaining.is_empty() {
        let mut ready: Vec<usize> = remaining
            .iter()
            .copied()
            .filter(|idx| indegree[*idx] == 0)
            .collect();

        if ready.is_empty() {
            let mut leftovers: Vec<usize> = remaining.iter().copied().collect();
            leftovers.sort_by(|left, right| {
                let left_spec = &specs[*left];
                let right_spec = &specs[*right];

                left_spec
                    .start_order
                    .cmp(&right_spec.start_order)
                    .then_with(|| left_spec.name.cmp(&right_spec.name))
                    .then_with(|| left.cmp(right))
            });
            ordered_indices.extend(leftovers);
            break;
        }

        ready.sort_by(|left, right| {
            let left_spec = &specs[*left];
            let right_spec = &specs[*right];

            left_spec
                .start_order
                .cmp(&right_spec.start_order)
                .then_with(|| left_spec.name.cmp(&right_spec.name))
                .then_with(|| left.cmp(right))
        });

        let current = ready[0];
        remaining.remove(&current);
        ordered_indices.push(current);
        for next in &edges[current] {
            indegree[*next] = indegree[*next].saturating_sub(1);
        }
    }

    let mut slots: Vec<Option<EcosystemProcessSpec>> = specs.into_iter().map(Some).collect();
    let mut ordered = Vec::with_capacity(slots.len());
    for idx in ordered_indices {
        if let Some(spec) = slots[idx].take() {
            ordered.push(spec);
        }
    }

    ordered
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use tokio::io::AsyncWriteExt;

    use crate::bundle::encode_bundle;
    use crate::process::RestartPolicy;

    use super::{
        is_remote_source, load_local_specs, parse_secure_remote_url, read_with_limit, verify_sha256,
    };

    #[test]
    fn parse_secure_remote_url_accepts_https_without_credentials() {
        let parsed = parse_secure_remote_url("https://example.com/path/file.oxpkg")
            .expect("expected secure URL to parse");
        assert_eq!(parsed.scheme(), "https");
        assert_eq!(parsed.host_str(), Some("example.com"));
    }

    #[test]
    fn parse_secure_remote_url_rejects_http_and_credentials() {
        let insecure = parse_secure_remote_url("http://example.com/file.oxpkg")
            .expect_err("expected non-https URL rejection");
        assert!(insecure.to_string().contains("https://"));

        let with_credentials = parse_secure_remote_url("https://user:pass@example.com/file.oxpkg")
            .expect_err("expected URL credential rejection");
        assert!(with_credentials.to_string().contains("credentials"));
    }

    #[test]
    fn parse_secure_remote_url_rejects_fragment_and_invalid_urls() {
        let with_fragment = parse_secure_remote_url("https://example.com/file.oxpkg#frag")
            .expect_err("expected URL fragment rejection");
        assert!(with_fragment.to_string().contains("fragment"));

        let invalid =
            parse_secure_remote_url("https://").expect_err("expected invalid URL rejection");
        assert!(invalid.to_string().contains("invalid remote import URL"));
    }

    #[test]
    fn verify_sha256_validates_expected_digest() {
        verify_sha256(
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        .expect("expected checksum verification to pass");

        let err = verify_sha256(
            b"abc",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )
        .expect_err("expected checksum mismatch");
        assert!(err.to_string().contains("checksum mismatch"));
    }

    #[test]
    fn verify_sha256_rejects_malformed_pin() {
        let err = verify_sha256(b"abc", "xyz").expect_err("expected digest format rejection");
        assert!(err.to_string().contains("64-character"));
    }

    #[test]
    fn is_remote_source_only_matches_http_schemes() {
        assert!(is_remote_source("https://example.com/a.oxpkg"));
        assert!(is_remote_source("http://example.com/a.oxpkg"));
        assert!(!is_remote_source("./a.oxpkg"));
    }

    #[tokio::test]
    async fn read_with_limit_rejects_payloads_over_limit() {
        let (mut writer, reader) = tokio::io::duplex(64);
        let mut child = tokio::process::Command::new(
            std::env::current_exe().expect("failed to resolve current exe"),
        )
        .arg("--help")
        .spawn()
        .expect("failed to spawn helper child");

        let writer_task = tokio::spawn(async move {
            writer
                .write_all(b"0123456789")
                .await
                .expect("failed to write payload");
            writer.shutdown().await.expect("failed to close payload");
        });

        let err = read_with_limit(reader, 4, &mut child)
            .await
            .expect_err("expected payload limit error");
        assert!(err
            .to_string()
            .contains("remote import exceeds max allowed size"));

        writer_task.await.expect("writer task failed");
        let _ = child.wait().await;
    }

    #[test]
    fn load_local_specs_rejects_invalid_bundle_extension() {
        let path = temp_file_path("invalid-import", "oxpkg");
        fs::write(&path, "this is not a bundle").expect("failed to write invalid bundle");

        let err = load_local_specs(path.to_str().unwrap_or_default(), None)
            .expect_err("expected invalid bundle rejection");
        assert!(err
            .to_string()
            .contains("does not contain a valid oxmgr bundle"));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn load_local_specs_reads_exported_bundle() {
        let path = temp_file_path("valid-import", "oxpkg");
        let spec = crate::process::StartProcessSpec {
            command: "node api.js".to_string(),
            name: Some("api".to_string()),
            pre_reload_cmd: None,
            restart_policy: RestartPolicy::OnFailure,
            max_restarts: 10,
            crash_restart_limit: 3,
            cwd: None,
            env: HashMap::new(),
            health_check: None,
            stop_signal: None,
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
            git_repo: Some("git@github.com:org/api.git".to_string()),
            git_ref: Some("main".to_string()),
            pull_secret_hash: None,
            reuse_port: false,
            wait_ready: false,
            ready_timeout_secs: crate::process::default_ready_timeout_secs(),
            log_date_format: None,
            unified_logs: false,
            cron_restart: None,
            schedule: None,
            stdout_log_override: None,
            stderr_log_override: None,
        };
        let encoded = encode_bundle(&[crate::process::ManagedProcess {
            id: 1,
            name: "api".to_string(),
            command: "node".to_string(),
            args: vec!["api.js".to_string()],
            pre_reload_cmd: None,
            cwd: None,
            env: HashMap::new(),
            restart_policy: RestartPolicy::OnFailure,
            max_restarts: 10,
            restart_count: 0,
            crash_restart_limit: spec.crash_restart_limit,
            auto_restart_history: Vec::new(),
            namespace: None,
            git_repo: spec.git_repo.clone(),
            git_ref: spec.git_ref.clone(),
            pull_secret_hash: None,
            reuse_port: false,
            stop_signal: None,
            stop_timeout_secs: 5,
            restart_delay_secs: 0,
            restart_backoff_cap_secs: 300,
            restart_backoff_reset_secs: 60,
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
            pid: None,
            status: crate::process::ProcessStatus::Stopped,
            desired_state: crate::process::DesiredState::Stopped,
            last_exit_code: None,
            stdout_log: std::env::temp_dir().join("oxmgr-import-test.out.log"),
            stderr_log: std::env::temp_dir().join("oxmgr-import-test.err.log"),
            health_check: None,
            health_status: crate::process::HealthStatus::Unknown,
            health_failures: 0,
            last_health_check: None,
            next_health_check: None,
            last_health_error: None,
            wait_ready: false,
            ready_timeout_secs: crate::process::default_ready_timeout_secs(),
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
        }])
        .expect("failed to encode test bundle");
        fs::write(&path, encoded).expect("failed to write test bundle");

        let specs = load_local_specs(path.to_str().unwrap_or_default(), None)
            .expect("expected bundle import to parse");
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name.as_deref(), Some("api"));
        assert_eq!(specs[0].git_ref.as_deref(), Some("main"));

        let _ = fs::remove_file(path);
    }

    fn temp_file_path(prefix: &str, extension: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock failure")
            .as_nanos();
        std::env::temp_dir().join(format!("oxmgr-{prefix}-{nonce}.{extension}"))
    }
}
