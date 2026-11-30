# Oxfile (`oxfile.toml`) Documentation

`oxfile.toml` is the native Oxmgr configuration format.

It is designed for deterministic, idempotent process management via `oxmgr apply`.

Focused comparison with migration guidance: [Oxfile vs PM2 Ecosystem](./OXFILE_VS_PM2.md).

## Why Oxfile Is Better Than Ecosystem Config

Compared to `ecosystem.config.{js,cjs,mjs,json}` style files, `oxfile.toml` gives Oxmgr-specific advantages:

1. Deterministic, idempotent workflows
- Built for `oxmgr apply`, where unchanged apps are left untouched.
- Safer for CI/CD because repeated apply operations converge to the same state.

2. Stronger native feature model
- First-class support for health checks, resource limits, startup dependencies, namespaces, cluster mode, and profile overlays.
- No PM2 compatibility compromises needed for core fields.

3. Cleaner profile layering
- Explicit `[defaults]`, per-app fields, and `[apps.profiles.<name>]` overrides.
- Easy to reason about what changes between `dev`, `staging`, and `prod`.

4. Better readability for larger fleets
- TOML structure is concise for nested config and environment maps.
- Less noisy than large JSON files for multi-service repos.

5. Safe by default
- Declarative config only; no dynamic JavaScript execution.
- More predictable behavior for automation and review.

## Quick Start

```bash
# Validate oxfile before deploy/apply
oxmgr validate ./oxfile.toml --env prod

# Apply desired state from oxfile
oxmgr apply ./oxfile.toml

# Apply production profile
oxmgr apply ./oxfile.toml --env prod

# Reconcile only selected apps
oxmgr apply ./oxfile.toml --only api,worker

# Remove unmanaged processes from daemon state
oxmgr apply ./oxfile.toml --prune
```

## Validation Command

Use `validate` to test Oxmgr config in CI or pre-deploy scripts:

```bash
oxmgr validate ./oxfile.toml
oxmgr validate ./oxfile.toml --env prod --only api,worker
oxmgr validate ./ecosystem.config.js --env prod
```

Validation checks:

- TOML parse and version support
- profile override resolution
- command/health command syntax sanity
- cluster-mode command validity (`node <script> ...` when enabled)
- duplicate app names
- unknown `depends_on` references
- duplicate expanded names from `instances`
- watch configuration sanity (`watch`, watch paths, ignore regexes, debounce)
- readiness settings (`wait_ready` requires health checks and positive timeout)

## Editor Support

The repository ships a schema at [`schemas/oxfile.schema.json`](/Users/vladimirurik/Documents/dev/rust/oxmgr/schemas/oxfile.schema.json) and a root [`.taplo.toml`](/Users/vladimirurik/Documents/dev/rust/oxmgr/.taplo.toml) association for `oxfile.toml` and the example files under [`docs/examples`](/Users/vladimirurik/Documents/dev/rust/oxmgr/docs/examples).

If you want schema-backed completion and validation in a standalone `oxfile.toml`, add this comment at the top of the file:

```toml
#:schema ./schemas/oxfile.schema.json
```

Editors using Taplo / Even Better TOML will pick up the schema and surface completion, enum hints, and basic validation for Oxmgr-specific fields.

## File Structure

```toml
version = 1

[defaults]
# optional default values for all apps

[[apps]]
# repeated app entries
```

## Merge and Override Rules

Oxmgr resolves config in this order:

1. Global defaults (`[defaults]`)
2. App entry (`[[apps]]`)
3. Profile override (`[apps.profiles.<name>]`, when `--env <name>` is used)

Details:

- Scalar fields: later layer overrides earlier layer.
- `env` map: merged by key (`defaults.env` -> `apps.env` -> `profiles.<name>.env`).
- `depends_on`: replaced when profile specifies it.
- Health check exists only when a command is defined (`health_cmd`).
- Resource limits exist only when at least one non-zero limit is set (or when `cgroup_enforce` / `deny_gpu` is enabled).

## Supported Fields

### Top-level

- `version` (required recommended): currently `1`
- `defaults` (optional)
- `apps` (required, array of app entries)
- `deploy` (optional, map of deploy environments)

### `[defaults]` fields

- `restart_policy`: `always | on_failure | never`
- `max_restarts`: integer
- `crash_restart_limit`: integer (`0` disables crash-loop cutoff, default `3`)
- `pre_reload_cmd`: command string run before reload attempts
- `cwd`: string path
- `env`: key/value table
- `stop_signal`: string (for example `SIGTERM`, `SIGINT`)
- `stop_timeout_secs`: integer
- `restart_delay_secs`: integer
- `start_delay_secs`: integer
- `cluster_mode`: bool
- `cluster_instances`: integer (`>=1`)
- `namespace`: string
- `start_order`: integer
- `depends_on`: array of app names
- `instances`: integer (`>=1`)
- `instance_var`: string
- `health_cmd`: command string
- `health_interval_secs`: integer
- `health_timeout_secs`: integer
- `health_max_failures`: integer
- `watch`: bool, string path, or array of paths
- `ignore_watch`: array of regex patterns
- `watch_delay_secs`: integer
- `wait_ready`: bool
- `ready_timeout_secs`: integer
- `max_memory_mb`: integer
- `max_cpu_percent`: float
- `cgroup_enforce`: bool (Linux only; applies hard limits via cgroup v2)
- `deny_gpu`: bool (best-effort GPU visibility disable via environment variables)
- `reuse_port`: bool (best-effort hint for SO_REUSEPORT on macOS/Linux)
- `git_repo`: git remote URL for `oxmgr pull`
- `git_ref`: optional branch/tag/ref for `oxmgr pull`
- `pull_secret`: secret used by webhook endpoint `POST /pull/<name|id>`
- `log_date_format`: date format string (e.g., `"%Y-%m-%d %H:%M:%S"`) to prefix each log line
- `unified_logs`: bool (`true` merges stdout/stderr into one log file)
- `cron_restart`: cron expression for scheduled restarts of a running service (five fields, or six with seconds first)
- `schedule`: cron expression that makes the app a scheduled job: it is started at each occurrence and runs to completion instead of being kept running (see [Scheduled Jobs](#scheduled-jobs))
- `[apps.logs]` (or `[defaults.logs]`): optional table to override log file destinations
  - `stdout`: custom path for the stdout log file
  - `stderr`: custom path for the stderr log file
  - `combined`: convenience field that routes both stdout and stderr to one file (overridden by explicit `stdout`/`stderr`)
  - Relative paths resolve against the directory containing the oxfile; `~` and `$VAR` are expanded
  - When unset the daemon keeps the previous default of `<log_dir>/<name>.out.log` / `<name>.err.log` (or `<name>.log` with `unified_logs = true`)

### `[[apps]]` fields

- `name`: string (recommended for `apply`)
- `command`: command string (required)
- All fields from `[defaults]` (same semantics)
- `disabled`: bool (skip this app)
- `profiles`: map of profile-specific overrides

### `[apps.profiles.<name>]` fields

- Same overrideable fields as `[[apps]]`
- `disabled` is supported

## Restart Policy Reference

- `always`: restart after any exit (until `max_restarts` is reached)
- `on_failure`: restart only after non-zero/failed exit
- `never`: never auto-restart

Crash-loop cutoff:

- `crash_restart_limit` stops daemon-triggered auto restarts after that many restart attempts inside a rolling 5-minute window.
- Default is `3`.
- Manual `start`, `restart`, and `reload` reset the counter.
- Set `crash_restart_limit = 0` to disable the cutoff.

## Health Checks

Health checks are command-based:

```toml
health_cmd = "curl -fsS http://127.0.0.1:3000/health"
health_interval_secs = 15
health_timeout_secs = 3
health_max_failures = 3
```

Behavior:

- command executed periodically
- failure increments failure counter
- after `health_max_failures`, process is restarted

## File Watch

```toml
watch = ["src", "package.json"]
ignore_watch = ["target/", "\\.log$"]
watch_delay_secs = 2
```

Behavior:

- `watch = true` watches `cwd`
- `watch = "path"` or `watch = ["a", "b"]` watches explicit paths
- `ignore_watch` skips matching logical paths using regex patterns
- `watch_delay_secs` debounces restart after a detected change

## Readiness-Aware Reload

```toml
health_cmd = "curl -fsS http://127.0.0.1:3000/health"
wait_ready = true
ready_timeout_secs = 30
```

Behavior:

- replacement process must pass `health_cmd` before reload cuts over
- if readiness fails or times out, the old process stays running
- `wait_ready` requires a health check command

## Pre-Reload Build Hook

```toml
pre_reload_cmd = "cargo build --release"
```

Behavior:

- command runs before any `reload` attempt
- failure stops the reload and leaves the current process running
- command runs in the app `cwd` with the app `env`

## SO_REUSEPORT Hint

```toml
reuse_port = true
```

Behavior:

- on macOS/Linux, Oxmgr sets `OXMGR_REUSEPORT=1` and `SO_REUSEPORT=1` in the child env
- your app must opt in to `SO_REUSEPORT` for zero-downtime reloads
- Windows does not support `SO_REUSEPORT` and ignores this flag

## Resource Limits

```toml
max_memory_mb = 512
max_cpu_percent = 80.0
cgroup_enforce = true
deny_gpu = true
```

Behavior:

- limits are checked during daemon maintenance ticks
- when exceeded, Oxmgr triggers restart logic
- if restart budget is exhausted, process is marked `errored`
- if `cgroup_enforce = true`, Linux cgroup v2 hard limits are applied at spawn time

## Git Pull + Webhook

You can enable auto-update pull behavior per service:

```toml
git_repo = "git@github.com:org/api.git"
git_ref = "main"
pull_secret = "super-secret-token"
```

Behavior:

- `oxmgr pull <name>` runs git pull for that service and reloads/restarts only if commit changed.
- `oxmgr pull` without target processes all services with `git_repo`.
- Webhook endpoint: `POST /pull/<name|id>` with header `X-Oxmgr-Secret: <pull_secret>`.
- Metrics endpoint: `GET /metrics` on the same daemon HTTP bind address.
- Daemon HTTP bind address can be set with `OXMGR_API_ADDR`.

## Log Date Formatting

Prefix each log line with a formatted timestamp (PM2-compatible):

```toml
log_date_format = "%Y-%m-%d %H:%M:%S"
```

Behavior:

- uses [Chrono date format syntax](https://docs.rs/chrono/latest/chrono/format/strftime/)
- each line of stdout/stderr gets the timestamp prepended
- default is ISO 8601 datetime: `"%Y-%m-%d %H:%M:%S"`
- useful for correlating logs across processes without centralized logging

Example output:
```
2024-01-15 10:30:45: Server listening on port 3000
2024-01-15 10:30:46: Database connected
```

## Unified Logs

Merge stdout and stderr into a single per-process file:

```toml
unified_logs = true
```

Behavior:

- both streams are written to `<name>.log`
- `oxmgr logs` reads a single stream without duplicate sections
- TUI log viewer treats the source as `unified`

## Scheduled Restarts (Cron)

Restart processes on a cron schedule without daemon restart:

```toml
cron_restart = "0 0 2 * * *"
```

Cron expressions take the standard five fields, or six with a leading seconds field:

```
minute hour day month dayofweek
second minute hour day month dayofweek
```

Times are in UTC: `"0 3 * * *"` runs at 03:00 UTC, whatever the server's time zone is.

Weekday names (`MON`…`SUN`) only work in the day-of-week field and month names (`JAN`…`DEC`) only in the month field. An invalid expression is rejected by `oxmgr start`, `apply`, `import` and `validate`.

Examples:

```toml
cron_restart = "0 2 * * *"        # Daily at 2:00 AM (five fields)
cron_restart = "0 0 2 * * *"      # Daily at 2:00 AM
cron_restart = "0 0 */6 * * *"    # Every 6 hours (00:00, 06:00, 12:00, 18:00)
cron_restart = "0 * * * * *"      # Every hour
cron_restart = "0 30 9 * * 1-5"   # Weekdays at 9:30 AM
```

Behavior:

- daemon calculates the next restart time at startup and after each restart
- restarts happen automatically without manual intervention
- respects the same restart policies and crash limits as manual restarts
- useful for periodic refreshes, memory cleanup, or maintenance windows

## Dependencies and Start Ordering

You can combine `depends_on` and `start_order`:

- `depends_on` enforces dependency direction
- `start_order` is tie-break ordering among ready apps

Example:

```toml
depends_on = ["db", "redis"]
start_order = 20
```

## Instances

```toml
instances = 3
instance_var = "INSTANCE_ID"
```

Oxmgr expands one app into multiple managed processes:

- `api-0`, `api-1`, `api-2`
- env variable `INSTANCE_ID` set to `0/1/2`

## Node.js Cluster Mode

```toml
cluster_mode = true
cluster_instances = 4
```

Behavior:

- cluster mode applies Node.js cluster fan-out in a single managed process entry
- `cluster_instances` is optional; when omitted, Oxmgr uses all CPUs
- if `cluster_mode` is `false`, `cluster_instances` is ignored

Current command requirement:

- use Node command shape `node <script> [args...]`
- Node runtime flags before script path are not supported in cluster mode

## Conversion and Migration

Convert existing ecosystem config:

```bash
oxmgr convert ecosystem.config.js --out oxfile.toml --env prod
```

Then use:

```bash
oxmgr apply ./oxfile.toml --env prod
```

## Deploy Environments (Optional)

You can define deployment environments directly in `oxfile.toml`:

```toml
[deploy.production]
user = "ubuntu"
host = ["192.168.0.13", "192.168.0.14"]
repo = "git@github.com:Username/repository.git"
ref = "origin/main"
path = "/var/www/my-repository"
pre_setup = "echo setup-start"
post_setup = "echo setup-done"
pre_deploy_local = "echo local-prepare"
pre_deploy = "npm ci"
post_deploy = "oxmgr apply ./oxfile.toml --env production"
```

Then deploy with:

```bash
oxmgr deploy ./oxfile.toml production setup
oxmgr deploy ./oxfile.toml production
```

## Real Examples

See ready-to-use files in [`docs/examples`](/Users/vladimirurik/Documents/dev/rust/oxmgr/docs/examples):

- [`oxfile.minimal.toml`](/Users/vladimirurik/Documents/dev/rust/oxmgr/docs/examples/oxfile.minimal.toml)
- [`oxfile.web-stack.toml`](/Users/vladimirurik/Documents/dev/rust/oxmgr/docs/examples/oxfile.web-stack.toml)
- [`oxfile.profiles.toml`](/Users/vladimirurik/Documents/dev/rust/oxmgr/docs/examples/oxfile.profiles.toml)
- [`oxfile.monorepo.toml`](/Users/vladimirurik/Documents/dev/rust/oxmgr/docs/examples/oxfile.monorepo.toml)
- [`oxfile.apply-idempotent.toml`](/Users/vladimirurik/Documents/dev/rust/oxmgr/docs/examples/oxfile.apply-idempotent.toml)

## Scheduled Jobs

A command that should run on a schedule and exit, such as a backup, a report or a cleanup, is a scheduled job, not a service:

```toml
[[apps]]
name = "nightly-backup"
command = "./scripts/backup.sh"
cwd = "/srv/app"
schedule = "0 3 * * *"    # every day at 03:00 UTC
```

The same from the CLI:

```bash
oxmgr start "./scripts/backup.sh" --name nightly-backup --schedule "0 3 * * *"
```

Behavior:

- cron times are in UTC
- the job is registered with status `scheduled` and is not started until its first occurrence
- at each occurrence it is started and runs to completion; it is never auto-restarted, whatever `restart_policy` says
- a failed run (non-zero exit or a signal) is recorded and reported (see [Notifications](./NOTIFICATIONS.md)); the next occurrence runs as usual
- if a run is still going when the next occurrence comes due, that occurrence is skipped
- the last 20 runs are kept with start time, duration, exit code, signal and trigger (`schedule` or `manual`); `oxmgr status <job>` shows the next run and the last run, the web dashboard shows a chart of them
- `oxmgr restart <job>` runs it now, `oxmgr stop <job>` pauses the schedule until the next `restart`
- a job cannot also set `cron_restart`, `watch` or `cluster_mode`
