# CLI Reference

This page documents Oxmgr CLI commands and options.

## Most Used Commands

Runtime and monitoring:

- `oxmgr runtime <config>`
- `oxmgr list` (aliases: `oxmgr ls`, `oxmgr ps`)
- `oxmgr status <name|id>`
- `oxmgr logs <name|id>` / `oxmgr logs all` (alias: `oxmgr log`)
- `oxmgr ui`

Lifecycle operations:

- `oxmgr start "<command>" --name <name>`
- `oxmgr stop <name|id|config>` / `oxmgr stop all`
- `oxmgr restart <name|id|config>` / `oxmgr restart all` (alias: `oxmgr rs`)
- `oxmgr reload <name|id>`
- `oxmgr pull [name|id]`
- `oxmgr delete <name|id|config>` (alias: `oxmgr rm`) / `oxmgr delete all`

Configuration workflow:

- `oxmgr validate <config>`
- `oxmgr apply <config>...`
- `oxmgr import <source>`
- `oxmgr export <name|id>`

## Start

`oxmgr start "<command>"`

Common options:

- `--name <name>`
- `--restart <always|on-failure|never>` (default: `on-failure`)
- `--max-restarts <n>` (default: `10`)
- `--crash-restart-limit <n>` (default: `3`, `0` disables the 5-minute crash-loop cutoff)
- `--cwd <path>`
- `--env KEY=VALUE` (repeatable)
- `--watch` (watch working directory and restart on file changes)
- `--watch-path <path>` (repeatable; watch explicit paths instead of only `cwd`)
- `--ignore-watch <regex>` (repeatable; ignore matching paths during watch scans)
- `--watch-delay <seconds>` (restart debounce for file-watch changes)
- `--health-cmd <command>`
- `--health-interval <seconds>` (default: `30`)
- `--health-timeout <seconds>` (default: `5`)
- `--health-max-failures <n>` (default: `3`)
- `--wait-ready` (gate start/reload on health check readiness)
- `--ready-timeout <seconds>` (default: `30`; requires `--wait-ready`)
- `--kill-signal <signal>`
- `--stop-timeout <seconds>` (default: `5`)
- `--restart-delay <seconds>` (default: `0`)
- `--start-delay <seconds>` (default: `0`)
- `--cluster` (Node.js cluster mode)
- `--cluster-instances <n>` (optional worker count; default: all CPUs)
- `--namespace <name>`
- `--max-memory-mb <n>`
- `--max-cpu-percent <n>`
- `--cgroup-enforce`
- `--deny-gpu`
- `--pre-reload-cmd <command>`
- `--reuse-port` (best-effort hint for SO_REUSEPORT on macOS/Linux)
- `--log-date-format <format>` (e.g., `"%Y-%m-%d %H:%M:%S"` to prefix each log line with a timestamp)
- `--cron-restart <expression>` (cron expression for scheduled restarts of a running service, five fields or six with seconds; e.g., `"0 2 * * *"` for daily at 2 AM)
- `--schedule <expression>` (cron times are in UTC; turns the command into a scheduled job that starts at each occurrence and runs to completion; e.g., `"0 3 * * *"`; see [Scheduled Jobs](./OXFILE.md#scheduled-jobs))

Cluster mode notes:

- Cluster mode currently supports command shape `node <script> [args...]`.
- Node runtime flags before script path are not supported in cluster mode.
- `--cluster-instances` requires `--cluster`.
- `--crash-restart-limit` counts only daemon-triggered auto restarts after unexpected exits.
- Manual `start`, `restart`, and `reload` reset the crash-loop counter.
- `--restart-delay 0` keeps unexpected-exit restarts immediate; no extra hidden delay is added.
- `--watch-path`, `--ignore-watch`, and `--watch-delay` require `--watch`.
- `--wait-ready` requires `--health-cmd`.

## Runtime (Foreground / Container Mode)

- `oxmgr runtime <config> [--env <profile>] [--only a,b]`

Behavior:

- runs without daemonization and stays in foreground
- forwards child logs to stdout/stderr
- handles `SIGTERM` / `SIGINT` and gracefully stops children
- applies restart policy in foreground mode

Supported config files:

- `oxfile.toml`
- PM2 ecosystem files: `ecosystem.config.{js,cjs,mjs,json}`

## Lifecycle

- `oxmgr stop <name|id|config>`
- `oxmgr stop all` — stops every managed process at once
- `oxmgr restart <name|id|config>` / `oxmgr restart all` (alias: `oxmgr rs`)
- `oxmgr reload <name|id>`
- `oxmgr pull [name|id]`
- `oxmgr delete <name|id|config>` (alias: `oxmgr rm`)
- `oxmgr delete all` / `oxmgr rm all` — terminates and removes every managed process

When `config` points to an `oxfile.toml` or PM2 ecosystem file, Oxmgr resolves all named apps in that file and applies the lifecycle action to each expanded process name.

`pull` updates from configured git repository and reloads/restarts the service only when commit changed.

Details and metrics/webhook flow: [Pull, Webhook, and Metrics Guide](./PULL_WEBHOOK.md).

## Inspect

- `oxmgr list [--json]` (aliases: `oxmgr ls`, `oxmgr ps`)
- `oxmgr status <name|id>`
- `oxmgr logs <name|id> [-f] [--lines <n>]` (alias: `oxmgr log`)
- `oxmgr logs all [-f] [--lines <n>]` — prints recent logs for every managed process at once; with `-f` (`--follow`), concurrently streams live logs across all processes prefixed with `[<name>]` (unified logs) or `[<name>:stdout]` / `[<name>:stderr]` (split logs); running `oxmgr logs` without a target prints usage help
- `oxmgr ui [--interval-ms <n>]`
- `oxmgr ui tui`: explicitly open terminal UI
- `oxmgr ui web [--no-open]`: open the daemon's web dashboard in the browser


`list` includes runtime columns such as status, mode, uptime, CPU, RAM, and health. Use `--json` to emit as a JSON array of objects.

### Terminal UI (`oxmgr ui` / `oxmgr ui tui`)

`ui` supports keyboard and mouse controls:

- `Esc` opens/closes menu
- arrows or `j/k` move selection
- `n` create process
- `s` stop selected
- `r` restart selected
- `l` reload selected
- `p` pull selected
- `t` preview latest log line
- `g` / `Space` refresh now
- `?` help overlay
- click row to select
- mouse wheel scrolls selection
- `q` quits

### Web Dashboard (`oxmgr ui web`)

Checks that the daemon serves the dashboard, prints its URL and opens it in the
default browser. The dashboard is off unless the daemon runs with `OXMGR_DASHBOARD=1`.

```bash
oxmgr ui web            # open in the browser
oxmgr ui web --no-open  # only print the URL
```

Full UI behavior and panel layout: [UI Guide](./UI.md).
Foreground runtime details: [Runtime Mode (pm2-runtime style)](./RUNTIME.md).

## Notifications

```bash
oxmgr notify list                                  # channels from <OXMGR_HOME>/notify.toml
oxmgr notify test                                  # send a sample crash to every channel
oxmgr notify test --channel ops --event job_failed # one channel, another sample
```

Channels (Slack, Discord, Telegram, ntfy, webhooks) are configured in `notify.toml`; see the [Notifications Guide](./NOTIFICATIONS.md).

## Config Commands

- `oxmgr import <source> [--env <profile>] [--only a,b] [--sha256 <hex>]`
- `oxmgr export <name|id> [--out <file>]`
- `oxmgr apply <config>... [--env <profile>] [--only a,b] [--prune]`
- `oxmgr convert <ecosystem.json> --out <oxfile.toml> [--env <profile>]`
- `oxmgr validate <config>... [--env <profile>] [--only a,b]`

When multiple config files are passed to `apply` or `validate`, Oxmgr resolves each file independently and then combines the resulting app specs in argument order. Duplicate expanded process names still fail validation/apply.

Import source notes:

- Local `ecosystem.config.{js,cjs,mjs,json}` and `oxfile.toml` are supported.
- Local `.oxpkg` bundles are supported.
- Remote source must be `https://...` and currently supports `.oxpkg` bundles only.
- `--sha256` enables checksum pinning for remote imports.
- Remote URL import requires `curl` in `PATH`.

Bundle details: [Service Bundles](./BUNDLES.md).

## Deploy Commands

PM2-style invocation:

- `oxmgr deploy <config_file> <environment> <command>`

Alternative:

- `oxmgr deploy <environment> <command>`
- `oxmgr deploy --config <file> <environment> <command>`

Commands:

- `setup`
- `update`
- `revert [n]`
- `current|curr`
- `previous|prev`
- `list`
- `exec|run "<cmd>"`
- `<ref>` (deploy explicit git ref/tag/branch)

Flags:

- `--force` (for `update` / `<ref>`)

Full deployment configuration details: [Deployment Guide](./DEPLOY.md).

## Service and Daemon

- `oxmgr doctor`
- `oxmgr startup [--system <auto|systemd|launchd|task-scheduler>]`
- `oxmgr service <install|uninstall|status> [--system <...>]`
- `oxmgr daemon run`
- `oxmgr daemon stop`

`doctor` checks filesystem layout, state-file readability, daemon IPC reachability, webhook API metrics, service-manager integration, cgroup prerequisites, git pull/webhook setup, and log-rotation policy.

Daemon HTTP API:

- `POST /pull/<name|id>`
- `GET /metrics`
- Header: `X-Oxmgr-Secret: <secret>` (or `Authorization: Bearer <secret>`)
- Daemon bind address: `OXMGR_API_ADDR` (default high localhost port)
- Metrics response format: Prometheus text exposition
Dashboard authentication and API endpoints: [Web Dashboard section of UI.md](./UI.md#web-dashboard).
