# Architecture Overview

This document explains how Oxmgr is structured internally and how the main runtime pieces work
together.

## Design Goals

Oxmgr is a lightweight, cross-platform process manager with a clear separation between:

- CLI input and command dispatch
- long-lived daemon state
- process lifecycle orchestration
- persistence, logging, events and import/export formats

The implementation favours simple local primitives (an authenticated localhost TCP channel, a Unix
socket, JSON and TOML files) and explicit state transitions over a deeply layered service
architecture.

```mermaid
flowchart LR
    CLI["oxmgr CLI / TUI"] -- "authenticated IPC" --> IPC
    SDK["Rust SDK (oxmgr-sdk)"] -- "authenticated IPC" --> IPC
    SDK -- "events.sock" --> Socket
    Browser["Web dashboard"] -- "HTTP + WebSocket" --> HTTP
    Scraper["Prometheus, Git webhooks"] -- "HTTP" --> HTTP
    subgraph Daemon["oxmgr daemon (src/daemon.rs)"]
        IPC["IPC listener"] --> PM["ProcessManager"]
        HTTP["HTTP API + dashboard"] --> PM
        PM --> Bus["Event bus"]
        Bus --> Socket["Event socket"]
        Bus --> History["history.jsonl"]
        Bus --> Notify["Notifications"]
        Bus --> HTTP
    end
    PM --> Children["Managed processes"]
    PM --> State[("state.json, logs/")]
```

## High-Level Flow

1. The `oxmgr` binary starts in `src/main.rs`.
2. CLI arguments are parsed in `src/cli.rs`.
3. `src/config.rs` resolves runtime paths, daemon addresses and the log rotation policy.
4. Most commands are dispatched through `src/commands/mod.rs`.
5. If the command needs the daemon, `src/daemon.rs` ensures that it is running and the command
   talks to it through the authenticated protocol in `src/ipc.rs`.
6. The daemon owns a single `ProcessManager` instance from `src/process_manager.rs` and serialises
   every mutation through one manager command channel.
7. `ProcessManager` persists state through `src/storage.rs`, writes logs through
   `src/logging.rs`, manages child processes described by the types in `src/process.rs`, and
   publishes what happens on the event bus (`src/events.rs`).

## Core Modules

### `src/cli.rs`

Defines the user-facing command-line interface. This module is intentionally thin: it maps parsed
flags into helper types such as `HealthCheck` and `ResourceLimits`, then leaves execution to the
command layer.

### `src/commands/`

One implementation module per top-level command. These modules translate CLI intent into daemon
requests or local-only operations such as validation, conversion, deployment and service
installation. The terminal UI lives in `src/commands/ui/`.

### `src/daemon.rs` and `src/daemon/`

Runs the foreground daemon event loop. The daemon listens on:

| Listener | Address | Purpose |
| --- | --- | --- |
| IPC | TCP `OXMGR_DAEMON_ADDR` (`127.0.0.1:<port derived from the user id>`) | Authenticated requests from the CLI and the Rust SDK |
| HTTP API | TCP `OXMGR_API_ADDR` | Prometheus `/metrics`, authenticated `/pull/<name>` webhooks and, with `OXMGR_DASHBOARD=1`, the web dashboard (`src/daemon/dashboard.rs`, `src/daemon/http.rs`) |
| Event socket | Unix socket `<OXMGR_HOME>/events.sock` (mode `0600`, Unix only) | Live event stream for `oxmgr events` and the Rust SDK |

At most 64 IPC clients can be in the handshake phase at once, and the handshake and request must
arrive within 10 seconds. Read-only requests (`ping`, `list`, `status`, `logs`) are answered from a
snapshot without taking the manager lock.

### `src/ipc.rs`

The CLI and the daemon exchange newline-delimited JSON over TCP, but the port is reachable by
every local user, so both sides first prove knowledge of the per-installation key in
`<OXMGR_HOME>/daemon.key` (32 random bytes, hex encoded, mode `0600`):

1. client → `{"oxmgr_ipc":1,"nonce":<client nonce>}`
2. daemon → `{"oxmgr_ipc":1,"nonce":<server nonce>,"proof":HMAC(key, "server-hello", nonces)}`
3. client → `{"body":<request JSON>,"proof":HMAC(key, "request", nonces, body)}`
4. daemon → `{"body":<response JSON>,"proof":HMAC(key, "response", nonces, body)}`

The client sends its request only after the daemon proved the key, so a process squatting the port
learns nothing; the daemon runs a request only after the client proved the key, so other local
users cannot control it. Every HMAC-SHA256 input is length-prefixed, proofs are compared in constant
time, and frames are size-capped (hello 1 KiB, request 1 MiB, response 64 MiB). A key file that
other users can access is refused. `send_legacy_shutdown` speaks the pre-0.7 protocol only to stop a
leftover daemon after an upgrade.

### `src/process_manager.rs` and `src/process_manager/`

The operational core of Oxmgr. It is responsible for:

- starting and stopping processes, including scheduled jobs (`scheduled.rs`, `job.rs`)
- tracking desired state versus observed runtime state
- handling reloads, delayed restarts, exponential backoff and crash-loop protection (`restart.rs`)
- running health checks (`health.rs`)
- collecting CPU and memory metrics (`runtime.rs`)
- file watching (`watch.rs`) and Git pulls (`git.rs`)
- applying optional resource controls
- persisting state after mutations

If you need to understand runtime behaviour, this is the first place to read.

### `src/process.rs`

Defines the shared domain model:

- requested process configuration (`StartProcessSpec`)
- persisted/runtime process record (`ManagedProcess`), including scheduled job runs (`JobRun`)
- restart, status, health and desired-state enums

These types are shared by the CLI, daemon, storage layer, importers and the IPC protocol, and they
are the wire contract of the Rust SDK.

### `src/events.rs`, `src/history.rs`, `src/notify.rs`

`ProcessManager` publishes every lifecycle change, log line, health result and job run as a
`BusEvent` on a broadcast channel. Consumers:

- the event socket, which forwards events matching each client's filter
  (`{"subscribe":["process:*"],"process":"api"}`) as NDJSON; `at` is in Unix seconds
- `src/history.rs`, which keeps up to 200 lifecycle events per process in
  `<OXMGR_HOME>/history.jsonl` for the dashboard's History tab and `GET /api/history`
- `src/notify.rs`, which sends crashes, give-ups, failing health checks and failed jobs to Slack,
  Discord, Telegram, ntfy and webhooks according to `<OXMGR_HOME>/notify.toml`
- the dashboard WebSocket

### `src/storage.rs`

Persists daemon state to `state.json` under the Oxmgr home directory. Writes go to a temporary file
that replaces the original, so state updates are resilient to partial writes.

### `src/logging.rs`

Calculates per-process stdout/stderr log paths, rotates oversized logs, cleans up expired rotations
and reads recent log tails for status views and CLI commands.

## Configuration Inputs

Oxmgr accepts several ways to define managed services:

- direct CLI input through `oxmgr start`
- native `oxfile.toml` files parsed by `src/oxfile.rs` (schema in `schemas/oxfile.schema.json`)
- PM2-compatible `ecosystem.config.{js,cjs,mjs,json}` files parsed by `src/ecosystem.rs`
- portable `.oxpkg` bundles handled by `src/bundle.rs`

Import layers normalise external formats into a common process-spec representation before the
daemon starts or updates services. This keeps the runtime logic independent of the source format.

## Process Lifecycle

1. A `StartProcessSpec` is created from CLI or SDK input or imported configuration.
2. `ProcessManager` validates and normalises the process name and command line.
3. Log files are prepared and the child process is spawned in its own process group (Unix) or Job
   Object (Windows), with stdout and stderr piped.
4. One forwarder task per pipe appends each line to the log file, keeps the last 30 stderr lines in
   a ring buffer and publishes `log:out` / `log:err` events.
5. Runtime metadata is stored in `ManagedProcess` and written to disk.
6. The daemon periodically:
   - refreshes metrics
   - evaluates file-watch fingerprints
   - runs health checks
   - executes scheduled restarts and scheduled job runs
7. When a child exits, its watcher task waits up to one second for both pipe forwarders to reach
   EOF, then sends the exit event to `ProcessManager`. The wait guarantees that the stderr tail
   attached to `process:crashed`, `job:finished` and `last_error` contains the final lines the
   process wrote (typically the stack trace), and that every `log:*` event precedes the exit event.
   It is bounded because a descendant that inherited the pipes can keep them open.
8. Restart policy, crash-loop limits and desired state determine whether Oxmgr restarts the
   process or marks it as stopped, crashed or errored, and the matching event is published.

## Persistence and Recovery

The daemon writes process state to disk so that a restart of Oxmgr does not lose service
definitions. On daemon startup, `recover_processes()`:

- clears stale runtime-only fields such as PIDs and transient metrics
- attempts to clean up stale processes that were left behind
- restarts services whose desired state is still `running`

Oxmgr treats persisted configuration as authoritative, while live operating-system process IDs are
always revalidated.

## Transport Safety

Before process data leaves the daemon (IPC responses, the dashboard API and WebSocket), Oxmgr
redacts sensitive values through `ManagedProcess::redacted_for_transport`:

- environment variables are removed
- stored pull-webhook secret hashes are replaced by `<redacted>`

The dashboard is off by default, answers only loopback `Host` headers without credentials, requires
`OXMGR_DASHBOARD_USER` / `OXMGR_DASHBOARD_PASS` on other addresses, compares credentials in constant
time, throttles failed sign-ins and protects actions and the WebSocket against CSRF and cross-site
hijacking.

## Platform-Specific Concerns

- Linux can optionally enforce resource limits through cgroup v2 in `src/cgroup.rs`.
- Windows assigns each managed process to a Job Object so no descendant outlives its root or the
  daemon, and has no event socket.
- macOS and Windows use the same high-level lifecycle code but skip Linux-specific cgroup
  enforcement.
- Service installation is delegated to platform-specific command implementations rather than being
  mixed into the daemon core.

## Where To Extend the Code

| Change | Start in |
| --- | --- |
| New CLI flag or subcommand | `src/cli.rs` and `src/commands/` |
| New runtime lifecycle behaviour | `src/process_manager.rs` and `src/process_manager/` |
| New persisted process field | `src/process.rs` and `src/storage.rs` |
| New configuration format capability | `src/oxfile.rs` or `src/ecosystem.rs` |
| Log handling | `src/logging.rs` and `forward_log_pipe` in `src/process_manager.rs` |
| New event kind | `src/events.rs`, then `src/history.rs` / `src/notify.rs` if it should be kept or alerted |
| Daemon protocol change | `src/ipc.rs` and the handler in `src/daemon.rs` |
| Dashboard API | `src/daemon/http.rs`, `src/daemon/dashboard.rs` and the app in `web/` |

The IPC requests and responses, `ManagedProcess`, `StartProcessSpec` and the event format are a
contract for the CLI, the dashboard and the Rust SDK ([`oxmgr-sdk`](https://crates.io/crates/oxmgr-sdk),
`Vladimir-Urik/oxmgr-sdk-rs`). A change there needs a CHANGELOG entry and a matching SDK update.

Keep source-level rustdoc and user-facing docs in sync when changing behaviour, flags or
configuration semantics.
