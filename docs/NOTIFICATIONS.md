# Notifications

oxmgr can tell you when something goes wrong: a process crashes, gives up restarting, starts failing its health check, or a scheduled job fails. Messages go to Slack, Discord, Telegram, ntfy (push to your phone) or any HTTP endpoint.

## Setup

Create `notify.toml` in the oxmgr home directory (`$OXMGR_HOME`, by default `~/.local/share/oxmgr` on Linux, `~/Library/Application Support/oxmgr` on macOS, `%LOCALAPPDATA%\oxmgr` on Windows):

```toml
# Optional: how this machine is named in messages.
# Defaults to OXMGR_DASHBOARD_LABEL, then the host name.
host = "prod-eu-1"

# Optional: a link added to every message.
dashboard_url = "https://oxmgr.example.com"

# Optional: seconds between two messages about the same process and event (default 60).
cooldown_secs = 60

[[channel]]
name = "ops"
type = "slack"
url = "https://hooks.slack.com/services/T000/B000/XXXX"

[[channel]]
name = "dev"
type = "discord"
url = "https://discord.com/api/webhooks/000/XXXX"
events = ["crashed", "errored", "job_failed", "job_succeeded"]

[[channel]]
name = "on-call phone"
type = "ntfy"
url = "https://ntfy.sh/my-private-topic"
processes = ["api-*", "payments-*"]

[[channel]]
name = "telegram"
type = "telegram"
bot_token = "123456:ABC..."
chat_id = "-1001234567890"

[[channel]]
name = "audit"
type = "webhook"
url = "https://example.com/hooks/oxmgr"
headers = { "Authorization" = "Bearer my-secret" }
```

The daemon re-reads the file when it changes, so no restart is needed. Check the setup with:

```bash
oxmgr notify list
oxmgr notify test
oxmgr notify test --channel dev --event job_failed
```

Keep `notify.toml` readable only by you (`chmod 600`): it contains webhook URLs and tokens.

## Events

| `events` value  | Sent when                                                        | Default |
| --------------- | ---------------------------------------------------------------- | ------- |
| `crashed`       | a process exited unexpectedly and will not be restarted          | yes     |
| `errored`       | a process hit its crash-loop limit or failed to restart          | yes     |
| `unhealthy`     | a health check started failing (once, until it recovers)         | yes     |
| `job_failed`    | a run of a [scheduled job](./OXFILE.md#scheduled-jobs) failed    | yes     |
| `recovered`     | a failing health check passes again                              | no      |
| `restarting`    | oxmgr is about to restart a process after an exit                | no      |
| `job_succeeded` | a run of a scheduled job finished successfully                   | no      |

`processes` limits a channel to matching process names; `*` matches any text (`"api-*"`, `"*-worker"`).

## What a message contains

- the process name and what happened, the machine name and the command
- exit code, signal, uptime, restart count, namespace (or duration, trigger and next run for jobs)
- the last lines the process wrote to stderr (stack traces, panics, tracebacks)
- a link to the dashboard when `dashboard_url` is set

Slack and Discord messages carry a colour bar: red for crashes and failures, amber for warnings, green for recoveries. ntfy messages set a title, priority 5 for failures and tags, so phones can alert loudly for crashes only.

## Webhook payload

`type = "webhook"` posts JSON:

```json
{
  "source": "oxmgr",
  "version": "0.7.0",
  "event": "crashed",
  "title": "api-gateway crashed",
  "host": "prod-eu-1",
  "at": 1796061885,
  "process": { "id": 7, "name": "api-gateway", "namespace": "prod", "command": "node dist/server.js", "cwd": "/srv/api" },
  "facts": { "Exit code": "1", "Uptime": "3h 12m", "Restarts": "2", "Namespace": "prod" },
  "stderr_tail": ["Error: connect ECONNREFUSED 10.0.0.12:5432"],
  "dashboard_url": "https://oxmgr.example.com"
}
```

Failed deliveries are logged by the daemon (`notification to <channel> failed: ...`) and not retried.

## In the web dashboard

The [web dashboard](./UI.md#web-dashboard) has its own alerts: the bell in the top bar counts unread crashes, failed jobs and failing health checks and can raise browser desktop notifications. Each process's History tab shows the full timeline.
