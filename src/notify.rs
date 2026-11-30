//! Crash and job notifications sent to chat tools and webhooks.
//!
//! Channels are configured in `notify.toml` under `OXMGR_HOME`. The daemon
//! listens on the event bus, turns lifecycle events into [`Notification`]s and
//! posts them to every channel whose filters match. The file is re-read when
//! it changes, so editing it needs no daemon restart.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::events::{BusEvent, EventProcessInfo};

pub const NOTIFY_FILE: &str = "notify.toml";
const DEFAULT_COOLDOWN_SECS: u64 = 60;
const SEND_TIMEOUT: Duration = Duration::from_secs(10);
const STDERR_LINES: usize = 12;

/// What happened, in the vocabulary used by `events = [...]` in `notify.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Crashed,
    Errored,
    Restarting,
    Unhealthy,
    Recovered,
    JobFailed,
    JobSucceeded,
}

impl Kind {
    pub const ALL: [Kind; 7] = [
        Kind::Crashed,
        Kind::Errored,
        Kind::Restarting,
        Kind::Unhealthy,
        Kind::Recovered,
        Kind::JobFailed,
        Kind::JobSucceeded,
    ];
    const DEFAULT: [Kind; 4] = [
        Kind::Crashed,
        Kind::Errored,
        Kind::Unhealthy,
        Kind::JobFailed,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Kind::Crashed => "crashed",
            Kind::Errored => "errored",
            Kind::Restarting => "restarting",
            Kind::Unhealthy => "unhealthy",
            Kind::Recovered => "recovered",
            Kind::JobFailed => "job_failed",
            Kind::JobSucceeded => "job_succeeded",
        }
    }

    fn parse(value: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|kind| kind.key() == value)
    }

    fn verb(self) -> &'static str {
        match self {
            Kind::Crashed => "crashed",
            Kind::Errored => "stopped restarting",
            Kind::Restarting => "is restarting",
            Kind::Unhealthy => "is unhealthy",
            Kind::Recovered => "is healthy again",
            Kind::JobFailed => "job failed",
            Kind::JobSucceeded => "job finished",
        }
    }

    /// Accent colour used by Slack and Discord.
    fn color(self) -> u32 {
        match self {
            Kind::Crashed | Kind::Errored | Kind::JobFailed => 0xE5484D,
            Kind::Restarting | Kind::Unhealthy => 0xF5A524,
            Kind::Recovered | Kind::JobSucceeded => 0x30A46C,
        }
    }

    /// ntfy priority, 1 (min) to 5 (max).
    fn priority(self) -> u8 {
        match self {
            Kind::Crashed | Kind::Errored | Kind::JobFailed => 5,
            Kind::Unhealthy => 4,
            Kind::Restarting => 3,
            Kind::Recovered | Kind::JobSucceeded => 2,
        }
    }

    fn ntfy_tag(self) -> &'static str {
        match self {
            Kind::Crashed | Kind::Errored | Kind::JobFailed => "rotating_light",
            Kind::Restarting | Kind::Unhealthy => "warning",
            Kind::Recovered | Kind::JobSucceeded => "white_check_mark",
        }
    }
}

/// One message, independent of where it is sent.
#[derive(Debug, Clone)]
pub struct Notification {
    pub kind: Kind,
    pub process: EventProcessInfo,
    pub at: u64,
    /// Label/value pairs shown as fields (exit code, uptime, ...).
    pub facts: Vec<(String, String)>,
    /// Last stderr lines, shown as a code block.
    pub detail: Vec<String>,
}

impl Notification {
    pub fn title(&self) -> String {
        format!("{} {}", self.process.name, self.kind.verb())
    }

    /// Builds a notification from a bus event, or `None` for events that are
    /// not worth a message. `unhealthy` tracks which processes are currently
    /// failing health checks so `recovered` only fires after a failure and
    /// repeated failures do not each count as new.
    fn from_event(event: &BusEvent, unhealthy: &mut HashMap<String, bool>) -> Option<Self> {
        let (kind, process, at, mut facts, detail) = match event {
            BusEvent::ProcessCrashed { at, process, data } => {
                let mut facts = exit_facts(data.exit_code, data.signal.as_deref());
                facts.push(("Uptime".into(), human_duration(data.uptime_secs)));
                facts.push(("Restarts".into(), data.restart_count.to_string()));
                (Kind::Crashed, process, *at, facts, data.stderr_tail.clone())
            }
            BusEvent::ProcessErrored { at, process, .. } => (
                Kind::Errored,
                process,
                *at,
                vec![("Action".into(), "manual restart required".into())],
                Vec::new(),
            ),
            BusEvent::ProcessRestarting { at, process, data } => {
                let mut facts = exit_facts(data.exit_code, data.signal.as_deref());
                facts.push((
                    "Restart".into(),
                    format!("#{} in {}s", data.restart_count, data.delay_secs),
                ));
                (Kind::Restarting, process, *at, facts, Vec::new())
            }
            BusEvent::HealthUnhealthy { at, process, data } => {
                if unhealthy.insert(process.name.clone(), true) == Some(true) {
                    return None;
                }
                (
                    Kind::Unhealthy,
                    process,
                    *at,
                    vec![("Failed checks".into(), data.failures.to_string())],
                    vec![data.error.clone()],
                )
            }
            BusEvent::HealthHealthy { at, process } => {
                if unhealthy.remove(&process.name) != Some(true) {
                    return None;
                }
                (Kind::Recovered, process, *at, Vec::new(), Vec::new())
            }
            BusEvent::JobFinished { at, process, data } => {
                let kind = if data.success {
                    Kind::JobSucceeded
                } else {
                    Kind::JobFailed
                };
                let mut facts = exit_facts(data.exit_code, data.signal.as_deref());
                facts.push(("Duration".into(), human_duration(data.duration_secs)));
                facts.push(("Trigger".into(), data.trigger.clone()));
                if let Some(next) = data.next_run_at {
                    facts.push(("Next run".into(), format_time(next)));
                }
                (kind, process, *at, facts, data.stderr_tail.clone())
            }
            _ => return None,
        };
        if let Some(namespace) = &process.namespace {
            facts.push(("Namespace".into(), namespace.clone()));
        }
        Some(Self {
            kind,
            process: process.clone(),
            at,
            facts,
            detail: tail(detail),
        })
    }

    /// A realistic crash used by `oxmgr notify test`.
    pub fn sample(kind: Kind) -> Self {
        let process = EventProcessInfo {
            id: 7,
            name: "api-gateway".into(),
            namespace: Some("prod".into()),
            pid: None,
            command: "node dist/server.js".into(),
            cwd: Some("/srv/api".into()),
        };
        let event = match kind {
            Kind::JobFailed | Kind::JobSucceeded => BusEvent::JobFinished {
                at: now_secs(),
                process: EventProcessInfo {
                    name: "nightly-backup".into(),
                    command: "./backup.sh".into(),
                    ..process
                },
                data: crate::events::JobRunData {
                    success: kind == Kind::JobSucceeded,
                    exit_code: Some(if kind == Kind::JobSucceeded { 0 } else { 2 }),
                    signal: None,
                    duration_secs: 94,
                    trigger: "schedule".into(),
                    next_run_at: Some(now_secs() + 86_400),
                    stderr_tail: vec![
                        "pg_dump: error: connection to server at \"db.internal\" failed".into(),
                        "backup aborted, nothing was uploaded".into(),
                    ],
                },
            },
            _ => BusEvent::process_crashed(
                process,
                Some(1),
                None,
                3 * 3600 + 12 * 60,
                2,
                vec![
                    "Error: connect ECONNREFUSED 10.0.0.12:5432".into(),
                    "    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1611:16)".into(),
                ],
            ),
        };
        let mut unhealthy = HashMap::new();
        let mut note = Self::from_event(&event, &mut unhealthy).expect("sample event maps");
        if !matches!(kind, Kind::JobFailed | Kind::JobSucceeded | Kind::Crashed) {
            note.kind = kind;
        }
        note
    }
}

fn exit_facts(exit_code: Option<i32>, signal: Option<&str>) -> Vec<(String, String)> {
    let mut facts = Vec::new();
    if let Some(code) = exit_code {
        facts.push(("Exit code".into(), code.to_string()));
    }
    if let Some(signal) = signal {
        facts.push(("Signal".into(), signal.to_string()));
    }
    facts
}

fn tail(lines: Vec<String>) -> Vec<String> {
    let skip = lines.len().saturating_sub(STDERR_LINES);
    lines
        .into_iter()
        .skip(skip)
        .map(|line| strip_ansi(&line))
        .collect()
}

/// Drops ANSI escape sequences (colours, cursor moves) from a log line.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if next.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn human_duration(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86_400,
        secs % 86_400 / 3600,
        secs % 3600 / 60,
        secs % 60,
    );
    match (d, h, m) {
        (d, h, _) if d > 0 => format!("{d}d {h}h"),
        (_, h, m) if h > 0 => format!("{h}h {m}m"),
        (_, _, m) if m > 0 => format!("{m}m {s}s"),
        _ => format!("{s}s"),
    }
}

fn format_time(epoch: u64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(epoch as i64, 0)
        .map(|at| {
            at.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyConfig {
    /// Name of this machine in messages. Defaults to `OXMGR_DASHBOARD_LABEL`,
    /// then the host name.
    pub host: Option<String>,
    /// Link added to every message, e.g. the web dashboard.
    pub dashboard_url: Option<String>,
    /// Minimum seconds between two messages about the same process and event.
    pub cooldown_secs: Option<u64>,
    #[serde(default, rename = "channel")]
    pub channels: Vec<ChannelConfig>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ChannelType {
    Slack,
    Discord,
    Telegram,
    Ntfy,
    Webhook,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ChannelType,
    /// Webhook URL (Slack, Discord, webhook) or topic URL (ntfy).
    pub url: Option<String>,
    /// Telegram bot token.
    pub bot_token: Option<String>,
    /// Telegram chat id.
    pub chat_id: Option<String>,
    /// Extra HTTP headers, e.g. an ntfy access token or webhook secret.
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Which events to send (defaults: crashed, errored, unhealthy, job_failed).
    pub events: Option<Vec<String>>,
    /// Only processes whose name matches one of these patterns (`*` wildcard).
    pub processes: Option<Vec<String>>,
}

impl ChannelConfig {
    fn wants(&self, note: &Notification) -> bool {
        let kind_ok = match &self.events {
            Some(events) => events.iter().any(|e| e == note.kind.key()),
            None => Kind::DEFAULT.contains(&note.kind),
        };
        let process_ok = match &self.processes {
            Some(patterns) => patterns.iter().any(|p| glob_match(p, &note.process.name)),
            None => true,
        };
        kind_ok && process_ok
    }

    fn check(&self) -> Result<()> {
        let needs_url = !matches!(self.kind, ChannelType::Telegram);
        if needs_url && self.url.as_deref().unwrap_or("").is_empty() {
            anyhow::bail!("channel {:?} needs url", self.name);
        }
        if self.kind == ChannelType::Telegram
            && (self.bot_token.is_none() || self.chat_id.is_none())
        {
            anyhow::bail!(
                "telegram channel {:?} needs bot_token and chat_id",
                self.name
            );
        }
        for event in self.events.iter().flatten() {
            if Kind::parse(event).is_none() {
                let known: Vec<_> = Kind::ALL.iter().map(|k| k.key()).collect();
                anyhow::bail!(
                    "channel {:?}: unknown event {event:?} (known: {})",
                    self.name,
                    known.join(", ")
                );
            }
        }
        Ok(())
    }

    /// Destination for listings, with secrets cut off.
    pub fn target_label(&self) -> String {
        match self.kind {
            ChannelType::Telegram => format!("chat {}", self.chat_id.as_deref().unwrap_or("?")),
            _ => {
                let url = self.url.as_deref().unwrap_or_default();
                match url::Url::parse(url) {
                    Ok(parsed) => format!(
                        "{}://{}/…",
                        parsed.scheme(),
                        parsed.host_str().unwrap_or_default()
                    ),
                    Err(_) => "(invalid url)".into(),
                }
            }
        }
    }
}

pub fn config_path(base_dir: &Path) -> PathBuf {
    base_dir.join(NOTIFY_FILE)
}

/// Loads `notify.toml`; `Ok(None)` when the file does not exist.
pub fn load(path: &Path) -> Result<Option<NotifyConfig>> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("failed to read {}", path.display())),
    };
    let config: NotifyConfig =
        toml::from_str(&text).with_context(|| format!("invalid {}", path.display()))?;
    for channel in &config.channels {
        channel.check()?;
    }
    Ok(Some(config))
}

fn glob_match(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((prefix, rest)) => {
            let Some(remaining) = name.strip_prefix(prefix) else {
                return false;
            };
            if rest.is_empty() {
                return true;
            }
            (0..=remaining.len())
                .filter(|i| remaining.is_char_boundary(*i))
                .any(|i| glob_match(rest, &remaining[i..]))
        }
    }
}

pub fn host_label(config: &NotifyConfig) -> String {
    if let Some(host) = config.host.as_deref().filter(|h| !h.is_empty()) {
        return host.to_string();
    }
    if let Ok(label) = std::env::var("OXMGR_DASHBOARD_LABEL") {
        if !label.trim().is_empty() {
            return label;
        }
    }
    #[cfg(unix)]
    if let Ok(name) = nix::unistd::gethostname() {
        if let Some(name) = name.to_str() {
            return name.to_string();
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "oxmgr".into())
}

// ---------------------------------------------------------------------------
// Rendering per channel
// ---------------------------------------------------------------------------

struct Outgoing {
    url: String,
    content_type: &'static str,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

fn render(
    channel: &ChannelConfig,
    note: &Notification,
    host: &str,
    link: Option<&str>,
) -> Outgoing {
    let headers: Vec<(String, String)> = channel
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let json_out = |url: String, value: Value| Outgoing {
        url,
        content_type: "application/json",
        body: serde_json::to_vec(&value).unwrap_or_default(),
        headers: headers.clone(),
    };
    let url = channel.url.clone().unwrap_or_default();
    match channel.kind {
        ChannelType::Slack => json_out(url, slack_payload(note, host, link)),
        ChannelType::Discord => json_out(url, discord_payload(note, host, link)),
        ChannelType::Webhook => json_out(url, webhook_payload(note, host, link)),
        ChannelType::Telegram => json_out(
            format!(
                "https://api.telegram.org/bot{}/sendMessage",
                channel.bot_token.as_deref().unwrap_or_default()
            ),
            json!({
                "chat_id": channel.chat_id,
                "text": telegram_text(note, host, link),
                "parse_mode": "HTML",
                "disable_web_page_preview": true,
            }),
        ),
        ChannelType::Ntfy => {
            let mut headers = headers.clone();
            headers.push(("Title".into(), format!("{} on {host}", note.title())));
            headers.push(("Priority".into(), note.kind.priority().to_string()));
            headers.push(("Tags".into(), note.kind.ntfy_tag().into()));
            if let Some(link) = link {
                headers.push(("Click".into(), link.into()));
            }
            Outgoing {
                url,
                content_type: "text/plain; charset=utf-8",
                body: plain_text(note).into_bytes(),
                headers,
            }
        }
    }
}

fn plain_text(note: &Notification) -> String {
    let mut out: Vec<String> = note
        .facts
        .iter()
        .map(|(label, value)| format!("{label}: {value}"))
        .collect();
    out.push(format!("Command: {}", note.process.command));
    if !note.detail.is_empty() {
        out.push(String::new());
        out.extend(note.detail.iter().cloned());
    }
    out.join("\n")
}

fn code_block(lines: &[String], fence: &str, limit: usize) -> String {
    let mut text = lines.join("\n");
    if text.len() > limit {
        let cut = (0..=limit)
            .rev()
            .find(|i| text.is_char_boundary(*i))
            .unwrap_or(0);
        text.truncate(cut);
        text.push('…');
    }
    format!("{fence}\n{}\n{fence}", text.replace(fence, "'''"))
}

fn slack_payload(note: &Notification, host: &str, link: Option<&str>) -> Value {
    let mut blocks = vec![json!({
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": format!("*{}* on `{}`\n`{}`", note.title(), host, note.process.command),
        }
    })];
    if !note.facts.is_empty() {
        blocks.push(json!({
            "type": "section",
            "fields": note.facts.iter().take(10).map(|(label, value)| json!({
                "type": "mrkdwn",
                "text": format!("*{label}*\n{value}"),
            })).collect::<Vec<_>>(),
        }));
    }
    if !note.detail.is_empty() {
        blocks.push(json!({
            "type": "section",
            "text": { "type": "mrkdwn", "text": code_block(&note.detail, "```", 2800) },
        }));
    }
    let mut context = vec![
        json!({ "type": "mrkdwn", "text": format!("oxmgr on {host}, <!date^{}^{{date_short_pretty}} {{time}}|{}>", note.at, format_time(note.at)) }),
    ];
    if let Some(link) = link {
        context.push(json!({ "type": "mrkdwn", "text": format!("<{link}|Open dashboard>") }));
    }
    blocks.push(json!({ "type": "context", "elements": context }));
    json!({
        "text": format!("{} on {host}", note.title()),
        "attachments": [{ "color": format!("#{:06X}", note.kind.color()), "blocks": blocks }],
    })
}

fn discord_payload(note: &Notification, host: &str, link: Option<&str>) -> Value {
    let mut description = format!("on **{host}**\n`{}`", note.process.command);
    if !note.detail.is_empty() {
        description.push_str("\n\n");
        description.push_str(&code_block(&note.detail, "```", 3500));
    }
    let timestamp = chrono::DateTime::<chrono::Utc>::from_timestamp(note.at as i64, 0)
        .map(|at| at.to_rfc3339())
        .unwrap_or_default();
    let mut embed = json!({
        "title": note.title(),
        "description": description,
        "color": note.kind.color(),
        "fields": note.facts.iter().take(25).map(|(name, value)| json!({
            "name": name, "value": value, "inline": true,
        })).collect::<Vec<_>>(),
        "footer": { "text": format!("oxmgr {}", env!("CARGO_PKG_VERSION")) },
        "timestamp": timestamp,
    });
    if let Some(link) = link {
        embed["url"] = json!(link);
    }
    json!({ "username": "oxmgr", "embeds": [embed] })
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn telegram_text(note: &Notification, host: &str, link: Option<&str>) -> String {
    let mut out = format!(
        "<b>{}</b> on <code>{}</code>\n<code>{}</code>\n",
        html_escape(&note.title()),
        html_escape(host),
        html_escape(&note.process.command)
    );
    for (label, value) in &note.facts {
        out.push_str(&format!(
            "\n{}: <b>{}</b>",
            html_escape(label),
            html_escape(value)
        ));
    }
    if !note.detail.is_empty() {
        out.push_str(&format!(
            "\n\n<pre>{}</pre>",
            html_escape(&note.detail.join("\n"))
        ));
    }
    if let Some(link) = link {
        out.push_str(&format!(
            "\n\n<a href=\"{}\">Open dashboard</a>",
            html_escape(link)
        ));
    }
    out
}

fn webhook_payload(note: &Notification, host: &str, link: Option<&str>) -> Value {
    json!({
        "source": "oxmgr",
        "version": env!("CARGO_PKG_VERSION"),
        "event": note.kind.key(),
        "title": note.title(),
        "host": host,
        "at": note.at,
        "process": note.process,
        "facts": note.facts.iter().cloned().collect::<HashMap<_, _>>(),
        "stderr_tail": note.detail,
        "dashboard_url": link,
    })
}

// ---------------------------------------------------------------------------
// Sending
// ---------------------------------------------------------------------------

fn send(out: Outgoing) -> Result<()> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(SEND_TIMEOUT))
        .http_status_as_error(false)
        .build()
        .into();
    let mut request = agent
        .post(&out.url)
        .header("Content-Type", out.content_type)
        .header("User-Agent", concat!("oxmgr/", env!("CARGO_PKG_VERSION")));
    for (name, value) in &out.headers {
        request = request.header(name.as_str(), value.as_str());
    }
    let mut response = request.send(&out.body[..]).context("request failed")?;
    let status = response.status();
    if !status.is_success() {
        let body = response.body_mut().read_to_string().unwrap_or_default();
        let body: String = body.chars().take(300).collect();
        anyhow::bail!("HTTP {status}: {body}");
    }
    Ok(())
}

/// Sends one notification to one channel (blocking).
pub fn deliver(config: &NotifyConfig, channel: &ChannelConfig, note: &Notification) -> Result<()> {
    let host = host_label(config);
    send(render(
        channel,
        note,
        &host,
        config.dashboard_url.as_deref(),
    ))
}

/// Daemon task: forwards matching bus events to the configured channels.
pub async fn run(base_dir: PathBuf, mut rx: broadcast::Receiver<Arc<BusEvent>>) {
    let path = config_path(&base_dir);
    let mut config: Option<NotifyConfig> = None;
    let mut loaded_mtime: Option<SystemTime> = None;
    let mut unhealthy = HashMap::new();
    let mut last_sent: HashMap<(String, String, Kind), u64> = HashMap::new();

    loop {
        let event = match rx.recv().await {
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                warn!("notifications skipped {missed} events (event bus overflow)");
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => return,
        };
        let Some(note) = Notification::from_event(&event, &mut unhealthy) else {
            continue;
        };

        let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        if mtime != loaded_mtime {
            loaded_mtime = mtime;
            config = match load(&path) {
                Ok(config) => {
                    if let Some(config) = &config {
                        info!(
                            "loaded {} notification channel(s) from {}",
                            config.channels.len(),
                            path.display()
                        );
                    }
                    config
                }
                Err(err) => {
                    warn!("notifications disabled: {err:#}");
                    None
                }
            };
        }
        let Some(config) = config.clone() else {
            continue;
        };

        let cooldown = config.cooldown_secs.unwrap_or(DEFAULT_COOLDOWN_SECS);
        for channel in config.channels.iter().filter(|c| c.wants(&note)) {
            let key = (channel.name.clone(), note.process.name.clone(), note.kind);
            if let Some(previous) = last_sent.get(&key) {
                if note.at.saturating_sub(*previous) < cooldown {
                    continue;
                }
            }
            last_sent.insert(key, note.at);

            let (config, channel, note) = (config.clone(), channel.clone(), note.clone());
            tokio::spawn(async move {
                let name = channel.name.clone();
                let result =
                    tokio::task::spawn_blocking(move || deliver(&config, &channel, &note)).await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => warn!("notification to {name} failed: {err:#}"),
                    Err(err) => warn!("notification to {name} failed: {err}"),
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_wildcards() {
        assert!(glob_match("api-*", "api-gateway"));
        assert!(glob_match("*-worker", "queue-worker"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("api-*", "web"));
        assert!(!glob_match("a*c", "abd"));
    }

    #[test]
    fn default_events_skip_noise() {
        let channel: ChannelConfig =
            toml::from_str("name = \"ops\"\ntype = \"slack\"\nurl = \"https://example.com\"")
                .unwrap();
        assert!(channel.wants(&Notification::sample(Kind::Crashed)));
        assert!(channel.wants(&Notification::sample(Kind::JobFailed)));
        assert!(!channel.wants(&Notification::sample(Kind::JobSucceeded)));
    }

    #[test]
    fn unhealthy_fires_once_until_recovered() {
        let process = Notification::sample(Kind::Crashed).process;
        let unhealthy_event = BusEvent::HealthUnhealthy {
            at: 1,
            process: process.clone(),
            data: crate::events::HealthData {
                error: "timeout".into(),
                failures: 1,
            },
        };
        let healthy_event = BusEvent::HealthHealthy { at: 2, process };
        let mut state = HashMap::new();
        assert!(Notification::from_event(&unhealthy_event, &mut state).is_some());
        assert!(Notification::from_event(&unhealthy_event, &mut state).is_none());
        let recovered = Notification::from_event(&healthy_event, &mut state).unwrap();
        assert_eq!(recovered.kind, Kind::Recovered);
        assert!(Notification::from_event(&healthy_event, &mut state).is_none());
    }

    #[test]
    fn config_rejects_unknown_events_and_missing_urls() {
        let dir = std::env::temp_dir().join(format!("oxmgr-notify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify.toml");
        std::fs::write(&path, "[[channel]]\nname = \"a\"\ntype = \"discord\"\n").unwrap();
        assert!(load(&path).unwrap_err().to_string().contains("needs url"));
        std::fs::write(
            &path,
            "[[channel]]\nname = \"a\"\ntype = \"discord\"\nurl = \"https://x\"\nevents = [\"boom\"]\n",
        )
        .unwrap();
        assert!(format!("{:#}", load(&path).unwrap_err()).contains("unknown event"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn slack_and_discord_payloads_carry_color_and_facts() {
        let note = Notification::sample(Kind::Crashed);
        let slack = slack_payload(&note, "staging-01", Some("http://dash"));
        assert_eq!(slack["attachments"][0]["color"], "#E5484D");
        assert!(slack["text"]
            .as_str()
            .unwrap()
            .contains("api-gateway crashed"));
        let discord = discord_payload(&note, "staging-01", None);
        assert_eq!(discord["embeds"][0]["color"], 0xE5484D);
        assert!(discord["embeds"][0]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["name"] == "Exit code"));
    }
}
