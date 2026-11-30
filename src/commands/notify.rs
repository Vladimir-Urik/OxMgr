use anyhow::{Context, Result};

use crate::cli::NotifyCommand;
use crate::config::AppConfig;
use crate::notify::{self, Kind, Notification};
use crate::ui;

const EXAMPLE: &str = r#"# Send crashes and failed jobs to Slack:
[[channel]]
name = "ops"
type = "slack"          # slack | discord | telegram | ntfy | webhook
url = "https://hooks.slack.com/services/..."
# events = ["crashed", "errored", "unhealthy", "job_failed"]
# processes = ["api-*"]
"#;

pub(crate) fn run(config: &AppConfig, command: NotifyCommand) -> Result<()> {
    let path = notify::config_path(&config.base_dir);
    let loaded = notify::load(&path)?;

    match command {
        NotifyCommand::List => {
            let Some(settings) = loaded.filter(|c| !c.channels.is_empty()) else {
                println!(
                    "No notification channels. Create {} like this:\n",
                    path.display()
                );
                println!("{EXAMPLE}");
                return Ok(());
            };
            println!("{} ({})", ui::table_border("Channels"), path.display());
            for channel in &settings.channels {
                let events = channel
                    .events
                    .clone()
                    .map(|e| e.join(", "))
                    .unwrap_or_else(|| "crashed, errored, unhealthy, job_failed".into());
                let processes = channel
                    .processes
                    .clone()
                    .map(|p| p.join(", "))
                    .unwrap_or_else(|| "all".into());
                println!(
                    "  {:<14} {:<9} {}\n  {:<14} events: {events}\n  {:<14} processes: {processes}",
                    channel.name,
                    format!("{:?}", channel.kind).to_lowercase(),
                    channel.target_label(),
                    "",
                    ""
                );
            }
            println!(
                "\nMessages name this machine {:?}.",
                notify::host_label(&settings)
            );
            Ok(())
        }
        NotifyCommand::Test { channel, event } => {
            let settings = loaded.with_context(|| {
                format!(
                    "no notification channels configured; create {}",
                    path.display()
                )
            })?;
            let kind = Kind::ALL
                .into_iter()
                .find(|k| k.key() == event)
                .with_context(|| {
                    let known: Vec<_> = Kind::ALL.iter().map(|k| k.key()).collect();
                    format!("unknown event {event:?} (known: {})", known.join(", "))
                })?;
            let note = Notification::sample(kind);
            let targets: Vec<_> = settings
                .channels
                .iter()
                .filter(|c| channel.as_deref().is_none_or(|name| c.name == name))
                .collect();
            if targets.is_empty() {
                anyhow::bail!("no channel named {:?}", channel.unwrap_or_default());
            }
            let mut failed = 0;
            for target in targets {
                match notify::deliver(&settings, target, &note) {
                    Ok(()) => println!("sent test \"{}\" to {}", note.title(), target.name),
                    Err(err) => {
                        failed += 1;
                        eprintln!("failed to send to {}: {err:#}", target.name);
                    }
                }
            }
            if failed > 0 {
                anyhow::bail!("{failed} channel(s) failed");
            }
            Ok(())
        }
    }
}
