//! Per-process history of lifecycle events (starts, crashes, restarts, health
//! changes, job runs) for the web dashboard.
//!
//! Events come from the event bus, are kept in memory (newest
//! [`PER_PROCESS`] per process) and appended to `history.jsonl` under
//! `OXMGR_HOME`, so the history survives daemon restarts. The file is
//! rewritten from memory when it grows past [`MAX_FILE_BYTES`].

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::sync::{broadcast, RwLock};
use tracing::warn;

use crate::events::BusEvent;

pub const HISTORY_FILE: &str = "history.jsonl";
const PER_PROCESS: usize = 200;
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Shared, cheaply clonable history store.
#[derive(Clone, Default)]
pub struct HistoryStore {
    inner: Arc<RwLock<HashMap<String, VecDeque<Arc<BusEvent>>>>>,
}

/// Whether an event belongs in the history (log lines and shutdown do not).
fn is_recorded(event: &BusEvent) -> bool {
    !matches!(
        event,
        BusEvent::LogOut { .. } | BusEvent::LogErr { .. } | BusEvent::DaemonShutdown { .. }
    )
}

fn event_at(event: &BusEvent) -> u64 {
    serde_json::to_value(event)
        .ok()
        .and_then(|value| value.get("at").and_then(|at| at.as_u64()))
        .unwrap_or(0)
}

impl HistoryStore {
    async fn push(&self, event: Arc<BusEvent>) {
        let Some(name) = event.process_name().map(str::to_string) else {
            return;
        };
        let mut map = self.inner.write().await;
        let list = map.entry(name).or_default();
        list.push_back(event);
        while list.len() > PER_PROCESS {
            list.pop_front();
        }
    }

    /// Events of one process, newest first.
    pub async fn for_process(&self, name: &str, limit: usize) -> Vec<Arc<BusEvent>> {
        let map = self.inner.read().await;
        map.get(name)
            .map(|list| list.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    /// Events of all processes, newest first.
    pub async fn recent(&self, limit: usize) -> Vec<Arc<BusEvent>> {
        let map = self.inner.read().await;
        let mut all: Vec<Arc<BusEvent>> = map.values().flatten().cloned().collect();
        all.sort_by_key(|event| std::cmp::Reverse(event_at(event)));
        all.truncate(limit);
        all
    }

    async fn load(&self, path: &Path) {
        let Ok(text) = tokio::fs::read_to_string(path).await else {
            return;
        };
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            match serde_json::from_str::<BusEvent>(line) {
                Ok(event) => self.push(Arc::new(event)).await,
                Err(err) => warn!("skipping unreadable history line: {err}"),
            }
        }
    }

    async fn rewrite(&self, path: &Path) -> std::io::Result<()> {
        let mut events: Vec<Arc<BusEvent>> = {
            let map = self.inner.read().await;
            map.values().flatten().cloned().collect()
        };
        events.sort_by_key(|event| event_at(event));
        let mut text = String::new();
        for event in events {
            if let Ok(line) = serde_json::to_string(&*event) {
                text.push_str(&line);
                text.push('\n');
            }
        }
        let tmp = path.with_extension("jsonl.tmp");
        tokio::fs::write(&tmp, text).await?;
        tokio::fs::rename(&tmp, path).await
    }
}

pub fn history_path(base_dir: &Path) -> PathBuf {
    base_dir.join(HISTORY_FILE)
}

/// Daemon task: loads the saved history, then records bus events.
pub async fn run(store: HistoryStore, path: PathBuf, mut rx: broadcast::Receiver<Arc<BusEvent>>) {
    store.load(&path).await;
    if let Err(err) = store.rewrite(&path).await {
        warn!("cannot write process history {}: {err}", path.display());
    }

    loop {
        let event = match rx.recv().await {
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(missed)) => {
                warn!("process history skipped {missed} events (event bus overflow)");
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => return,
        };
        if !is_recorded(&event) {
            continue;
        }
        store.push(event.clone()).await;

        let path_for_write = path.clone();
        let appended = tokio::task::spawn_blocking(move || -> std::io::Result<u64> {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path_for_write)?;
            let line = serde_json::to_string(&*event).unwrap_or_default();
            writeln!(file, "{line}")?;
            Ok(file.metadata()?.len())
        })
        .await;
        match appended {
            Ok(Ok(size)) if size > MAX_FILE_BYTES => {
                if let Err(err) = store.rewrite(&path).await {
                    warn!("cannot compact process history: {err}");
                }
            }
            Ok(Err(err)) => warn!("cannot append to process history: {err}"),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EventProcessInfo;

    fn info(name: &str) -> EventProcessInfo {
        EventProcessInfo {
            id: 1,
            name: name.into(),
            namespace: None,
            pid: None,
            command: "node app.js".into(),
            cwd: None,
        }
    }

    #[tokio::test]
    async fn keeps_newest_events_per_process_and_skips_logs() {
        let store = HistoryStore::default();
        for _ in 0..(PER_PROCESS + 5) {
            store
                .push(Arc::new(BusEvent::process_started(info("api"))))
                .await;
        }
        store
            .push(Arc::new(BusEvent::process_stopped(info("web"))))
            .await;
        assert_eq!(store.for_process("api", 1000).await.len(), PER_PROCESS);
        assert_eq!(store.recent(3).await.len(), 3);
        assert!(!is_recorded(&BusEvent::LogOut {
            at: 1,
            process: info("api"),
            data: crate::events::LogData { line: "x".into() },
        }));
    }

    #[tokio::test]
    async fn history_survives_a_reload_from_disk() {
        let dir = std::env::temp_dir().join(format!("oxmgr-history-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(HISTORY_FILE);
        let store = HistoryStore::default();
        store
            .push(Arc::new(BusEvent::process_started(info("api"))))
            .await;
        store.rewrite(&path).await.unwrap();

        let reloaded = HistoryStore::default();
        reloaded.load(&path).await;
        assert_eq!(reloaded.for_process("api", 10).await.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
