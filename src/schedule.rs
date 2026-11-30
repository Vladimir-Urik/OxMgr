//! Cron expressions shared by `cron_restart` and scheduled jobs.
//!
//! Patterns take five fields (`min hour dom month dow`) or six with a leading
//! seconds field, as croner parses them.

use anyhow::{anyhow, Result};
use croner::parser::{CronParser, Seconds};
use croner::Cron;

fn parse(expr: &str) -> Result<Cron> {
    CronParser::builder()
        .seconds(Seconds::Optional)
        .build()
        .parse(expr.trim())
        .map_err(|err| anyhow!("invalid cron expression '{expr}': {err}"))
}

/// Next time `expr` fires strictly after `from` (epoch seconds; now when
/// `None`), as epoch seconds.
pub(crate) fn next_occurrence(expr: &str, from: Option<u64>) -> Result<u64> {
    let cron = parse(expr)?;
    let from = match from {
        Some(secs) => chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, 0)
            .ok_or_else(|| anyhow!("invalid timestamp"))?,
        None => chrono::Utc::now(),
    };
    cron.find_next_occurrence(&from, false)
        .map(|at| at.timestamp() as u64)
        .map_err(|err| anyhow!("no next execution time for cron expression '{expr}': {err}"))
}

/// Checks that `expr` parses and fires at least once more, with an error that
/// names the setting (`cron_restart`, `schedule`) and the app.
pub(crate) fn validate(field: &str, app: &str, expr: &str) -> Result<()> {
    next_occurrence(expr, None)
        .map(|_| ())
        .map_err(|err| anyhow!("{field} of {app}: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_five_and_six_field_patterns() {
        assert!(next_occurrence("0 3 * * *", None).is_ok());
        assert!(next_occurrence("30 0 3 * * *", None).is_ok());
    }

    #[test]
    fn five_field_pattern_fires_on_the_minute() {
        // 2026-01-01T00:00:10Z
        let next = next_occurrence("*/5 * * * *", Some(1_767_225_610)).unwrap();
        assert_eq!(next % 60, 0);
        assert_eq!(next, 1_767_225_900);
    }

    #[test]
    fn rejects_names_outside_their_field() {
        let err = validate("cron_restart", "api", "0 0 * * jan").unwrap_err();
        assert!(err.to_string().contains("cron_restart of api"), "{err}");
    }

    #[test]
    fn rejects_garbage() {
        let err = validate("schedule", "backup", "every day").unwrap_err();
        assert!(err.to_string().contains("invalid cron expression"), "{err}");
    }
}
