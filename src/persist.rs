//! File-based persistence — no database.
//!
//! Layout under `data_dir`:
//!
//! ```text
//! raw/<domain>/<YYYY>/<MM>/<report_id>.<ext>     original report bytes
//! parsed/<domain>/<YYYY>/<MM>/<report_id>.json   parsed Report (serde)
//! reports/<domain>/<end-date>_dmarc.{html,md,csv}
//! state.json                                     idempotency + last run
//! ```
//!
//! Processing is idempotent: a report whose `report_id` is already in
//! `state.json` is skipped, and writes use a temp-file + rename so a crash never
//! leaves a half-written artefact.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::classify::Analysis;
use crate::model::Report;

/// Idempotency state, persisted as `state.json`.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct State {
    /// Report ids already archived + parsed.
    pub processed_report_ids: BTreeSet<String>,
    /// Message keys (`<uidvalidity>:<uid>`) already handled.
    pub processed_messages: BTreeSet<String>,
    /// Unix timestamp of the last successful run.
    pub last_run: Option<i64>,
}

/// Paths written for one rendered report.
#[derive(Debug, Clone)]
pub struct ReportPaths {
    pub html: PathBuf,
    pub markdown: PathBuf,
    pub csv: PathBuf,
}

/// A file-based store rooted at `data_dir`.
pub struct Store {
    base: PathBuf,
}

impl Store {
    /// Open (creating if necessary) a store at `base`.
    pub fn new(base: impl AsRef<Path>) -> Result<Self> {
        let base = base.as_ref().to_path_buf();
        fs::create_dir_all(&base)
            .with_context(|| format!("creating data dir {}", base.display()))?;
        Ok(Self { base })
    }

    fn state_path(&self) -> PathBuf {
        self.base.join("state.json")
    }

    /// Load idempotency state (empty if none yet).
    pub fn load_state(&self) -> Result<State> {
        let path = self.state_path();
        if !path.exists() {
            return Ok(State::default());
        }
        let data = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        Ok(serde_json::from_slice(&data).unwrap_or_default())
    }

    /// Persist idempotency state atomically.
    pub fn save_state(&self, state: &State) -> Result<()> {
        let data = serde_json::to_vec_pretty(state)?;
        write_atomic(&self.state_path(), &data)
    }

    /// Whether this report id has already been processed.
    #[must_use]
    pub fn is_report_processed(state: &State, report_id: &str) -> bool {
        !report_id.is_empty() && state.processed_report_ids.contains(report_id)
    }

    /// Archive the original report bytes (idempotent; never overwrites).
    pub fn archive_raw(
        &self,
        domain: &str,
        date_begin: i64,
        report_id: &str,
        ext: &str,
        bytes: &[u8],
    ) -> Result<PathBuf> {
        let dir = self
            .base
            .join("raw")
            .join(safe(domain))
            .join(fmt_dt(date_begin, "%Y"))
            .join(fmt_dt(date_begin, "%m"));
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.{}", safe(report_id), safe(ext)));
        if !path.exists() {
            write_atomic(&path, bytes)?;
        }
        Ok(path)
    }

    /// Save the parsed report as JSON (idempotent).
    pub fn save_parsed(&self, report: &Report) -> Result<PathBuf> {
        let dir = self
            .base
            .join("parsed")
            .join(safe(&report.policy.domain))
            .join(fmt_dt(report.date_begin, "%Y"))
            .join(fmt_dt(report.date_begin, "%m"));
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{}.json", safe(&report.report_id)));
        let data = serde_json::to_vec_pretty(report)?;
        write_atomic(&path, &data)?;
        Ok(path)
    }

    /// Write the rendered HTML/Markdown/CSV for an analysis.
    pub fn write_reports(
        &self,
        analysis: &Analysis,
        html: &str,
        markdown: &str,
        csv: &str,
    ) -> Result<ReportPaths> {
        let dir = self.base.join("reports").join(safe(&analysis.domain));
        fs::create_dir_all(&dir)?;
        let stamp = if analysis.date_end > 0 {
            fmt_dt(analysis.date_end, "%Y-%m-%d")
        } else {
            fmt_dt(now(), "%Y-%m-%d")
        };
        let stem = format!("{stamp}_dmarc");
        let html_path = dir.join(format!("{stem}.html"));
        let md_path = dir.join(format!("{stem}.md"));
        let csv_path = dir.join(format!("{stem}.csv"));
        write_atomic(&html_path, html.as_bytes())?;
        write_atomic(&md_path, markdown.as_bytes())?;
        write_atomic(&csv_path, csv.as_bytes())?;
        Ok(ReportPaths {
            html: html_path,
            markdown: md_path,
            csv: csv_path,
        })
    }

    /// Record a processed report id.
    pub fn mark_report(state: &mut State, report_id: &str) {
        if !report_id.is_empty() {
            state.processed_report_ids.insert(report_id.to_string());
        }
    }

    /// Record a processed message key.
    pub fn mark_message(state: &mut State, key: &str) {
        if !key.is_empty() {
            state.processed_messages.insert(key.to_string());
        }
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "tmp-{}",
        std::process::id() as u64 ^ (now() as u64)
    ));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    Ok(())
}

fn now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn fmt_dt(ts: i64, fmt: &str) -> String {
    chrono::DateTime::from_timestamp(ts.max(0), 0)
        .map(|d| d.format(fmt).to_string())
        .unwrap_or_else(|| "1970-01-01".to_string())
}

fn safe(seg: &str) -> String {
    let s: String = seg
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() {
        "unknown".to_string()
    } else {
        s
    }
}
