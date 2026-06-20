//! Archive retention / anti-bloat pruning.
//!
//! On each run the rendered reports, raw archive, and parsed JSON are pruned by
//! age (file mtime vs a configurable window). Raw reports are tiny so they are
//! kept far longer than the rendered HTML/CSV by default. Pruning is keyed only
//! on age, and processing is idempotent (report-id keyed), so re-processing the
//! same report never creates duplicate files to prune.

use std::fs;
use std::path::Path;
use std::time::SystemTime;

use crate::config::RetentionConfig;

const SECONDS_PER_DAY: u64 = 86_400;

/// What a prune pass did (or, in dry-run, would do).
#[derive(Debug, Default, Clone)]
pub struct PruneSummary {
    pub reports_removed: usize,
    pub raw_removed: usize,
    pub parsed_removed: usize,
    pub bytes_freed: u64,
    pub data_dir_bytes: u64,
    pub dry_run: bool,
}

impl PruneSummary {
    /// Total files removed (or that would be removed).
    #[must_use]
    pub fn total_removed(&self) -> usize {
        self.reports_removed + self.raw_removed + self.parsed_removed
    }
}

/// Prune the `reports/`, `raw/`, and `parsed/` trees under `base` by age.
///
/// `now` is taken as the reference time (a parameter so it is unit-testable
/// without backdating files). In `dry_run`, files are counted but not removed.
#[must_use]
pub fn prune(
    base: &Path,
    retention: &RetentionConfig,
    now: SystemTime,
    dry_run: bool,
) -> PruneSummary {
    let mut summary = PruneSummary {
        dry_run,
        ..PruneSummary::default()
    };

    let (n, bytes) = prune_dir(&base.join("reports"), retention.reports_days, now, dry_run);
    summary.reports_removed = n;
    summary.bytes_freed += bytes;

    let (n, bytes) = prune_dir(&base.join("raw"), retention.raw_days, now, dry_run);
    summary.raw_removed = n;
    summary.bytes_freed += bytes;

    let (n, bytes) = prune_dir(&base.join("parsed"), retention.parsed_days, now, dry_run);
    summary.parsed_removed = n;
    summary.bytes_freed += bytes;

    summary.data_dir_bytes = dir_size(base);
    summary
}

fn prune_dir(dir: &Path, max_days: u64, now: SystemTime, dry_run: bool) -> (usize, u64) {
    if max_days == 0 || !dir.exists() {
        return (0, 0);
    }
    let max_age = max_days.saturating_mul(SECONDS_PER_DAY);
    let mut removed = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if file_age_secs(&meta, now) > max_age {
                let len = meta.len();
                if dry_run || fs::remove_file(&path).is_ok() {
                    removed += 1;
                    bytes += len;
                }
            }
        }
    }
    (removed, bytes)
}

fn file_age_secs(meta: &fs::Metadata, now: SystemTime) -> u64 {
    let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    now.duration_since(modified).map_or(0, |d| d.as_secs())
}

fn dir_size(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(meta) = entry.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

/// Human-readable byte size (e.g. `1.4 MB`).
#[must_use]
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
