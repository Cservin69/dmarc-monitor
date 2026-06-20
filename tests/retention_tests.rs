//! Retention pruning tests. Real filesystem in a temp dir; "now" is passed as a
//! parameter so age logic is exercised without backdating files.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use dmarc_monitor::config::RetentionConfig;
use dmarc_monitor::retention;

fn tmpdir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("dmarc-ret-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn write(base: &Path, rel: &str, bytes: &[u8]) {
    let full = base.join(rel);
    fs::create_dir_all(full.parent().unwrap()).unwrap();
    fs::write(full, bytes).unwrap();
}

#[test]
fn prunes_old_reports_keeps_recent_raw() {
    let base = tmpdir("prune");
    write(&base, "reports/example.com/old.html", b"<html>old</html>");
    write(&base, "raw/example.com/old.xml", b"<xml/>");
    write(&base, "parsed/example.com/old.json", b"{}");

    let ret = RetentionConfig {
        reports_days: 180,
        raw_days: 730,
        parsed_days: 730,
    };
    // 200 days in the "future": reports (>180) prune; raw/parsed (<730) kept.
    let now = SystemTime::now() + Duration::from_secs(200 * 86_400);
    let summary = retention::prune(&base, &ret, now, false);

    assert_eq!(summary.reports_removed, 1);
    assert_eq!(summary.raw_removed, 0);
    assert_eq!(summary.parsed_removed, 0);
    assert!(summary.bytes_freed > 0);
    assert!(!base.join("reports/example.com/old.html").exists());
    assert!(base.join("raw/example.com/old.xml").exists());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn dry_run_counts_but_keeps_files() {
    let base = tmpdir("dry");
    write(&base, "reports/example.com/old.html", b"data");
    let ret = RetentionConfig {
        reports_days: 30,
        raw_days: 30,
        parsed_days: 30,
    };
    let now = SystemTime::now() + Duration::from_secs(60 * 86_400);
    let summary = retention::prune(&base, &ret, now, true);

    assert_eq!(summary.reports_removed, 1);
    assert!(summary.dry_run);
    assert!(
        base.join("reports/example.com/old.html").exists(),
        "dry-run must not delete"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn zero_window_disables_pruning() {
    let base = tmpdir("zero");
    write(&base, "reports/example.com/x.html", b"data");
    let ret = RetentionConfig {
        reports_days: 0,
        raw_days: 0,
        parsed_days: 0,
    };
    let now = SystemTime::now() + Duration::from_secs(9999 * 86_400);
    let summary = retention::prune(&base, &ret, now, false);

    assert_eq!(summary.total_removed(), 0);
    assert!(base.join("reports/example.com/x.html").exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn human_bytes_formats() {
    assert_eq!(retention::human_bytes(512), "512 B");
    assert_eq!(retention::human_bytes(1536), "1.5 KB");
}
