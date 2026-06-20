//! `dmarc_monitor` — a local, file-based DMARC aggregate (RUA) report monitor.
//!
//! This crate is a faithful Rust port of the original Python `dmarc-monitor`
//! design. The pipeline is:
//!
//! 1. Fetch candidate report mails from IMAP (`imapclient`).
//! 2. Detect DMARC report mails robustly across reporters (`email`).
//! 3. Parse the aggregate XML — raw / `.gz` / `.zip`, namespace tolerant
//!    (`parser`).
//! 4. Classify each sending source and score severity (`classify`).
//! 5. Persist raw + parsed artefacts on disk, idempotently (`persist`).
//! 6. Render dark, self-contained HTML + Markdown + CSV (`report`).
//! 7. Alert by SMTP only on serious threats (`alert`).
//!
//! Networking and macOS Keychain access are isolated in their own modules so the
//! pure parsing/classification/report core can be unit-tested with no I/O.

pub mod alert;
pub mod allowlist;
pub mod classify;
pub mod config;
pub mod email;
pub mod imapclient;
pub mod keychain;
pub mod model;
pub mod parser;
pub mod persist;
pub mod pipeline;
pub mod report;
pub mod retention;

/// The DMARC severity at or above which a finding is considered a serious threat
/// and is allowed to trigger an email alert. Routine digests never alert.
pub const ALERT_THRESHOLD: u32 = 70;
