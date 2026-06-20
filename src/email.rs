//! Detecting and unpacking DMARC report mails, robustly across reporters, with
//! a structured examination that powers the `--verbose` diagnostic.
//!
//! Detection deliberately does **not** rely on one exact subject phrase. A mail
//! yields a DMARC report when one of its attachments actually parses as a DMARC
//! aggregate report. We attempt parsing on any attachment whose bytes look like
//! a report container (zip/gzip/XML, by magic bytes) or when the subject carries
//! the stable RFC 7489 §7.2.1.1 token `Report Domain:` (Google/Microsoft/Yahoo/
//! Mimecast all use it) — never a single exact phrase, never a filename.

use std::fmt::Write as _;

use mail_parser::{MessageParser, MimeHeaders};

use crate::model::Report;
use crate::parser;

/// One attachment/part with the metadata the diagnostic prints.
#[derive(Debug, Clone)]
pub struct EmailPart {
    pub name: Option<String>,
    pub content_type: String,
    pub data: Vec<u8>,
}

/// The salient parts of a fetched mail.
#[derive(Debug, Clone, Default)]
pub struct ParsedEmail {
    pub subject: String,
    pub from: Option<String>,
    pub date: Option<String>,
    pub message_id: Option<String>,
    pub parts: Vec<EmailPart>,
}

/// Parse raw RFC822 bytes into [`ParsedEmail`] (never fails; empty on garbage).
#[must_use]
pub fn parse_email(raw: &[u8]) -> ParsedEmail {
    let Some(msg) = MessageParser::default().parse(raw) else {
        return ParsedEmail::default();
    };
    let from = msg
        .from()
        .and_then(|a| a.first())
        .and_then(|addr| addr.address())
        .map(ToString::to_string);
    let parts = msg
        .attachments()
        .map(|part| EmailPart {
            name: part.attachment_name().map(ToString::to_string),
            content_type: part.content_type().map_or_else(
                || "application/octet-stream".to_string(),
                |ct| match ct.subtype() {
                    Some(sub) => format!("{}/{sub}", ct.ctype()),
                    None => ct.ctype().to_string(),
                },
            ),
            data: part.contents().to_vec(),
        })
        .collect();
    ParsedEmail {
        subject: msg.subject().unwrap_or_default().to_string(),
        from,
        date: msg.date().map(|d| d.to_rfc3339()),
        message_id: msg.message_id().map(ToString::to_string),
        parts,
    }
}

/// What happened when we looked at one attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartOutcome {
    /// Not report-like and no subject hint — not even attempted.
    Skipped,
    /// Parsed successfully into N DMARC reports.
    Reports(usize),
    /// Looked like a report (or subject hinted) but failed to parse.
    ParseError(String),
}

/// Per-attachment diagnostic detail.
#[derive(Debug, Clone)]
pub struct PartDiag {
    pub name: Option<String>,
    pub content_type: String,
    pub len: usize,
    pub looked_like_report: bool,
    pub outcome: PartOutcome,
}

/// A report extracted from a mail, with the original container bytes to archive.
#[derive(Debug, Clone)]
pub struct ExtractedReport {
    pub report: Report,
    pub raw: Vec<u8>,
    pub ext: &'static str,
}

/// The full result of examining one mail.
#[derive(Debug, Clone)]
pub struct Examination {
    pub subject_token: bool,
    pub parts: Vec<PartDiag>,
    pub detected: bool,
    pub reason: String,
    pub reports: Vec<ExtractedReport>,
}

/// Stable, reporter-agnostic subject hint (RFC 7489 token + generic `dmarc`).
#[must_use]
pub fn subject_has_dmarc_token(subject: &str) -> bool {
    let s = subject.to_ascii_lowercase();
    s.contains("report domain:") || s.contains("dmarc")
}

/// True if the bytes start like a zip, gzip, or XML DMARC container.
#[must_use]
pub fn looks_like_report(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"PK") || bytes.starts_with(&[0x1f, 0x8b]) {
        return true;
    }
    let head_len = bytes.len().min(128);
    let head = String::from_utf8_lossy(&bytes[..head_len]).to_ascii_lowercase();
    head.contains("<?xml") || head.contains("<feedback")
}

fn ext_of(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"PK") {
        "zip"
    } else if bytes.starts_with(&[0x1f, 0x8b]) {
        "gz"
    } else {
        "xml"
    }
}

fn short_err(err: &anyhow::Error) -> String {
    let text = err.to_string();
    let line = text.lines().next().unwrap_or("").trim();
    line.chars().take(120).collect()
}

/// Examine a mail: classify each attachment and extract any DMARC reports.
#[must_use]
pub fn examine_email(email: &ParsedEmail) -> Examination {
    let subject_token = subject_has_dmarc_token(&email.subject);
    let mut parts = Vec::with_capacity(email.parts.len());
    let mut reports = Vec::new();

    for part in &email.parts {
        let looks = looks_like_report(&part.data);
        let outcome = if !(looks || subject_token) {
            PartOutcome::Skipped
        } else {
            match parser::parse_bytes(&part.data) {
                Ok(found) if !found.is_empty() => {
                    let ext = ext_of(&part.data);
                    let count = found.len();
                    for report in found {
                        reports.push(ExtractedReport {
                            report,
                            raw: part.data.clone(),
                            ext,
                        });
                    }
                    PartOutcome::Reports(count)
                }
                Ok(_) => PartOutcome::ParseError("container held no DMARC XML".to_string()),
                Err(err) => PartOutcome::ParseError(short_err(&err)),
            }
        };
        parts.push(PartDiag {
            name: part.name.clone(),
            content_type: part.content_type.clone(),
            len: part.data.len(),
            looked_like_report: looks,
            outcome,
        });
    }

    let detected = !reports.is_empty();
    let reason = build_reason(subject_token, &parts, detected);
    Examination {
        subject_token,
        parts,
        detected,
        reason,
        reports,
    }
}

fn build_reason(subject_token: bool, parts: &[PartDiag], detected: bool) -> String {
    if detected {
        let n: usize = parts
            .iter()
            .map(|p| match &p.outcome {
                PartOutcome::Reports(k) => *k,
                _ => 0,
            })
            .sum();
        let hint = if subject_token {
            " (subject token present)"
        } else {
            ""
        };
        format!("DMARC report detected — parsed {n} report(s){hint}")
    } else if parts.is_empty() {
        if subject_token {
            "no report — DMARC-like subject but the mail has no attachments".to_string()
        } else {
            "no report — no attachments and no DMARC subject token".to_string()
        }
    } else {
        let errors: Vec<String> = parts
            .iter()
            .filter_map(|p| match &p.outcome {
                PartOutcome::ParseError(m) => Some(m.clone()),
                _ => None,
            })
            .collect();
        if errors.is_empty() {
            format!(
                "no report — {} attachment(s), none look like a report container",
                parts.len()
            )
        } else {
            format!(
                "no report — attachment(s) failed to parse: {}",
                errors.join("; ")
            )
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() > max {
        let kept: String = trimmed.chars().take(max).collect();
        format!("{kept}…")
    } else {
        trimmed.to_string()
    }
}

/// Render the per-message `--verbose` diagnostic block. When `redact` is set,
/// PII (subject, from-address, attachment filename) is masked so the diagnostic
/// can be logged safely (e.g. by the scheduled run).
#[must_use]
pub fn format_message_diag(
    folder: &str,
    email: &ParsedEmail,
    exam: &Examination,
    redact: bool,
) -> String {
    let mut s = String::new();
    let subject = if redact {
        "[redacted]".to_string()
    } else {
        truncate(&email.subject, 100)
    };
    let _ = writeln!(s, "  • [{folder}] subject: {subject}");
    let from = if redact {
        "[redacted]"
    } else {
        email.from.as_deref().unwrap_or("?")
    };
    let _ = writeln!(
        s,
        "    from: {from}   date: {}",
        email.date.as_deref().unwrap_or("?")
    );
    if exam.parts.is_empty() {
        let _ = writeln!(s, "    parts: (none)");
    } else {
        for part in &exam.parts {
            let outcome = match &part.outcome {
                PartOutcome::Skipped => "skipped (not report-like)".to_string(),
                PartOutcome::Reports(n) => format!("parsed {n} report(s)"),
                PartOutcome::ParseError(m) => format!("parse error: {m}"),
            };
            let name = if redact {
                "[redacted]"
            } else {
                part.name.as_deref().unwrap_or("(unnamed)")
            };
            let _ = writeln!(
                s,
                "    part: {name} [{}] {} bytes — {outcome}",
                part.content_type, part.len
            );
        }
    }
    let verdict = if exam.detected { "REPORT" } else { "skip" };
    let _ = write!(s, "    => {verdict}: {}", exam.reason);
    s
}
