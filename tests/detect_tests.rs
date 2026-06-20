//! Tests for the verbose-diagnostic detection logic and folder selection —
//! the parts that decide *why* a mail is or isn't a report and *which* folders
//! get scanned. Exercised with in-memory mocks (no live IMAP). All synthetic.

use dmarc_monitor::email::{
    examine_email, format_message_diag, parse_email, EmailPart, ParsedEmail, PartOutcome,
};
use dmarc_monitor::imapclient::{
    is_discovery_mode, needs_listing, resolve_folders, FolderSelection,
};

const SAMPLE: &str = include_str!("fixtures/sample_report.xml");

fn zip_of(xml: &str) -> Vec<u8> {
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    let mut buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut buf));
        writer
            .start_file("report.xml", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(xml.as_bytes()).unwrap();
        writer.finish().unwrap();
    }
    buf
}

#[test]
fn detects_zip_attachment_as_report() {
    let email = ParsedEmail {
        subject: "Report Domain: example.com Submitter: reporter.example".to_string(),
        parts: vec![EmailPart {
            name: Some("report.zip".to_string()),
            content_type: "application/zip".to_string(),
            data: zip_of(SAMPLE),
        }],
        ..Default::default()
    };
    let exam = examine_email(&email);
    assert!(exam.detected);
    assert_eq!(exam.reports.len(), 1);
    assert_eq!(exam.parts[0].outcome, PartOutcome::Reports(1));
    assert!(exam.reason.contains("detected"), "reason: {}", exam.reason);
}

#[test]
fn plain_mail_is_not_a_report() {
    let email = ParsedEmail {
        subject: "Lunch on Friday?".to_string(),
        parts: vec![EmailPart {
            name: None,
            content_type: "text/plain".to_string(),
            data: b"see you at noon".to_vec(),
        }],
        ..Default::default()
    };
    let exam = examine_email(&email);
    assert!(!exam.detected);
    assert_eq!(exam.parts[0].outcome, PartOutcome::Skipped);
    assert!(exam.reason.contains("no report"), "reason: {}", exam.reason);
}

#[test]
fn dmarc_subject_but_unparseable_attachment_reports_error() {
    let email = ParsedEmail {
        subject: "Report Domain: example.com".to_string(),
        parts: vec![EmailPart {
            name: Some("note.txt".to_string()),
            content_type: "text/plain".to_string(),
            data: b"this is not xml".to_vec(),
        }],
        ..Default::default()
    };
    let exam = examine_email(&email);
    assert!(exam.subject_token);
    assert!(!exam.detected);
    assert!(matches!(exam.parts[0].outcome, PartOutcome::ParseError(_)));
}

#[test]
fn parse_email_extracts_metadata_and_detects() {
    let raw = format!(
        "From: dmarc@reporter.example\r\n\
         To: user@example.com\r\n\
         Subject: Report Domain: example.com Submitter: reporter.example\r\n\
         Date: Wed, 18 Jun 2026 00:00:00 +0000\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n\r\n\
         --BOUND\r\n\
         Content-Type: text/plain\r\n\r\n\
         Attached is your aggregate report.\r\n\
         --BOUND\r\n\
         Content-Type: application/xml; name=\"report.xml\"\r\n\
         Content-Disposition: attachment; filename=\"report.xml\"\r\n\r\n\
         {SAMPLE}\r\n\
         --BOUND--\r\n"
    );
    let email = parse_email(raw.as_bytes());
    assert!(email.subject.contains("Report Domain"));
    assert_eq!(email.from.as_deref(), Some("dmarc@reporter.example"));
    assert!(email.date.is_some());
    assert!(
        email
            .parts
            .iter()
            .any(|p| p.name.as_deref() == Some("report.xml") && p.content_type.contains("xml")),
        "parts: {:?}",
        email
            .parts
            .iter()
            .map(|p| &p.content_type)
            .collect::<Vec<_>>()
    );

    let exam = examine_email(&email);
    assert!(exam.detected);

    let rendered = format_message_diag("DMARC", &email, &exam, false);
    assert!(rendered.contains("[DMARC]"));
    assert!(rendered.contains("subject:"));
    assert!(rendered.contains("dmarc@reporter.example"));
    assert!(rendered.contains("REPORT"));
}

#[test]
fn redacted_diag_hides_subject_and_address() {
    let email = ParsedEmail {
        subject: "Report Domain: example.com".to_string(),
        from: Some("dmarc@reporter.example".to_string()),
        parts: vec![EmailPart {
            name: Some("secret-name.zip".to_string()),
            content_type: "application/zip".to_string(),
            data: zip_of(SAMPLE),
        }],
        ..Default::default()
    };
    let exam = examine_email(&email);
    let rendered = format_message_diag("DMARC", &email, &exam, true);
    assert!(rendered.contains("[redacted]"));
    assert!(!rendered.contains("dmarc@reporter.example"));
    assert!(!rendered.contains("Report Domain"));
    assert!(!rendered.contains("secret-name.zip"));
}

#[test]
fn auto_mode_scans_inbox_plus_report_folders() {
    let listed: Vec<String> = ["INBOX", "Sent", "DMARC", "Junk", "Email Reports", "Drafts"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let sel = FolderSelection {
        cli_folders: &[],
        config_folders: &[],
        all_folders: false,
    };
    assert!(is_discovery_mode(&sel));
    assert!(needs_listing(&sel));
    assert_eq!(
        resolve_folders(&sel, &listed),
        vec![
            "INBOX".to_string(),
            "DMARC".to_string(),
            "Email Reports".to_string()
        ]
    );
}

#[test]
fn cli_folders_override_config_and_skip_listing() {
    let cli = vec!["Archive".to_string()];
    let config = vec!["DMARC".to_string()];
    let sel = FolderSelection {
        cli_folders: &cli,
        config_folders: &config,
        all_folders: false,
    };
    assert!(!is_discovery_mode(&sel));
    assert!(!needs_listing(&sel));
    assert_eq!(resolve_folders(&sel, &[]), vec!["Archive".to_string()]);
}

#[test]
fn all_folders_and_wildcard_expand_to_listed() {
    let listed = vec!["INBOX".to_string(), "DMARC".to_string(), "Sent".to_string()];

    let all = FolderSelection {
        cli_folders: &[],
        config_folders: &[],
        all_folders: true,
    };
    assert!(needs_listing(&all));
    assert_eq!(resolve_folders(&all, &listed), listed);

    let wildcard_config = vec!["*".to_string()];
    let wild = FolderSelection {
        cli_folders: &[],
        config_folders: &wildcard_config,
        all_folders: false,
    };
    assert!(needs_listing(&wild));
    assert_eq!(resolve_folders(&wild, &listed), listed);
}
