//! Classifier + roll-up tests: the synthetic sample report (authorized, quiet)
//! plus synthetic spoofing / misconfigured / unauthenticated cases.

use dmarc_monitor::classify::{analyze, analyze_many, classify_record, Category};
use dmarc_monitor::model::{AuthResult, DkimAuth, PolicyPublished, Record, Report, SpfAuth};
use dmarc_monitor::parser;
use dmarc_monitor::ALERT_THRESHOLD;

const SAMPLE: &str = include_str!("fixtures/sample_report.xml");

fn record(
    ip: &str,
    count: u64,
    eval_dkim: AuthResult,
    eval_spf: AuthResult,
    auth_dkim: Vec<DkimAuth>,
    auth_spf: Vec<SpfAuth>,
) -> Record {
    Record {
        source_ip: ip.to_string(),
        count,
        disposition: "none".to_string(),
        eval_dkim,
        eval_spf,
        reasons: Vec::new(),
        header_from: "example.com".to_string(),
        envelope_from: None,
        auth_dkim,
        auth_spf,
    }
}

fn dkim(domain: &str, selector: &str, result: AuthResult) -> DkimAuth {
    DkimAuth {
        domain: domain.to_string(),
        selector: Some(selector.to_string()),
        result,
    }
}

fn spf(domain: &str, result: AuthResult) -> SpfAuth {
    SpfAuth {
        domain: domain.to_string(),
        scope: None,
        result,
    }
}

fn report_with(records: Vec<Record>) -> Report {
    Report {
        org_name: "test".to_string(),
        org_email: String::new(),
        report_id: "rid".to_string(),
        date_begin: 1_700_000_000,
        date_end: 1_700_086_399,
        policy: PolicyPublished {
            domain: "example.com".to_string(),
            p: Some("none".to_string()),
            ..Default::default()
        },
        records,
    }
}

#[test]
fn sample_report_is_authorized_and_quiet() {
    let reports = parser::parse_bytes(SAMPLE.as_bytes()).unwrap();
    let analysis = analyze(&reports[0]);
    assert_eq!(analysis.assessments.len(), 1);
    assert_eq!(analysis.assessments[0].category, Category::AuthorizedLegit);
    assert_eq!(analysis.assessments[0].severity, 0);
    assert_eq!(analysis.max_severity, 0);
    assert!(!analysis.alert_worthy());
    assert!((analysis.pass_rate() - 1.0).abs() < f64::EPSILON);
    assert_eq!(analysis.spoofing_sources(), 0);
}

#[test]
fn spf_hardfail_is_spoofing_and_alerts() {
    let rec = record(
        "203.0.113.66",
        240,
        AuthResult::Fail,
        AuthResult::Fail,
        Vec::new(),
        vec![spf("forwarder.example", AuthResult::Fail)],
    );
    let assessment = classify_record(&rec, "example.com");
    assert_eq!(assessment.category, Category::LikelySpoofing);
    assert!(
        assessment.severity >= ALERT_THRESHOLD,
        "expected >= {ALERT_THRESHOLD}, got {}",
        assessment.severity
    );
}

#[test]
fn raw_pass_unaligned_is_misconfigured_and_quiet() {
    let rec = record(
        "192.0.2.10",
        30,
        AuthResult::Fail,
        AuthResult::Fail,
        vec![dkim("mail.example.com", "s1", AuthResult::Pass)],
        Vec::new(),
    );
    let assessment = classify_record(&rec, "example.com");
    assert_eq!(assessment.category, Category::MisconfiguredLegit);
    assert!(assessment.severity >= 40 && assessment.severity < ALERT_THRESHOLD);
}

#[test]
fn no_auth_no_hardfail_is_unauthenticated_and_quiet() {
    let rec = record(
        "198.51.100.9",
        8,
        AuthResult::Fail,
        AuthResult::Fail,
        Vec::new(),
        vec![spf("example.com", AuthResult::Neutral)],
    );
    let assessment = classify_record(&rec, "example.com");
    assert_eq!(assessment.category, Category::Unauthenticated);
    assert!(assessment.severity < ALERT_THRESHOLD);
}

#[test]
fn rollup_mixed_sources_orders_worst_first() {
    let records = vec![
        record(
            "203.0.113.11",
            100,
            AuthResult::Pass,
            AuthResult::Pass,
            vec![dkim("example.com", "sel1", AuthResult::Pass)],
            vec![spf("example.com", AuthResult::Pass)],
        ),
        record(
            "203.0.113.66",
            250,
            AuthResult::Fail,
            AuthResult::Fail,
            Vec::new(),
            vec![spf("forwarder.example", AuthResult::Fail)],
        ),
        record(
            "192.0.2.10",
            12,
            AuthResult::Fail,
            AuthResult::Fail,
            vec![dkim("mail.example.com", "s", AuthResult::Pass)],
            Vec::new(),
        ),
    ];
    let analysis = analyze(&report_with(records));
    assert_eq!(analysis.total_messages, 362);
    assert_eq!(analysis.authenticated_messages, 100);
    assert_eq!(analysis.spoofing_messages, 250);
    assert_eq!(analysis.misconfigured_messages, 12);
    assert!(analysis.alert_worthy());
    assert_eq!(analysis.assessments[0].category, Category::LikelySpoofing);
    assert_eq!(analysis.spoofing_sources(), 1);
    assert!(!analysis.recommendations.is_empty());
}

#[test]
fn analyze_many_aggregates_same_ip() {
    let spoof = |count| {
        report_with(vec![record(
            "203.0.113.66",
            count,
            AuthResult::Fail,
            AuthResult::Fail,
            Vec::new(),
            vec![spf("forwarder.example", AuthResult::Fail)],
        )])
    };
    let analysis = analyze_many(&[spoof(100), spoof(50)]);
    assert_eq!(analysis.assessments.len(), 1);
    assert_eq!(analysis.assessments[0].count, 150);
    assert_eq!(analysis.assessments[0].category, Category::LikelySpoofing);
    assert_eq!(analysis.reporters, vec!["test".to_string()]);
}
