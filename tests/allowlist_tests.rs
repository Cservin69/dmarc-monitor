//! Trusted-forwarder allowlist tests. All data is synthetic (example /
//! TEST-NET ranges) — no real third-party infrastructure in the repo.

use std::collections::HashMap;

use dmarc_monitor::allowlist::{
    candidate_domains, entry_matches, host_matches, ip_matches, needs_ptr,
};
use dmarc_monitor::classify::{analyze_with, Category};
use dmarc_monitor::config::AllowEntry;
use dmarc_monitor::model::{AuthResult, PolicyPublished, Record, Report, SpfAuth};

fn trusted() -> AllowEntry {
    AllowEntry {
        ip: "203.0.113.200".to_string(),
        domain: "forwarder.example".to_string(),
        ptr: "mx.forwarder.example".to_string(),
        note: "example trusted relay".to_string(),
    }
}

#[test]
fn matches_by_ip_domain_or_ptr() {
    let e = trusted();
    assert!(entry_matches(&e, "203.0.113.200", &[], None));
    assert!(entry_matches(
        &e,
        "10.0.0.1",
        &["mail.forwarder.example".to_string()],
        None
    ));
    assert!(entry_matches(
        &e,
        "10.0.0.1",
        &[],
        Some("mx.forwarder.example")
    ));
    assert!(!entry_matches(
        &e,
        "10.0.0.1",
        &["other.example".to_string()],
        Some("mx.other.example")
    ));
}

#[test]
fn ip_cidr_and_exact() {
    assert!(ip_matches("203.0.113.200", "203.0.113.200"));
    assert!(ip_matches("203.0.113.5", "203.0.113.0/24"));
    assert!(!ip_matches("203.0.114.1", "203.0.113.0/24"));
    assert!(!ip_matches("", "203.0.113.0/24"));
}

#[test]
fn host_subdomain_match() {
    assert!(host_matches("mx.forwarder.example", "forwarder.example"));
    assert!(host_matches("forwarder.example", "forwarder.example"));
    assert!(!host_matches("notforwarder.example", "forwarder.example"));
}

#[test]
fn empty_entry_matches_nothing() {
    let e = AllowEntry::default();
    assert!(!entry_matches(
        &e,
        "1.2.3.4",
        &["x.example".to_string()],
        Some("y.example")
    ));
}

#[test]
fn needs_ptr_flag() {
    assert!(needs_ptr(&[trusted()]));
    assert!(!needs_ptr(&[AllowEntry {
        ip: "1.2.3.4".to_string(),
        ..Default::default()
    }]));
}

#[test]
fn candidate_domains_use_transport_not_header_from() {
    let rec = Record {
        source_ip: "1.2.3.4".to_string(),
        count: 1,
        disposition: "none".to_string(),
        eval_dkim: AuthResult::Fail,
        eval_spf: AuthResult::Fail,
        reasons: Vec::new(),
        header_from: "spoofed.example".to_string(),
        envelope_from: Some("Env.Example".to_string()),
        auth_dkim: Vec::new(),
        auth_spf: vec![SpfAuth {
            domain: "SPF.Example".to_string(),
            scope: None,
            result: AuthResult::Fail,
        }],
    };
    let doms = candidate_domains(&rec);
    assert!(doms.contains(&"env.example".to_string()));
    assert!(doms.contains(&"spf.example".to_string()));
    assert!(!doms.contains(&"spoofed.example".to_string()));
}

#[test]
fn allowlisted_forwarder_becomes_trusted_zero_severity() {
    // Would be likely-spoofing (high severity), but allowlisted by IP.
    let rec = Record {
        source_ip: "203.0.113.200".to_string(),
        count: 500,
        disposition: "none".to_string(),
        eval_dkim: AuthResult::Fail,
        eval_spf: AuthResult::Fail,
        reasons: Vec::new(),
        header_from: "example.com".to_string(),
        envelope_from: Some("forwarder.example".to_string()),
        auth_dkim: Vec::new(),
        auth_spf: vec![SpfAuth {
            domain: "forwarder.example".to_string(),
            scope: None,
            result: AuthResult::Fail,
        }],
    };
    let report = Report {
        org_name: "test".to_string(),
        org_email: String::new(),
        report_id: "r".to_string(),
        date_begin: 1_700_000_000,
        date_end: 1_700_086_399,
        policy: PolicyPublished {
            domain: "example.com".to_string(),
            p: Some("none".to_string()),
            ..Default::default()
        },
        records: vec![rec],
    };

    let analysis = analyze_with(&[report], &[trusted()], &HashMap::new());
    assert_eq!(analysis.assessments[0].category, Category::TrustedForwarder);
    assert_eq!(analysis.assessments[0].severity, 0);
    assert_eq!(analysis.max_severity, 0);
    assert!(!analysis.alert_worthy());
    assert_eq!(analysis.spoofing_messages, 0);
    assert_eq!(analysis.trusted_messages, 500);
}
