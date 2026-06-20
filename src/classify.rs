//! Source classification, severity scoring and roll-ups.
//!
//! Every record is placed in exactly one of four buckets, decided purely from
//! the report's own authentication evidence (no external reputation data, to
//! keep the tool file-based and offline):
//!
//! | Category              | Condition                                             | Meaning                              |
//! |-----------------------|-------------------------------------------------------|--------------------------------------|
//! | `authorized-legit`    | DMARC passes (aligned DKIM or SPF)                    | A legitimate authorised sender.      |
//! | `misconfigured-legit` | DMARC fails, but raw DKIM **or** SPF passed           | Your own mail with an alignment gap. |
//! | `likely-spoofing`     | DMARC fails, no raw pass, explicit SPF/DKIM hard-fail | Active impersonation of the domain.  |
//! | `unauthenticated`     | DMARC fails, no raw pass, no explicit fail            | Unknown source / forwarder; review.  |
//!
//! Severity is 0–100. Only `likely-spoofing` reaches the alert threshold
//! ([`crate::ALERT_THRESHOLD`] = 70) by default, so the tool pages on abuse but
//! stays quiet for routine misconfiguration or benign unauthenticated traffic.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::allowlist;
use crate::config::AllowEntry;
use crate::model::{from_aligned, AuthResult, Record, Report};
use crate::ALERT_THRESHOLD;

/// The source categories, summary-first ("who is abusing the domain").
/// `TrustedForwarder` is an allowlist override of the four auth-based buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    AuthorizedLegit,
    MisconfiguredLegit,
    Unauthenticated,
    LikelySpoofing,
    /// A configured trusted forwarder/relay (allowlisted): severity 0, never
    /// alerted, not counted as spoofing.
    TrustedForwarder,
}

impl Category {
    /// Stable kebab-case label, also used as an HTML/CSS class.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::AuthorizedLegit => "authorized-legit",
            Self::MisconfiguredLegit => "misconfigured-legit",
            Self::Unauthenticated => "unauthenticated",
            Self::LikelySpoofing => "likely-spoofing",
            Self::TrustedForwarder => "trusted-forwarder",
        }
    }

    /// Human-readable one-liner.
    #[must_use]
    pub fn description(self) -> &'static str {
        match self {
            Self::AuthorizedLegit => "Authenticated and DMARC-aligned",
            Self::MisconfiguredLegit => "Authenticated but not aligned (your own misconfiguration)",
            Self::Unauthenticated => "Unauthenticated, no explicit forgery signal",
            Self::LikelySpoofing => "Unauthenticated impersonation of your domain",
            Self::TrustedForwarder => "Allowlisted trusted forwarder/relay",
        }
    }
}

/// A per-source verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assessment {
    pub source_ip: String,
    pub count: u64,
    pub category: Category,
    pub severity: u32,
    pub disposition: String,
    pub header_from: String,
    pub eval_dkim: AuthResult,
    pub eval_spf: AuthResult,
    pub raw_dkim_pass: bool,
    pub raw_spf_pass: bool,
    pub dkim_domains: Vec<String>,
    pub note: String,
}

/// Combined analysis of one run (one or many reports for the same domain).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Analysis {
    pub domain: String,
    pub reporters: Vec<String>,
    pub date_begin: i64,
    pub date_end: i64,
    pub policy_p: String,
    pub total_messages: u64,
    pub authenticated_messages: u64,
    pub misconfigured_messages: u64,
    pub unauthenticated_messages: u64,
    pub spoofing_messages: u64,
    pub trusted_messages: u64,
    pub max_severity: u32,
    /// One row per source IP, sorted by severity then volume (worst first).
    pub assessments: Vec<Assessment>,
    pub recommendations: Vec<String>,
}

impl Analysis {
    /// Fraction of messages that passed DMARC (0.0–1.0).
    #[must_use]
    pub fn pass_rate(&self) -> f64 {
        if self.total_messages == 0 {
            return 1.0;
        }
        self.authenticated_messages as f64 / self.total_messages as f64
    }

    /// Number of distinct sources classified as likely spoofing.
    #[must_use]
    pub fn spoofing_sources(&self) -> usize {
        self.assessments
            .iter()
            .filter(|a| a.category == Category::LikelySpoofing)
            .count()
    }

    /// True when at least one finding is serious enough to alert on.
    #[must_use]
    pub fn alert_worthy(&self) -> bool {
        self.max_severity >= ALERT_THRESHOLD
    }
}

/// Bonus that grows with volume on a log scale, capped at `max_bonus`.
fn volume_bonus(count: u64, max_bonus: u32) -> u32 {
    if count <= 1 {
        return 0;
    }
    let raw = (count as f64).log10() * 12.0;
    let raw = raw.round().max(0.0) as u32;
    raw.min(max_bonus)
}

fn misconfig_note(rec: &Record) -> String {
    let mut s = String::from(
        "Authentication succeeded but did not align with the From domain — almost always \
         your own service with a DKIM-alignment or SPF-include gap.",
    );
    let domains = rec.dkim_domains();
    if !domains.is_empty() {
        s.push_str(&format!(" DKIM signing domain(s): {}.", domains.join(", ")));
    }
    s
}

/// Classify a single record against the monitored organisational domain.
#[must_use]
pub fn classify_record(rec: &Record, org_domain: &str) -> Assessment {
    let count = rec.count;
    let dmarc_pass = rec.dmarc_pass();
    let raw_dkim = rec.raw_dkim_pass();
    let raw_spf = rec.raw_spf_pass();

    let (category, mut severity, note) = if dmarc_pass {
        (
            Category::AuthorizedLegit,
            0u32,
            "Authenticated and DMARC-aligned — a legitimate, authorised sender.".to_string(),
        )
    } else if raw_dkim || raw_spf {
        (
            Category::MisconfiguredLegit,
            40 + volume_bonus(count, 15),
            misconfig_note(rec),
        )
    } else if rec.spf_hardfail() || rec.dkim_hardfail() {
        (
            Category::LikelySpoofing,
            (72 + volume_bonus(count, 24) + 4).min(100),
            "Unauthenticated mail with an explicit SPF/DKIM failure — probable spoofing or \
             impersonation of your domain."
                .to_string(),
        )
    } else {
        (
            Category::Unauthenticated,
            50 + volume_bonus(count, 19),
            "No authentication and no explicit failure — unknown source or forwarder. Review, \
             then authorise (if yours) or prepare to block."
                .to_string(),
        )
    };

    // Mail whose From is your own domain and which is unauthenticated is the
    // clearest abuse signal; nudge spoofing severity up a touch.
    if category == Category::LikelySpoofing && from_aligned(&rec.header_from, org_domain) {
        severity = (severity + 2).min(100);
    }

    Assessment {
        source_ip: rec.source_ip.clone(),
        count,
        category,
        severity,
        disposition: rec.disposition.clone(),
        header_from: rec.header_from.clone(),
        eval_dkim: rec.eval_dkim,
        eval_spf: rec.eval_spf,
        raw_dkim_pass: raw_dkim,
        raw_spf_pass: raw_spf,
        dkim_domains: rec.dkim_domains(),
        note,
    }
}

fn merge_assessment(into: &mut Assessment, other: &Assessment) {
    into.count += other.count;
    into.raw_dkim_pass |= other.raw_dkim_pass;
    into.raw_spf_pass |= other.raw_spf_pass;
    if other.severity > into.severity {
        into.severity = other.severity;
        into.category = other.category;
        into.note = other.note.clone();
        into.disposition = other.disposition.clone();
        into.eval_dkim = other.eval_dkim;
        into.eval_spf = other.eval_spf;
        into.header_from = other.header_from.clone();
    }
    for d in &other.dkim_domains {
        if !into.dkim_domains.contains(d) {
            into.dkim_domains.push(d.clone());
        }
    }
    into.dkim_domains.sort();
    into.dkim_domains.dedup();
}

/// Analyse one report.
#[must_use]
pub fn analyze(report: &Report) -> Analysis {
    analyze_many(std::slice::from_ref(report))
}

/// Analyse a run of one or more reports for the same domain, aggregating by IP.
#[must_use]
pub fn analyze_many(reports: &[Report]) -> Analysis {
    analyze_with(reports, &[], &HashMap::new())
}

/// Analyse with a trusted-forwarder allowlist and (optionally) resolved PTRs.
/// Allowlisted sources are reclassified as `trusted-forwarder` (severity 0).
#[must_use]
pub fn analyze_with(
    reports: &[Report],
    allowlist: &[AllowEntry],
    ptr_map: &HashMap<String, String>,
) -> Analysis {
    let domain = reports
        .iter()
        .map(|r| r.policy.domain.clone())
        .find(|d| !d.is_empty())
        .unwrap_or_default();

    let mut reporters: Vec<String> = reports
        .iter()
        .map(|r| r.org_name.clone())
        .filter(|s| !s.is_empty())
        .collect();
    reporters.sort();
    reporters.dedup();

    let date_begin = reports
        .iter()
        .map(|r| r.date_begin)
        .filter(|&t| t > 0)
        .min()
        .unwrap_or(0);
    let date_end = reports.iter().map(|r| r.date_end).max().unwrap_or(0);
    let policy_p = reports
        .iter()
        .find_map(|r| r.policy.p.clone())
        .unwrap_or_else(|| "none".to_string());

    let mut by_ip: HashMap<String, Assessment> = HashMap::new();
    for report in reports {
        let dom = if report.policy.domain.is_empty() {
            domain.as_str()
        } else {
            report.policy.domain.as_str()
        };
        for rec in &report.records {
            let mut assessment = classify_record(rec, dom);
            apply_allowlist(&mut assessment, rec, allowlist, ptr_map);
            by_ip
                .entry(assessment.source_ip.clone())
                .and_modify(|existing| merge_assessment(existing, &assessment))
                .or_insert(assessment);
        }
    }

    let mut assessments: Vec<Assessment> = by_ip.into_values().collect();
    assessments.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.count.cmp(&a.count))
            .then(a.source_ip.cmp(&b.source_ip))
    });

    let mut authenticated_messages = 0;
    let mut misconfigured_messages = 0;
    let mut unauthenticated_messages = 0;
    let mut spoofing_messages = 0;
    let mut trusted_messages = 0;
    for a in &assessments {
        match a.category {
            Category::AuthorizedLegit => authenticated_messages += a.count,
            Category::MisconfiguredLegit => misconfigured_messages += a.count,
            Category::Unauthenticated => unauthenticated_messages += a.count,
            Category::LikelySpoofing => spoofing_messages += a.count,
            Category::TrustedForwarder => trusted_messages += a.count,
        }
    }
    let total_messages = assessments.iter().map(|a| a.count).sum();
    let max_severity = assessments.iter().map(|a| a.severity).max().unwrap_or(0);

    let recommendations = build_recommendations(&policy_p, &assessments, authenticated_messages);

    Analysis {
        domain,
        reporters,
        date_begin,
        date_end,
        policy_p,
        total_messages,
        authenticated_messages,
        misconfigured_messages,
        unauthenticated_messages,
        spoofing_messages,
        trusted_messages,
        max_severity,
        assessments,
        recommendations,
    }
}

/// Override an assessment to `trusted-forwarder` if it matches the allowlist.
fn apply_allowlist(
    assessment: &mut Assessment,
    rec: &Record,
    allowlist: &[AllowEntry],
    ptr_map: &HashMap<String, String>,
) {
    if allowlist.is_empty() {
        return;
    }
    let domains = allowlist::candidate_domains(rec);
    let ptr = ptr_map.get(&rec.source_ip).map(String::as_str);
    if let Some(entry) = allowlist::find_match(allowlist, &rec.source_ip, &domains, ptr) {
        assessment.category = Category::TrustedForwarder;
        assessment.severity = 0;
        let label = if entry.note.is_empty() {
            "trusted forwarder".to_string()
        } else {
            entry.note.clone()
        };
        assessment.note =
            format!("Allowlisted ({label}) — trusted forwarder, not counted as abuse.");
    }
}

fn build_recommendations(
    policy_p: &str,
    assessments: &[Assessment],
    authenticated_messages: u64,
) -> Vec<String> {
    let mut recs = Vec::new();
    let by = |cat: Category| -> Vec<&Assessment> {
        assessments.iter().filter(|a| a.category == cat).collect()
    };

    let spoof = by(Category::LikelySpoofing);
    if !spoof.is_empty() {
        let top: Vec<String> = spoof
            .iter()
            .take(5)
            .map(|a| format!("{} ({} msgs)", a.source_ip, a.count))
            .collect();
        recs.push(format!(
            "Likely spoofing from {} source(s). Top offenders: {}. Investigate and consider \
             blocklisting at your perimeter.",
            spoof.len(),
            top.join(", ")
        ));
        if policy_p.eq_ignore_ascii_case("none") {
            recs.push(
                "Your published policy is p=none, so spoofed mail is observed but not blocked. \
                 Once every legitimate sender is DMARC-aligned, move to p=quarantine, then \
                 p=reject."
                    .to_string(),
            );
        }
    }

    let misconfig = by(Category::MisconfiguredLegit);
    if !misconfig.is_empty() {
        let mut doms: Vec<String> = misconfig
            .iter()
            .flat_map(|a| a.dkim_domains.clone())
            .collect();
        doms.sort();
        doms.dedup();
        let detail = if doms.is_empty() {
            String::new()
        } else {
            format!(" Signing domain(s) seen: {}.", doms.join(", "))
        };
        recs.push(format!(
            "{} legitimate-looking source(s) fail DMARC alignment — fix DKIM alignment or SPF \
             includes so your own mail passes.{detail}",
            misconfig.len()
        ));
    }

    let unauth = by(Category::Unauthenticated);
    if !unauth.is_empty() {
        recs.push(format!(
            "{} unauthenticated source(s) with no clear forgery signal (forwarders or \
             not-yet-authorised services). Review; sustained high volume should be escalated.",
            unauth.len()
        ));
    }

    let trusted = by(Category::TrustedForwarder);
    if !trusted.is_empty() {
        let ips: Vec<String> = trusted
            .iter()
            .take(5)
            .map(|a| a.source_ip.clone())
            .collect();
        recs.push(format!(
            "{} allowlisted trusted-forwarder source(s) ({}) — excluded from abuse counts and \
             alerts.",
            trusted.len(),
            ips.join(", ")
        ));
    }

    if spoof.is_empty() && misconfig.is_empty() {
        recs.push(format!(
            "No abuse or misconfiguration detected this period — {authenticated_messages} \
             authenticated message(s)."
        ));
    }

    recs
}
