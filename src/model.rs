//! Data model for DMARC aggregate (RUA) reports — RFC 7489 Appendix C.
//!
//! The structures here are deliberately tolerant: optional fields stay
//! `Option`, unknown auth results degrade to [`AuthResult::Unknown`] rather than
//! failing the parse, and a single record may carry several DKIM/SPF auth lines.

use serde::{Deserialize, Serialize};

/// A single parsed DMARC aggregate report (`<feedback>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Reporting organisation, e.g. `reporter.example`.
    pub org_name: String,
    /// Reporting organisation contact address.
    pub org_email: String,
    /// Report id, unique per reporter+window. Used for idempotency.
    pub report_id: String,
    /// Start of the report window (Unix seconds, UTC).
    pub date_begin: i64,
    /// End of the report window (Unix seconds, UTC).
    pub date_end: i64,
    /// The DMARC policy the reporter saw published for the domain.
    pub policy: PolicyPublished,
    /// One entry per distinct sending source / auth outcome.
    pub records: Vec<Record>,
}

impl Report {
    /// Total message volume covered by this report (sum of record counts).
    #[must_use]
    pub fn total_messages(&self) -> u64 {
        self.records.iter().map(|r| r.count).sum()
    }
}

/// The published DMARC policy block (`<policy_published>`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyPublished {
    /// The domain the policy applies to.
    pub domain: String,
    /// DKIM alignment mode (`r` relaxed / `s` strict).
    pub adkim: Option<String>,
    /// SPF alignment mode (`r` relaxed / `s` strict).
    pub aspf: Option<String>,
    /// Requested policy (`none` / `quarantine` / `reject`).
    pub p: Option<String>,
    /// Subdomain policy.
    pub sp: Option<String>,
    /// Policy for non-existent subdomains.
    pub np: Option<String>,
    /// Percentage of mail the policy is applied to.
    pub pct: Option<u32>,
}

/// Result of an authentication check. Used both for the DMARC-evaluated
/// (post-alignment) verdict and for the raw SPF/DKIM auth results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthResult {
    Pass,
    Fail,
    Neutral,
    Softfail,
    Temperror,
    Permerror,
    None,
    /// Anything we did not recognise — kept rather than discarded.
    Unknown,
}

impl AuthResult {
    /// Parse a textual auth result, case- and whitespace-insensitively.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "pass" => Self::Pass,
            "fail" => Self::Fail,
            "neutral" => Self::Neutral,
            "softfail" => Self::Softfail,
            "temperror" | "error" => Self::Temperror,
            "permerror" => Self::Permerror,
            "none" | "" => Self::None,
            _ => Self::Unknown,
        }
    }

    /// True only for an explicit `pass`.
    #[must_use]
    pub fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }

    /// True for an explicit hard `fail` (an affirmative "not authorised"
    /// signal, distinct from `neutral`/`none`/`softfail`).
    #[must_use]
    pub fn is_hardfail(self) -> bool {
        matches!(self, Self::Fail)
    }
}

/// One `<record>`: a sending source and its evaluated + raw auth results.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    /// Sending IP address (as reported, v4 or v6).
    pub source_ip: String,
    /// Message volume from this source in this window.
    pub count: u64,
    /// Disposition the receiver applied (`none` / `quarantine` / `reject`).
    pub disposition: String,
    /// DMARC-evaluated DKIM result (already alignment-aware).
    pub eval_dkim: AuthResult,
    /// DMARC-evaluated SPF result (already alignment-aware).
    pub eval_spf: AuthResult,
    /// Policy-override reason types, if the receiver overrode policy.
    pub reasons: Vec<String>,
    /// `From:` header domain the receiver saw.
    pub header_from: String,
    /// Envelope-from (MAIL FROM) domain, if reported.
    pub envelope_from: Option<String>,
    /// Raw DKIM auth results (pre-alignment), one per signature.
    pub auth_dkim: Vec<DkimAuth>,
    /// Raw SPF auth results (pre-alignment).
    pub auth_spf: Vec<SpfAuth>,
}

impl Record {
    /// DMARC passes when at least one aligned mechanism passes.
    #[must_use]
    pub fn dmarc_pass(&self) -> bool {
        self.eval_dkim.is_pass() || self.eval_spf.is_pass()
    }

    /// Any raw DKIM signature verified (regardless of alignment).
    #[must_use]
    pub fn raw_dkim_pass(&self) -> bool {
        self.auth_dkim.iter().any(|d| d.result.is_pass())
    }

    /// Any raw SPF check passed (regardless of alignment).
    #[must_use]
    pub fn raw_spf_pass(&self) -> bool {
        self.auth_spf.iter().any(|s| s.result.is_pass())
    }

    /// SPF explicitly hard-failed — the domain's SPF record says this IP is
    /// not authorised. A strong forgery signal.
    #[must_use]
    pub fn spf_hardfail(&self) -> bool {
        self.auth_spf.iter().any(|s| s.result.is_hardfail())
    }

    /// DKIM explicitly failed verification.
    #[must_use]
    pub fn dkim_hardfail(&self) -> bool {
        self.auth_dkim.iter().any(|d| d.result.is_hardfail())
    }

    /// Distinct DKIM signing domains seen (for misconfiguration hints).
    #[must_use]
    pub fn dkim_domains(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .auth_dkim
            .iter()
            .filter(|d| !d.domain.is_empty())
            .map(|d| match &d.selector {
                Some(sel) if !sel.is_empty() => format!("{}#{sel}", d.domain),
                _ => d.domain.clone(),
            })
            .collect();
        v.sort();
        v.dedup();
        v
    }
}

/// A raw DKIM authentication result line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DkimAuth {
    pub domain: String,
    pub selector: Option<String>,
    pub result: AuthResult,
}

/// A raw SPF authentication result line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpfAuth {
    pub domain: String,
    pub scope: Option<String>,
    pub result: AuthResult,
}

/// True when `from_domain` is equal to, or a subdomain of, the monitored
/// `org_domain` (organisational-domain alignment, case-insensitive).
#[must_use]
pub fn from_aligned(from_domain: &str, org_domain: &str) -> bool {
    let f = from_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let d = org_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || f.is_empty() {
        return false;
    }
    f == d || f.ends_with(&format!(".{d}"))
}
