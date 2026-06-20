//! Trusted-forwarder allowlist matching (pure; no I/O).
//!
//! A source matches an [`AllowEntry`] if **any** of its non-empty fields match:
//! the source IP (exact or IPv4 CIDR), the sending/transport domain (envelope
//! or SPF/DKIM auth domain, exact or subdomain), or the reverse-DNS PTR host.
//! Matching sources are reclassified by [`crate::classify`] as
//! `trusted-forwarder` — severity 0, never alerted, not counted as spoofing.

use std::net::Ipv4Addr;
use std::str::FromStr;

use crate::config::AllowEntry;
use crate::model::{from_aligned, Record};

/// Transport/authentication domains for a record (NOT the spoofable header
/// From): envelope-from plus the SPF and DKIM auth domains.
#[must_use]
pub fn candidate_domains(rec: &Record) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(env) = &rec.envelope_from {
        push_domain(&mut out, env);
    }
    for spf in &rec.auth_spf {
        push_domain(&mut out, &spf.domain);
    }
    for dkim in &rec.auth_dkim {
        push_domain(&mut out, &dkim.domain);
    }
    out
}

fn push_domain(out: &mut Vec<String>, value: &str) {
    let normalized = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if !normalized.is_empty() && !out.contains(&normalized) {
        out.push(normalized);
    }
}

/// Host match: equal, or `host` is a subdomain of `pattern` (case-insensitive).
#[must_use]
pub fn host_matches(host: &str, pattern: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || p.is_empty() {
        return false;
    }
    h == p || h.ends_with(&format!(".{p}"))
}

/// IP match: exact string, or membership in an IPv4 CIDR (`a.b.c.d/n`).
#[must_use]
pub fn ip_matches(ip: &str, pattern: &str) -> bool {
    let ip = ip.trim();
    let pattern = pattern.trim();
    if ip.is_empty() || pattern.is_empty() {
        return false;
    }
    if let Some((net, bits)) = pattern.split_once('/') {
        if let (Ok(addr), Ok(network), Ok(prefix)) = (
            Ipv4Addr::from_str(ip),
            Ipv4Addr::from_str(net.trim()),
            bits.trim().parse::<u32>(),
        ) {
            if prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            return (u32::from(addr) & mask) == (u32::from(network) & mask);
        }
        return false;
    }
    ip.eq_ignore_ascii_case(pattern)
}

/// Does this entry match the given source IP / domains / PTR?
#[must_use]
pub fn entry_matches(entry: &AllowEntry, ip: &str, domains: &[String], ptr: Option<&str>) -> bool {
    if !entry.ip.is_empty() && ip_matches(ip, &entry.ip) {
        return true;
    }
    if !entry.domain.is_empty() && domains.iter().any(|d| from_aligned(d, &entry.domain)) {
        return true;
    }
    if !entry.ptr.is_empty() {
        if let Some(host) = ptr {
            if host_matches(host, &entry.ptr) {
                return true;
            }
        }
    }
    false
}

/// First matching allowlist entry, if any.
#[must_use]
pub fn find_match<'a>(
    allowlist: &'a [AllowEntry],
    ip: &str,
    domains: &[String],
    ptr: Option<&str>,
) -> Option<&'a AllowEntry> {
    allowlist
        .iter()
        .find(|entry| entry_matches(entry, ip, domains, ptr))
}

/// True if any entry constrains on PTR (so the pipeline should resolve PTRs).
#[must_use]
pub fn needs_ptr(allowlist: &[AllowEntry]) -> bool {
    allowlist.iter().any(|e| !e.ptr.is_empty())
}
