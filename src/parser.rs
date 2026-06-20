//! DMARC aggregate report parser.
//!
//! Accepts raw XML, gzip (`.gz`) or zip (`.zip`) container bytes and is tolerant
//! of vendor quirks and XML namespaces: every element is matched by its *local*
//! name, case-insensitively, so `<feedback>`, `<ns:feedback>` and a default
//! `xmlns=...` all parse the same way.
//!
//! Parsing never panics on missing/extra fields; absent values fall back to
//! sensible defaults and unknown auth strings become [`AuthResult::Unknown`].

use std::io::Read;
use std::path::Path;

use anyhow::{anyhow, Context, Result};
use roxmltree::{Document, Node};

use crate::model::{AuthResult, DkimAuth, PolicyPublished, Record, Report, SpfAuth};

/// Parse a byte buffer that may be raw XML, gzip, or a zip archive.
///
/// A zip may legitimately contain several reports, so a `Vec` is returned.
pub fn parse_bytes(data: &[u8]) -> Result<Vec<Report>> {
    if has_prefix(data, b"PK\x03\x04") || has_prefix(data, b"PK\x05\x06") {
        parse_zip(data)
    } else if has_prefix(data, &[0x1f, 0x8b]) {
        let xml = gunzip(data).context("gunzip DMARC report")?;
        Ok(vec![parse_report_bytes(&xml)?])
    } else {
        Ok(vec![parse_report_bytes(data)?])
    }
}

/// Parse a report straight from a path (`.xml`, `.gz`, or `.zip`).
pub fn parse_file<P: AsRef<Path>>(path: P) -> Result<Vec<Report>> {
    let data = std::fs::read(path.as_ref())
        .with_context(|| format!("reading {}", path.as_ref().display()))?;
    parse_bytes(&data)
}

fn parse_zip(data: &[u8]) -> Result<Vec<Report>> {
    let reader = std::io::Cursor::new(data);
    let mut archive = zip::ZipArchive::new(reader).context("opening zip archive")?;
    let mut reports = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_ascii_lowercase();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;
        if name.ends_with(".gz") {
            let xml = gunzip(&buf)?;
            reports.push(parse_report_bytes(&xml)?);
        } else if name.ends_with(".xml") || looks_like_xml(&buf) {
            reports.push(parse_report_bytes(&buf)?);
        }
    }
    if reports.is_empty() {
        return Err(anyhow!("zip archive contained no DMARC XML"));
    }
    Ok(reports)
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

fn parse_report_bytes(bytes: &[u8]) -> Result<Report> {
    let text = decode_text(bytes);
    parse_report_xml(&text)
}

fn parse_report_xml(text: &str) -> Result<Report> {
    let doc = Document::parse(text).context("parsing DMARC aggregate XML")?;
    let root = doc.root_element();

    let meta = first_child(root, "report_metadata");
    let org_name = meta
        .and_then(|m| child_text(m, "org_name"))
        .unwrap_or_default();
    let org_email = meta
        .and_then(|m| child_text(m, "email"))
        .unwrap_or_default();
    let report_id = meta
        .and_then(|m| child_text(m, "report_id"))
        .unwrap_or_default();
    let (date_begin, date_end) = meta
        .and_then(|m| first_child(m, "date_range"))
        .map(|dr| {
            (
                child_text(dr, "begin")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
                child_text(dr, "end")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
            )
        })
        .unwrap_or((0, 0));

    let policy = parse_policy(root);
    let records = children_named(root, "record")
        .into_iter()
        .map(parse_record)
        .collect();

    Ok(Report {
        org_name,
        org_email,
        report_id,
        date_begin,
        date_end,
        policy,
        records,
    })
}

fn parse_policy(root: Node) -> PolicyPublished {
    let p = first_child(root, "policy_published");
    let g = |name: &str| p.and_then(|n| child_text(n, name));
    PolicyPublished {
        domain: g("domain").unwrap_or_default(),
        adkim: g("adkim"),
        aspf: g("aspf"),
        p: g("p"),
        sp: g("sp"),
        np: g("np"),
        pct: g("pct").and_then(|s| s.parse().ok()),
    }
}

fn parse_record(rec: Node) -> Record {
    let row = first_child(rec, "row");
    let source_ip = row
        .and_then(|r| child_text(r, "source_ip"))
        .unwrap_or_default();
    let count = row
        .and_then(|r| child_text(r, "count"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let pe = row.and_then(|r| first_child(r, "policy_evaluated"));
    let disposition = pe
        .and_then(|n| child_text(n, "disposition"))
        .unwrap_or_else(|| "none".to_string());
    let eval_dkim = pe
        .and_then(|n| child_text(n, "dkim"))
        .map_or(AuthResult::None, |s| AuthResult::parse(&s));
    let eval_spf = pe
        .and_then(|n| child_text(n, "spf"))
        .map_or(AuthResult::None, |s| AuthResult::parse(&s));
    let reasons = pe
        .map(|n| {
            children_named(n, "reason")
                .into_iter()
                .filter_map(|r| child_text(r, "type"))
                .collect()
        })
        .unwrap_or_default();

    let ids = first_child(rec, "identifiers");
    let header_from = ids
        .and_then(|n| child_text(n, "header_from"))
        .unwrap_or_default();
    let envelope_from = ids.and_then(|n| child_text(n, "envelope_from"));

    let ar = first_child(rec, "auth_results");
    let auth_dkim = ar
        .map(|n| {
            children_named(n, "dkim")
                .into_iter()
                .map(|d| DkimAuth {
                    domain: child_text(d, "domain").unwrap_or_default(),
                    selector: child_text(d, "selector"),
                    result: child_text(d, "result")
                        .map_or(AuthResult::Unknown, |s| AuthResult::parse(&s)),
                })
                .collect()
        })
        .unwrap_or_default();
    let auth_spf = ar
        .map(|n| {
            children_named(n, "spf")
                .into_iter()
                .map(|s| SpfAuth {
                    domain: child_text(s, "domain").unwrap_or_default(),
                    scope: child_text(s, "scope"),
                    result: child_text(s, "result")
                        .map_or(AuthResult::Unknown, |r| AuthResult::parse(&r)),
                })
                .collect()
        })
        .unwrap_or_default();

    Record {
        source_ip,
        count,
        disposition,
        eval_dkim,
        eval_spf,
        reasons,
        header_from,
        envelope_from,
        auth_dkim,
        auth_spf,
    }
}

// --- small XML helpers (namespace- and case-tolerant) ---------------------

fn local_eq(node: Node, name: &str) -> bool {
    node.tag_name().name().eq_ignore_ascii_case(name)
}

fn first_child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    node.children()
        .find(|c| c.is_element() && local_eq(*c, name))
}

fn children_named<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Vec<Node<'a, 'i>> {
    node.children()
        .filter(|c| c.is_element() && local_eq(*c, name))
        .collect()
}

fn child_text(node: Node, name: &str) -> Option<String> {
    first_child(node, name)
        .and_then(|n| n.text())
        .map(|t| t.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn decode_text(bytes: &[u8]) -> String {
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(body).into_owned()
}

fn has_prefix(data: &[u8], prefix: &[u8]) -> bool {
    data.len() >= prefix.len() && &data[..prefix.len()] == prefix
}

fn looks_like_xml(buf: &[u8]) -> bool {
    buf.iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| *b == b'<')
}
