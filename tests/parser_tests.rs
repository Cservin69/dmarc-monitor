//! Parser tests: the synthetic sample report plus namespace-prefixed, gzip,
//! and zip variants. All data is synthetic (example.com / TEST-NET ranges).

use dmarc_monitor::model::AuthResult;
use dmarc_monitor::parser;

const SAMPLE: &str = include_str!("fixtures/sample_report.xml");

#[test]
fn parses_sample_report() {
    let reports = parser::parse_bytes(SAMPLE.as_bytes()).expect("parse sample report");
    assert_eq!(reports.len(), 1);
    let r = &reports[0];
    assert_eq!(r.org_name, "reporter.example");
    assert_eq!(r.org_email, "dmarc@reporter.example");
    assert_eq!(r.report_id, "sample-report-0001");
    assert_eq!(r.date_begin, 1_700_000_000);
    assert_eq!(r.date_end, 1_700_086_399);
    assert_eq!(r.policy.domain, "example.com");
    assert_eq!(r.policy.p.as_deref(), Some("none"));
    assert_eq!(r.policy.adkim.as_deref(), Some("r"));
    assert_eq!(r.policy.pct, Some(100));

    assert_eq!(r.records.len(), 1);
    let rec = &r.records[0];
    assert_eq!(rec.source_ip, "203.0.113.11");
    assert_eq!(rec.count, 2);
    assert_eq!(rec.disposition, "none");
    assert_eq!(rec.eval_dkim, AuthResult::Pass);
    assert_eq!(rec.eval_spf, AuthResult::Pass);
    assert!(rec.dmarc_pass());
    assert_eq!(rec.header_from, "example.com");
    assert_eq!(rec.auth_dkim.len(), 1);
    assert_eq!(rec.auth_dkim[0].selector.as_deref(), Some("sel1"));
    assert!(rec.raw_spf_pass());
}

#[test]
fn namespace_and_prefix_tolerant() {
    let xml = r#"<?xml version="1.0"?>
<ns0:feedback xmlns:ns0="http://dmarc.org/dmarc-xml/0.1">
  <ns0:report_metadata><ns0:org_name>reporter.example</ns0:org_name><ns0:report_id>ns-1</ns0:report_id>
    <ns0:date_range><ns0:begin>1</ns0:begin><ns0:end>2</ns0:end></ns0:date_range></ns0:report_metadata>
  <ns0:policy_published><ns0:domain>example.com</ns0:domain><ns0:p>quarantine</ns0:p></ns0:policy_published>
  <ns0:record><ns0:row><ns0:source_ip>198.51.100.7</ns0:source_ip><ns0:count>5</ns0:count>
    <ns0:policy_evaluated><ns0:disposition>none</ns0:disposition><ns0:dkim>pass</ns0:dkim><ns0:spf>pass</ns0:spf></ns0:policy_evaluated></ns0:row>
    <ns0:identifiers><ns0:header_from>example.com</ns0:header_from></ns0:identifiers>
    <ns0:auth_results><ns0:dkim><ns0:domain>example.com</ns0:domain><ns0:result>pass</ns0:result></ns0:dkim></ns0:auth_results></ns0:record>
</ns0:feedback>"#;
    let reports = parser::parse_bytes(xml.as_bytes()).expect("parse namespaced report");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].policy.domain, "example.com");
    assert_eq!(reports[0].policy.p.as_deref(), Some("quarantine"));
    assert_eq!(reports[0].records[0].source_ip, "198.51.100.7");
    assert!(reports[0].records[0].dmarc_pass());
}

#[test]
fn parses_gzip_container() {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(SAMPLE.as_bytes()).unwrap();
    let gz = encoder.finish().unwrap();

    let reports = parser::parse_bytes(&gz).expect("parse gzip report");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].org_name, "reporter.example");
}

#[test]
fn parses_zip_container() {
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;

    let mut buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut buf));
        writer
            .start_file(
                "reporter.example!example.com!1700000000!1700086399.xml",
                SimpleFileOptions::default(),
            )
            .unwrap();
        writer.write_all(SAMPLE.as_bytes()).unwrap();
        writer.finish().unwrap();
    }

    let reports = parser::parse_bytes(&buf).expect("parse zip report");
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].records[0].source_ip, "203.0.113.11");
}

#[test]
fn unknown_bytes_fail_cleanly() {
    assert!(parser::parse_bytes(b"not xml at all").is_err());
}
