//! Rendering: a dark, self-contained, sortable HTML report plus Markdown and
//! CSV. All three are summary-first: "who is abusing the domain" and "what to
//! be prepared for" come before the full per-source table.

use std::fmt::Write as _;

use crate::classify::{Analysis, Assessment, Category};
use crate::model::AuthResult;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn ar(a: AuthResult) -> &'static str {
    match a {
        AuthResult::Pass => "pass",
        AuthResult::Fail => "fail",
        AuthResult::Neutral => "neutral",
        AuthResult::Softfail => "softfail",
        AuthResult::Temperror => "temperror",
        AuthResult::Permerror => "permerror",
        AuthResult::None => "none",
        AuthResult::Unknown => "?",
    }
}

fn yn(b: bool) -> &'static str {
    if b {
        "pass"
    } else {
        "—"
    }
}

fn fmt_ts(secs: i64) -> String {
    if secs <= 0 {
        return "—".to_string();
    }
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| secs.to_string())
}

fn sev_class(sev: u32) -> &'static str {
    if sev >= crate::ALERT_THRESHOLD {
        "sev-high"
    } else if sev >= 40 {
        "sev-mid"
    } else {
        "sev-low"
    }
}

/// Sources worth surfacing first: spoofing and unauthenticated, worst first.
fn abusers(a: &Analysis) -> Vec<&Assessment> {
    a.assessments
        .iter()
        .filter(|x| {
            matches!(
                x.category,
                Category::LikelySpoofing | Category::Unauthenticated
            )
        })
        .collect()
}

/// Render the dark, self-contained, sortable HTML report.
#[must_use]
pub fn render_html(a: &Analysis, generated_at: i64) -> String {
    let mut s = String::new();
    s.push_str(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DMARC report</title>
<style>
:root{
  --bg:#0d1117; --panel:#161b22; --panel2:#1c2230; --line:#2b3340;
  --fg:#e6edf3; --muted:#9aa7b4; --accent:#58a6ff;
  --high:#ff6b6b; --mid:#e3b341; --low:#3fb950;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
  font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:22px;margin:0 0 4px}
h2{font-size:16px;margin:30px 0 10px;color:var(--fg)}
.sub{color:var(--muted);margin:0 0 18px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card .v{font-size:24px;font-weight:600;margin-top:4px}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line)}
.authorized-legit{color:var(--low)}
.misconfigured-legit{color:var(--mid)}
.unauthenticated{color:#c9a0ff}
.likely-spoofing{color:var(--high)}
.trusted-forwarder{color:var(--accent)}
.sev-high{color:var(--high);font-weight:700}
.sev-mid{color:var(--mid);font-weight:600}
.sev-low{color:var(--low)}
table{border-collapse:collapse;width:100%;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:9px 11px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--panel2);color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.03em;cursor:pointer;user-select:none;white-space:nowrap}
th:hover{color:var(--fg)}
tr:last-child td{border-bottom:none}
td.num{font-variant-numeric:tabular-nums}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.recs{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:6px 18px}
.recs li{margin:10px 0}
.empty{color:var(--muted);font-style:italic;padding:12px 2px}
footer{color:var(--muted);font-size:12px;margin-top:34px;border-top:1px solid var(--line);padding-top:12px}
.note{color:var(--muted);font-size:13px}
</style>
</head>
<body><div class="wrap">
"#,
    );

    // Header.
    let _ = writeln!(
        s,
        "<h1>DMARC report — <code>{domain}</code></h1>\n<p class=\"sub\">Window {begin} → {end} · reporters: {reporters} · published policy <code>p={policy}</code></p>",
        domain = esc(&a.domain),
        begin = fmt_ts(a.date_begin),
        end = fmt_ts(a.date_end),
        reporters = esc(&if a.reporters.is_empty() {
            "—".to_string()
        } else {
            a.reporters.join(", ")
        }),
        policy = esc(&a.policy_p),
    );

    // Summary cards.
    let pass_pct = (a.pass_rate() * 100.0).round() as u32;
    s.push_str("<div class=\"cards\">\n");
    card(&mut s, "Messages", &a.total_messages.to_string());
    card(&mut s, "Authenticated", &format!("{pass_pct}%"));
    card(&mut s, "Spoofing msgs", &a.spoofing_messages.to_string());
    card(
        &mut s,
        "Spoofing sources",
        &a.spoofing_sources().to_string(),
    );
    let _ = writeln!(
        s,
        "<div class=\"card\"><div class=\"k\">Max severity</div><div class=\"v {cls}\">{sev}</div></div>",
        cls = sev_class(a.max_severity),
        sev = a.max_severity
    );
    s.push_str("</div>\n");

    // Who is abusing the domain.
    s.push_str("<h2>Who is abusing the domain</h2>\n");
    let ab = abusers(a);
    if ab.is_empty() {
        s.push_str("<p class=\"empty\">No spoofing or unauthenticated sources this period.</p>\n");
    } else {
        s.push_str("<table><thead><tr><th data-type=\"num\">Severity</th><th>Category</th><th>Source IP</th><th data-type=\"num\">Messages</th><th>From</th><th>Disposition</th><th>Why</th></tr></thead><tbody>\n");
        for x in &ab {
            row_abuser(&mut s, x);
        }
        s.push_str("</tbody></table>\n");
    }

    // What to be prepared for.
    s.push_str("<h2>What to be prepared for</h2>\n<ul class=\"recs\">\n");
    if a.recommendations.is_empty() {
        s.push_str("<li class=\"empty\">Nothing actionable.</li>\n");
    } else {
        for r in &a.recommendations {
            let _ = writeln!(s, "<li>{}</li>", esc(r));
        }
    }
    s.push_str("</ul>\n");

    // All sources (sortable).
    s.push_str("<h2>All sources</h2>\n");
    s.push_str("<table id=\"all\"><thead><tr><th data-type=\"num\">Severity</th><th>Category</th><th>Source IP</th><th data-type=\"num\">Messages</th><th>DKIM (eval)</th><th>SPF (eval)</th><th>DKIM raw</th><th>SPF raw</th><th>From</th><th>Disposition</th></tr></thead><tbody>\n");
    for x in &a.assessments {
        row_all(&mut s, x);
    }
    s.push_str("</tbody></table>\n");

    let _ = writeln!(
        s,
        "<footer>Generated {gen} by dmarc-monitor (Rust). File-based, no database. Alerts fire only at severity ≥ {thr}.</footer>",
        gen = fmt_ts(generated_at),
        thr = crate::ALERT_THRESHOLD
    );

    // Minimal, dependency-free column sorter.
    s.push_str(
        r#"<script>
document.querySelectorAll('table th').forEach(function(th,idx){
  th.addEventListener('click',function(){
    var table=th.closest('table'), tb=table.tList=table.querySelector('tbody');
    var rows=Array.prototype.slice.call(tb.querySelectorAll('tr'));
    var numeric=th.getAttribute('data-type')==='num';
    var ci=Array.prototype.indexOf.call(th.parentNode.children,th);
    var asc=th.__asc=!th.__asc;
    rows.sort(function(a,b){
      var x=a.children[ci].getAttribute('data-sort')||a.children[ci].textContent.trim();
      var y=b.children[ci].getAttribute('data-sort')||b.children[ci].textContent.trim();
      if(numeric){x=parseFloat(x)||0;y=parseFloat(y)||0;return asc?x-y:y-x;}
      return asc?(x>y?1:x<y?-1:0):(x<y?1:x>y?-1:0);
    });
    rows.forEach(function(r){tb.appendChild(r);});
  });
});
</script>
"#,
    );

    s.push_str("</div></body></html>\n");
    s
}

fn card(s: &mut String, k: &str, v: &str) {
    let _ = writeln!(
        s,
        "<div class=\"card\"><div class=\"k\">{}</div><div class=\"v\">{}</div></div>",
        esc(k),
        esc(v)
    );
}

fn row_abuser(s: &mut String, x: &Assessment) {
    let _ = writeln!(
        s,
        "<tr><td class=\"num {cls}\" data-sort=\"{sev}\">{sev}</td><td><span class=\"pill {cat}\">{cat}</span></td><td><code>{ip}</code></td><td class=\"num\" data-sort=\"{cnt}\">{cnt}</td><td><code>{from}</code></td><td>{disp}</td><td class=\"note\">{note}</td></tr>",
        cls = sev_class(x.severity),
        sev = x.severity,
        cat = x.category.label(),
        ip = esc(&x.source_ip),
        cnt = x.count,
        from = esc(&x.header_from),
        disp = esc(&x.disposition),
        note = esc(&x.note),
    );
}

fn row_all(s: &mut String, x: &Assessment) {
    let _ = writeln!(
        s,
        "<tr><td class=\"num {cls}\" data-sort=\"{sev}\">{sev}</td><td><span class=\"pill {cat}\">{cat}</span></td><td><code>{ip}</code></td><td class=\"num\" data-sort=\"{cnt}\">{cnt}</td><td>{ed}</td><td>{es}</td><td>{rd}</td><td>{rs}</td><td><code>{from}</code></td><td>{disp}</td></tr>",
        cls = sev_class(x.severity),
        sev = x.severity,
        cat = x.category.label(),
        ip = esc(&x.source_ip),
        cnt = x.count,
        ed = ar(x.eval_dkim),
        es = ar(x.eval_spf),
        rd = yn(x.raw_dkim_pass),
        rs = yn(x.raw_spf_pass),
        from = esc(&x.header_from),
        disp = esc(&x.disposition),
    );
}

/// Render a Markdown report (same content, summary-first).
#[must_use]
pub fn render_markdown(a: &Analysis) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "# DMARC report — {}", a.domain);
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "Window **{} → {}** · reporters: {} · published policy `p={}`",
        fmt_ts(a.date_begin),
        fmt_ts(a.date_end),
        if a.reporters.is_empty() {
            "—".to_string()
        } else {
            a.reporters.join(", ")
        },
        a.policy_p
    );
    let _ = writeln!(s);
    let _ = writeln!(
        s,
        "- **Messages:** {}\n- **Authenticated:** {}%\n- **Spoofing messages:** {} from {} source(s)\n- **Misconfigured (your own) messages:** {}\n- **Max severity:** {}{}",
        a.total_messages,
        (a.pass_rate() * 100.0).round() as u32,
        a.spoofing_messages,
        a.spoofing_sources(),
        a.misconfigured_messages,
        a.max_severity,
        if a.alert_worthy() {
            "  ⚠️ alert-worthy"
        } else {
            ""
        }
    );
    let _ = writeln!(s);

    let _ = writeln!(s, "## Who is abusing the domain\n");
    let ab = abusers(a);
    if ab.is_empty() {
        let _ = writeln!(s, "_No spoofing or unauthenticated sources this period._\n");
    } else {
        let _ = writeln!(
            s,
            "| Severity | Category | Source IP | Messages | From | Disposition |"
        );
        let _ = writeln!(s, "|---:|---|---|---:|---|---|");
        for x in &ab {
            let _ = writeln!(
                s,
                "| {} | {} | `{}` | {} | {} | {} |",
                x.severity,
                x.category.label(),
                x.source_ip,
                x.count,
                x.header_from,
                x.disposition
            );
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## What to be prepared for\n");
    if a.recommendations.is_empty() {
        let _ = writeln!(s, "_Nothing actionable._\n");
    } else {
        for r in &a.recommendations {
            let _ = writeln!(s, "- {r}");
        }
        let _ = writeln!(s);
    }

    let _ = writeln!(s, "## All sources\n");
    let _ = writeln!(
        s,
        "| Severity | Category | Source IP | Messages | DKIM (eval) | SPF (eval) | DKIM raw | SPF raw | From | Disposition |"
    );
    let _ = writeln!(s, "|---:|---|---|---:|---|---|---|---|---|---|");
    for x in &a.assessments {
        let _ = writeln!(
            s,
            "| {} | {} | `{}` | {} | {} | {} | {} | {} | {} | {} |",
            x.severity,
            x.category.label(),
            x.source_ip,
            x.count,
            ar(x.eval_dkim),
            ar(x.eval_spf),
            yn(x.raw_dkim_pass),
            yn(x.raw_spf_pass),
            x.header_from,
            x.disposition
        );
    }
    s
}

/// Render CSV, one row per source.
#[must_use]
pub fn render_csv(a: &Analysis) -> String {
    let mut s = String::new();
    s.push_str("source_ip,category,severity,messages,eval_dkim,eval_spf,raw_dkim_pass,raw_spf_pass,header_from,disposition,dkim_domains\n");
    for x in &a.assessments {
        let _ = writeln!(
            s,
            "{},{},{},{},{},{},{},{},{},{},{}",
            csv(&x.source_ip),
            x.category.label(),
            x.severity,
            x.count,
            ar(x.eval_dkim),
            ar(x.eval_spf),
            x.raw_dkim_pass,
            x.raw_spf_pass,
            csv(&x.header_from),
            csv(&x.disposition),
            csv(&x.dkim_domains.join(" "))
        );
    }
    s
}

fn csv(field: &str) -> String {
    if field.contains([',', '"', '\n']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}
