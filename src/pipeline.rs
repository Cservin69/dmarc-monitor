//! End-to-end orchestration: fetch → detect → parse → archive → classify →
//! report → alert → move-to-Trash, plus the offline `parse` path and the
//! one-off Keychain `clone-credential` flow.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use serde::Deserialize;

use crate::classify::{self, Analysis};
use crate::config::{AllowEntry, Config};
use crate::model::Report;
use crate::persist::{ReportPaths, Store};
use crate::{alert, allowlist, email, imapclient, keychain, parser, report, retention};

/// Options for a live `run`.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    /// Move nothing, send nothing — just fetch, parse, archive and report.
    pub dry_run: bool,
    /// Allow moving processed mails to Trash (also needs `cleanup.enable` off
    /// → this flag flips it on for the run).
    pub enable_cleanup: bool,
    /// Print per-folder and per-message diagnostics.
    pub verbose: bool,
    /// Explicit folders to scan (from `--folder`); empty means use config/auto.
    pub folders: Vec<String>,
    /// Scan every folder on the server (`--all-folders`).
    pub all_folders: bool,
    /// Override IMAP SEARCH criteria (`--search`); else mode-dependent default.
    pub search: Option<String>,
    /// Mask PII (subject, from, filenames) in verbose diagnostics.
    pub redact: bool,
}

/// Per-folder result, for the CLI summary.
#[derive(Debug, Default)]
pub struct FolderStat {
    pub name: String,
    pub total: u32,
    pub matched: usize,
    pub reports: usize,
    pub error: Option<String>,
}

/// What a run did, for the CLI to print.
#[derive(Debug, Default)]
pub struct RunOutcome {
    pub messages_examined: usize,
    pub reports_processed: usize,
    pub analysis: Option<Analysis>,
    pub report_paths: Option<ReportPaths>,
    pub alert_sent: bool,
    pub moved_to_trash: Vec<u32>,
    pub would_move: Vec<u32>,
    pub folders_scanned: Vec<FolderStat>,
    /// The SEARCH criteria actually used (for the diagnostic hint).
    pub search_used: String,
    /// Archive retention prune result for this run.
    pub prune: Option<retention::PruneSummary>,
}

/// Live run: scan the selected folders and process any DMARC reports found.
pub fn run(cfg: &Config, opts: &RunOptions) -> Result<RunOutcome> {
    // One password (Zoho app password) serves IMAP and SMTP.
    let password = keychain::get_password(&cfg.keychain.service, &cfg.smtp.username).context(
        "reading the Zoho password from the Keychain — run `dmarc-monitor clone-credential` first",
    )?;

    let store = Store::new(cfg.data_dir_path())?;
    let mut state = store.load_state()?;

    let mut session = imapclient::connect(&cfg.imap, &password)?;

    // Decide which folders to scan and with what SEARCH criteria.
    let selection = imapclient::FolderSelection {
        cli_folders: &opts.folders,
        config_folders: &cfg.imap.folders,
        all_folders: opts.all_folders,
    };
    let listed = if imapclient::needs_listing(&selection) {
        imapclient::list_folders(&mut session).unwrap_or_default()
    } else {
        Vec::new()
    };
    let folders = imapclient::resolve_folders(&selection, &listed);
    let search = opts.search.clone().unwrap_or_else(|| {
        if imapclient::is_discovery_mode(&selection) {
            "ALL".to_string()
        } else {
            cfg.imap.search.clone()
        }
    });

    if opts.verbose {
        println!(
            "Scanning {} folder(s) with SEARCH {search}: {}",
            folders.len(),
            folders.join(", ")
        );
    }

    let cleanup_live = (cfg.cleanup.enable || opts.enable_cleanup) && !opts.dry_run;

    let mut all_reports: Vec<Report> = Vec::new();
    let mut outcome = RunOutcome {
        search_used: search.clone(),
        ..RunOutcome::default()
    };

    for folder in &folders {
        let scan = match imapclient::scan_folder(&mut session, folder, &search) {
            Ok(scan) => scan,
            Err(err) => {
                let note = first_line(&format!("{err:#}"));
                if opts.verbose {
                    println!("Folder '{folder}': skipped ({note})");
                }
                outcome.folders_scanned.push(FolderStat {
                    name: folder.clone(),
                    error: Some(note),
                    ..FolderStat::default()
                });
                continue;
            }
        };

        if opts.verbose {
            println!(
                "Folder '{}': {} message(s) total, {} matched SEARCH {search}",
                scan.folder, scan.exists_total, scan.matched
            );
        }

        let mut folder_reports = 0usize;
        let mut uids_to_move: Vec<u32> = Vec::new();

        for msg in &scan.messages {
            outcome.messages_examined += 1;
            let parsed = email::parse_email(&msg.raw);
            let exam = email::examine_email(&parsed);
            if opts.verbose {
                println!(
                    "{}",
                    email::format_message_diag(folder, &parsed, &exam, opts.redact)
                );
            }
            if exam.detected {
                for extracted in exam.reports {
                    ingest(
                        &store,
                        &mut state,
                        cfg,
                        extracted.report,
                        &extracted.raw,
                        extracted.ext,
                        &mut all_reports,
                    )?;
                    folder_reports += 1;
                }
                uids_to_move.push(msg.uid);
                Store::mark_message(&mut state, &format!("{folder}:{}", msg.uid));
            }
        }

        // Move processed mails to Trash within this folder (still selected).
        for uid in uids_to_move {
            if cleanup_live {
                imapclient::move_to_trash(&mut session, uid, &cfg.imap.trash_mailbox)?;
                outcome.moved_to_trash.push(uid);
            } else {
                outcome.would_move.push(uid);
            }
        }

        outcome.folders_scanned.push(FolderStat {
            name: scan.folder,
            total: scan.exists_total,
            matched: scan.matched,
            reports: folder_reports,
            error: None,
        });
    }

    outcome.reports_processed = all_reports.len();

    if !all_reports.is_empty() {
        let ptr_map = resolve_ptrs(&cfg.allowlist, &all_reports);
        let analysis = classify::analyze_with(&all_reports, &cfg.allowlist, &ptr_map);
        let paths = render_and_store(&store, &analysis)?;

        if analysis.max_severity >= cfg.smtp.alert_threshold && !opts.dry_run {
            let subject = alert_subject(&analysis);
            let body = report::render_markdown(&analysis);
            alert::send_alert(&cfg.smtp, &password, &subject, &body)
                .context("sending threat alert")?;
            outcome.alert_sent = true;
        }
        outcome.report_paths = Some(paths);
        outcome.analysis = Some(analysis);
    }

    // Anti-bloat: prune aged archive/report files (counts only in dry-run).
    let prune = retention::prune(
        &cfg.data_dir_path(),
        &cfg.retention,
        SystemTime::now(),
        opts.dry_run,
    );
    if opts.verbose {
        let action = if prune.dry_run {
            "would prune"
        } else {
            "pruned"
        };
        println!(
            "Retention: {action} {} file(s) ({}); data dir now {}.",
            prune.total_removed(),
            retention::human_bytes(prune.bytes_freed),
            retention::human_bytes(prune.data_dir_bytes)
        );
    }
    outcome.prune = Some(prune);

    state.last_run = Some(now());
    store.save_state(&state)?;
    imapclient::logout(&mut session);
    Ok(outcome)
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(160)
        .collect()
}

/// Resolve reverse-DNS (PTR) for each unique source IP — only when the
/// allowlist actually constrains on PTR. Best-effort; failures are ignored.
fn resolve_ptrs(allowlist: &[AllowEntry], reports: &[Report]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if !allowlist::needs_ptr(allowlist) {
        return map;
    }
    let mut ips: Vec<String> = reports
        .iter()
        .flat_map(|r| r.records.iter().map(|rec| rec.source_ip.clone()))
        .collect();
    ips.sort();
    ips.dedup();
    for ip in ips {
        if let Ok(addr) = IpAddr::from_str(&ip) {
            if let Ok(host) = dns_lookup::lookup_addr(&addr) {
                map.insert(ip, host);
            }
        }
    }
    map
}

/// Offline: parse local report files/dirs and render, no IMAP/SMTP.
pub fn parse_paths(cfg: &Config, inputs: &[PathBuf], out_dir: Option<&Path>) -> Result<RunOutcome> {
    let base = out_dir.map_or_else(|| cfg.data_dir_path(), Path::to_path_buf);
    let store = Store::new(&base)?;
    let mut state = store.load_state()?;

    let files = collect_files(inputs)?;
    if files.is_empty() {
        return Err(anyhow!(
            "no .xml/.gz/.zip report files found in the given path(s)"
        ));
    }

    let mut all_reports: Vec<Report> = Vec::new();
    for file in &files {
        let bytes = fs::read(file).with_context(|| format!("reading {}", file.display()))?;
        let reports =
            parser::parse_bytes(&bytes).with_context(|| format!("parsing {}", file.display()))?;
        let ext = detect_ext(&bytes);
        for report in reports {
            ingest(
                &store,
                &mut state,
                cfg,
                report,
                &bytes,
                ext,
                &mut all_reports,
            )?;
        }
    }

    // Offline: honour the IP/domain allowlist (no PTR resolution without network).
    let analysis = classify::analyze_with(&all_reports, &cfg.allowlist, &HashMap::new());
    let paths = render_and_store(&store, &analysis)?;
    store.save_state(&state)?;

    Ok(RunOutcome {
        messages_examined: files.len(),
        reports_processed: all_reports.len(),
        analysis: Some(analysis),
        report_paths: Some(paths),
        ..RunOutcome::default()
    })
}

/// Archive + persist a single report (idempotently) and add it to the batch.
fn ingest(
    store: &Store,
    state: &mut crate::persist::State,
    cfg: &Config,
    mut report: Report,
    raw: &[u8],
    ext: &str,
    batch: &mut Vec<Report>,
) -> Result<()> {
    if report.report_id.is_empty() {
        report.report_id = synth_id(&report);
    }
    let domain = if report.policy.domain.is_empty() {
        cfg.domain.clone()
    } else {
        report.policy.domain.clone()
    };
    if !Store::is_report_processed(state, &report.report_id) {
        store.archive_raw(&domain, report.date_begin, &report.report_id, ext, raw)?;
        store.save_parsed(&report)?;
        Store::mark_report(state, &report.report_id);
    }
    batch.push(report);
    Ok(())
}

fn render_and_store(store: &Store, analysis: &Analysis) -> Result<ReportPaths> {
    let html = report::render_html(analysis, now());
    let md = report::render_markdown(analysis);
    let csv = report::render_csv(analysis);
    store.write_reports(analysis, &html, &md, &csv)
}

/// One-off: clone the SMTP credential out of the source app into our own item.
pub fn clone_credential(
    mut cfg: Config,
    config_path: &Path,
    tenant: Option<&str>,
) -> Result<String> {
    let source_root = cfg.source_dir_path();
    let tenant = resolve_tenant(&source_root, tenant, &cfg.keychain.tenant)?;
    let seller = read_seller(&source_root.join(&tenant).join("seller.toml"))?;

    let username = seller
        .username
        .clone()
        .unwrap_or_else(|| cfg.smtp.username.clone());

    let source_service = cfg.source_service(&tenant);
    let password = keychain::get_password(&source_service, &cfg.keychain.source_account)
        .with_context(|| {
            format!(
                "reading source SMTP password (service={source_service}, account={})",
                cfg.keychain.source_account
            )
        })?;

    keychain::set_password(&cfg.keychain.service, &username, &password)
        .context("storing the password in dmarc-monitor's own Keychain item")?;

    // Adopt the source app's non-secret SMTP settings and remember the tenant.
    if let Some(host) = seller.host {
        cfg.smtp.host = host;
    }
    if let Some(port) = seller.port {
        cfg.smtp.port = port;
    }
    cfg.smtp.username = username.clone();
    if let Some(from) = seller.from {
        cfg.smtp.from = from;
    }
    cfg.keychain.tenant = tenant.clone();

    save_config(&cfg, config_path)?;

    Ok(format!(
        "Cloned SMTP credential for tenant '{tenant}' (user {username}) into Keychain item \
         '{}'. dmarc-monitor now runs standalone — no dependency on the source app at runtime.",
        cfg.keychain.service
    ))
}

/// Resolve which source-app tenant to clone from.
///
/// Precedence: an explicit `--tenant` wins; otherwise the configured default is
/// used as long as it exists — so the common case "just works" even when several
/// tenants are present. Only when there is no explicit request, the default is
/// absent, and the remaining set is genuinely ambiguous do we ask the user.
fn resolve_tenant(
    source_root: &Path,
    requested: Option<&str>,
    default_tenant: &str,
) -> Result<String> {
    if let Some(tenant) = requested {
        let dir = source_root.join(tenant);
        if !dir.is_dir() {
            return Err(anyhow!("tenant '{tenant}' not found at {}", dir.display()));
        }
        return Ok(tenant.to_string());
    }

    if !default_tenant.is_empty() && source_root.join(default_tenant).is_dir() {
        return Ok(default_tenant.to_string());
    }

    let mut tenants: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(source_root) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                if let Some(name) = entry.file_name().to_str() {
                    tenants.push(name.to_string());
                }
            }
        }
    }
    tenants.sort();
    match tenants.len() {
        0 => Err(anyhow!(
            "no tenants found under {} — expected e.g. <source_dir>/prod/seller.toml",
            source_root.display()
        )),
        1 => Ok(tenants.remove(0)),
        _ => Err(anyhow!(
            "multiple tenants found ({}) and default '{default_tenant}' is absent; \
             pass --tenant explicitly",
            tenants.join(", ")
        )),
    }
}

#[derive(Debug, Default, Deserialize)]
struct SellerSmtp {
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    from: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct SellerSection {
    #[serde(default)]
    smtp: SellerSmtp,
}

#[derive(Debug, Default, Deserialize)]
struct SellerFile {
    #[serde(default)]
    seller: SellerSection,
}

fn read_seller(path: &Path) -> Result<SellerSmtp> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let parsed: SellerFile =
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    Ok(parsed.seller.smtp)
}

fn save_config(cfg: &Config, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let text = toml::to_string_pretty(cfg).context("serialising config")?;
    fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn detect_ext(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"PK") {
        "zip"
    } else if bytes.starts_with(&[0x1f, 0x8b]) {
        "gz"
    } else {
        "xml"
    }
}

fn synth_id(report: &Report) -> String {
    let org = if report.org_name.is_empty() {
        "report"
    } else {
        report.org_name.as_str()
    };
    format!("{org}-{}-{}", report.date_begin, report.date_end)
}

fn alert_subject(analysis: &Analysis) -> String {
    format!(
        "[DMARC ALERT] {} — {} spoofing source(s), max severity {}",
        analysis.domain,
        analysis.spoofing_sources(),
        analysis.max_severity
    )
}

fn collect_files(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<PathBuf> = inputs.to_vec();
    while let Some(path) = stack.pop() {
        if path.is_dir() {
            for entry in
                fs::read_dir(&path).with_context(|| format!("reading dir {}", path.display()))?
            {
                stack.push(entry?.path());
            }
        } else if path.is_file() {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if matches!(ext.to_ascii_lowercase().as_str(), "xml" | "gz" | "zip") {
                    out.push(path);
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
