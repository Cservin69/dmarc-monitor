//! `dmarc-monitor` command-line entry point.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use dmarc_monitor::config::{self, Config};
use dmarc_monitor::pipeline::{self, RunOptions, RunOutcome};

#[derive(Parser)]
#[command(
    name = "dmarc-monitor",
    version,
    about = "Local DMARC aggregate (RUA) report monitor — fetch, parse, classify, report, alert."
)]
struct Cli {
    /// Path to config.toml (default: ~/.config/dmarc-monitor/config.toml).
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Override the data directory from config.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Print per-folder and per-message diagnostics (why each mail was/wasn't a report).
    #[arg(short = 'v', long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Fetch from IMAP, process new reports, render output, alert on threats.
    ///
    /// With no folder flags it auto-scans INBOX plus any DMARC/report-named
    /// folder (SEARCH ALL), so reports are found wherever your rule files them.
    Run {
        /// Move nothing and send nothing — safe first run (Trash stays empty).
        #[arg(long)]
        dry_run: bool,
        /// Move processed mails to Trash this run (go live).
        #[arg(long)]
        enable_cleanup: bool,
        /// Scan a specific folder (repeatable). Overrides auto-discovery.
        #[arg(long = "folder")]
        folder: Vec<String>,
        /// Scan every folder on the server.
        #[arg(long)]
        all_folders: bool,
        /// Override IMAP SEARCH criteria (e.g. UNSEEN, ALL, "SINCE 1-Jan-2026").
        #[arg(long)]
        search: Option<String>,
        /// Mask PII (subject, from, filenames) in verbose output, for safe logs.
        #[arg(long)]
        redact: bool,
    },
    /// Parse local report file(s)/dir(s) offline and render. No IMAP/SMTP.
    Parse {
        /// One or more .xml/.gz/.zip files or directories.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Output directory (default: data_dir).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// One-off: clone the SMTP credential out of a source app into our Keychain.
    #[command(alias = "clone-from-source")]
    CloneCredential {
        /// Source-app tenant. Defaults to the configured tenant; pass to override.
        #[arg(long)]
        tenant: Option<String>,
    },
    /// Write a starter config.toml to the config path.
    InitConfig,
}

fn main() -> ExitCode {
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn real_main() -> Result<()> {
    let cli = Cli::parse();
    let config_path = cli.config.unwrap_or_else(default_config_path);

    match cli.command {
        Command::InitConfig => init_config(&config_path),
        Command::Run {
            dry_run,
            enable_cleanup,
            folder,
            all_folders,
            search,
            redact,
        } => {
            let cfg = load_cfg(&config_path, cli.data_dir.as_deref())?;
            let opts = RunOptions {
                dry_run,
                enable_cleanup,
                verbose: cli.verbose,
                folders: folder,
                all_folders,
                search,
                redact,
            };
            let outcome = pipeline::run(&cfg, &opts)?;
            print_outcome(
                &outcome,
                dry_run,
                cfg.cleanup.enable || enable_cleanup,
                cli.verbose,
            );
            Ok(())
        }
        Command::Parse { inputs, out } => {
            let cfg = load_cfg(&config_path, cli.data_dir.as_deref())?;
            let outcome = pipeline::parse_paths(&cfg, &inputs, out.as_deref())?;
            print_outcome(&outcome, false, false, cli.verbose);
            Ok(())
        }
        Command::CloneCredential { tenant } => {
            let cfg = load_cfg(&config_path, cli.data_dir.as_deref())?;
            let message = pipeline::clone_credential(cfg, &config_path, tenant.as_deref())?;
            println!("{message}");
            Ok(())
        }
    }
}

fn default_config_path() -> PathBuf {
    config::expand_tilde("~/.config/dmarc-monitor/config.toml")
}

fn load_cfg(path: &Path, data_dir: Option<&Path>) -> Result<Config> {
    let mut cfg = Config::load_or_default(path)
        .with_context(|| format!("loading config from {}", path.display()))?;
    if let Some(dir) = data_dir {
        cfg.data_dir = dir.display().to_string();
    }
    Ok(cfg)
}

fn init_config(path: &Path) -> Result<()> {
    if path.exists() {
        bail!("config already exists at {}", path.display());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, Config::example_toml())
        .with_context(|| format!("writing {}", path.display()))?;
    println!("Wrote starter config to {}", path.display());
    Ok(())
}

fn print_outcome(outcome: &RunOutcome, dry_run: bool, cleanup_live: bool, verbose: bool) {
    println!(
        "Examined {} message(s); processed {} report(s).",
        outcome.messages_examined, outcome.reports_processed
    );

    // Compact per-folder summary (verbose mode already printed details live).
    if !verbose && !outcome.folders_scanned.is_empty() {
        println!("Folders scanned (SEARCH {}):", outcome.search_used);
        for f in &outcome.folders_scanned {
            if let Some(err) = &f.error {
                println!("  {} — skipped ({err})", f.name);
            } else {
                println!(
                    "  {} — {} report(s); {} matched / {} total",
                    f.name, f.reports, f.matched, f.total
                );
            }
        }
    }

    if let Some(a) = &outcome.analysis {
        println!(
            "Domain {} | messages {} | authenticated {:.0}% | spoofing {} msg(s) from {} source(s) | max severity {}",
            a.domain,
            a.total_messages,
            a.pass_rate() * 100.0,
            a.spoofing_messages,
            a.spoofing_sources(),
            a.max_severity
        );
        if a.trusted_messages > 0 {
            println!(
                "  Trusted-forwarder (allowlisted): {} msg(s) — not counted as abuse.",
                a.trusted_messages
            );
        }
        if a.alert_worthy() {
            println!(
                "  ALERT-WORTHY: max severity {} >= {}",
                a.max_severity,
                dmarc_monitor::ALERT_THRESHOLD
            );
        }
        for rec in &a.recommendations {
            println!("  - {rec}");
        }
    }
    if let Some(paths) = &outcome.report_paths {
        println!(
            "Reports:\n  {}\n  {}\n  {}",
            paths.html.display(),
            paths.markdown.display(),
            paths.csv.display()
        );
    }
    if outcome.alert_sent {
        println!("Alert email sent.");
    }
    if !outcome.moved_to_trash.is_empty() {
        println!(
            "Moved {} message(s) to Trash.",
            outcome.moved_to_trash.len()
        );
    }
    if !outcome.would_move.is_empty() {
        let why = if dry_run {
            "dry-run"
        } else if !cleanup_live {
            "cleanup disabled"
        } else {
            "not live"
        };
        println!(
            "Would move {} message(s) to Trash ({why}); left in place.",
            outcome.would_move.len()
        );
    }

    // Retention summary (verbose mode already printed it during the run).
    if let Some(p) = &outcome.prune {
        if !verbose && p.total_removed() > 0 {
            let action = if p.dry_run { "would prune" } else { "pruned" };
            println!(
                "Retention: {action} {} old file(s) ({}); data dir {}.",
                p.total_removed(),
                dmarc_monitor::retention::human_bytes(p.bytes_freed),
                dmarc_monitor::retention::human_bytes(p.data_dir_bytes)
            );
        }
    }

    // Actionable hint when nothing was found.
    if outcome.reports_processed == 0 && !outcome.folders_scanned.is_empty() {
        println!(
            "No DMARC reports found in the scanned folders. Re-run with -v/--verbose to see \
             every message and why, or --all-folders to scan everything."
        );
    }
}
