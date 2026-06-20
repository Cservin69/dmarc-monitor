//! Configuration (TOML). Secrets are never stored here — the SMTP password
//! lives only in the macOS Keychain. The shipped defaults are generic
//! placeholders (`example.com`); set real values in `config.toml`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Monitored organisational domain (informational; the parser always uses
    /// each report's own `policy_published/domain`).
    pub domain: String,
    /// Base directory for all on-disk state (raw archive, parsed JSON, reports).
    pub data_dir: String,
    pub imap: ImapConfig,
    pub smtp: SmtpConfig,
    pub cleanup: CleanupConfig,
    pub keychain: KeychainConfig,
    pub retention: RetentionConfig,
    /// Trusted forwarders/relays. Matching sources are reclassified as
    /// `trusted-forwarder` (severity 0, never alerted, not counted as spoofing).
    #[serde(default)]
    pub allowlist: Vec<AllowEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ImapConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    /// Legacy single mailbox. Used only as a fallback when `folders` is empty
    /// and auto-discovery somehow finds nothing.
    pub mailbox: String,
    /// Folders to scan. Leave **empty** for auto-discovery: INBOX plus any
    /// folder whose name contains "dmarc"/"report" (because a mail rule often
    /// files reports into a dedicated folder). Set explicit names to narrow,
    /// or include a literal `"*"` / `"ALL"` to scan every folder.
    pub folders: Vec<String>,
    /// Folder to move processed mails into. Never permanently deleted.
    pub trash_mailbox: String,
    /// IMAP SEARCH criteria used in explicit-folder mode. In auto-discovery and
    /// `--all-folders` mode the tool uses `ALL` (so reports your rule already
    /// marked as read are still found). Kept simple — no user-quoted header
    /// values, since detection happens in-process after fetch.
    pub search: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub from: String,
    pub alert_to: String,
    /// Severity at or above which an alert email is sent.
    pub alert_threshold: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanupConfig {
    /// Master switch for moving processed mails to Trash. Off by default; must
    /// be enabled explicitly (config or `--enable-cleanup`) to go live.
    pub enable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KeychainConfig {
    /// This tool's own Keychain generic-password service (account = SMTP user).
    pub service: String,
    /// Directory holding the source app's per-tenant config
    /// (`<source_dir>/<tenant>/seller.toml`) to clone non-secret SMTP settings.
    pub source_dir: String,
    /// Source-app Keychain service prefix; the full service is
    /// `<source_service_prefix>.<tenant>`.
    pub source_service_prefix: String,
    /// Source-app Keychain account name holding the SMTP password.
    pub source_account: String,
    /// Tenant to clone from (e.g. `demo` / `prod` / `test`). Required explicitly
    /// when several tenants exist; otherwise the default tenant is used.
    pub tenant: String,
}

/// Archive retention windows, in days. `0` disables pruning for that kind.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RetentionConfig {
    /// Keep rendered HTML/Markdown/CSV reports this many days.
    pub reports_days: u64,
    /// Keep raw archived report files this many days (they are tiny, sub-1 KB).
    pub raw_days: u64,
    /// Keep parsed-JSON files this many days.
    pub parsed_days: u64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            reports_days: 180,
            raw_days: 730,
            parsed_days: 730,
        }
    }
}

/// One trusted-forwarder allowlist entry. Empty fields are ignored; a source
/// matches if **any** non-empty field matches (IP, sending domain, or PTR).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AllowEntry {
    /// Source IP — exact, or an IPv4 CIDR like `203.0.113.0/24`.
    pub ip: String,
    /// Sending/transport domain — matches the domain or any subdomain
    /// (checked against envelope-from and the SPF/DKIM auth domains).
    pub domain: String,
    /// Reverse-DNS (PTR) host — matches the host or any subdomain.
    pub ptr: String,
    /// Free-text note shown in the report.
    pub note: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            domain: "example.com".to_string(),
            data_dir: "~/.local/share/dmarc-monitor".to_string(),
            imap: ImapConfig::default(),
            smtp: SmtpConfig::default(),
            cleanup: CleanupConfig::default(),
            keychain: KeychainConfig::default(),
            retention: RetentionConfig::default(),
            // Empty by default — no real third-party data shipped in the repo.
            // Add trusted forwarders in your own config.toml (see the
            // commented example in config.example.toml).
            allowlist: Vec::new(),
        }
    }
}

impl Default for ImapConfig {
    fn default() -> Self {
        Self {
            host: "imap.example.com".to_string(),
            port: 993,
            username: "user@example.com".to_string(),
            mailbox: "INBOX".to_string(),
            folders: Vec::new(),
            trash_mailbox: "Trash".to_string(),
            search: "UNSEEN".to_string(),
        }
    }
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: "smtp.example.com".to_string(),
            port: 465,
            username: "user@example.com".to_string(),
            from: "user@example.com".to_string(),
            alert_to: "user@example.com".to_string(),
            alert_threshold: crate::ALERT_THRESHOLD,
        }
    }
}

impl Default for KeychainConfig {
    fn default() -> Self {
        Self {
            service: "dmarc-monitor.smtp".to_string(),
            source_dir: "~/.config/credential-source".to_string(),
            source_service_prefix: "app.smtp".to_string(),
            source_account: "smtp_password".to_string(),
            tenant: "prod".to_string(),
        }
    }
}

impl Config {
    /// Load configuration from a TOML file. Missing keys fall back to defaults.
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        let cfg: Config =
            toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))?;
        Ok(cfg)
    }

    /// Load from `path` if it exists, otherwise return defaults.
    pub fn load_or_default(path: &std::path::Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            Ok(Self::default())
        }
    }

    /// Resolve `data_dir`, expanding a leading `~`.
    #[must_use]
    pub fn data_dir_path(&self) -> PathBuf {
        expand_tilde(&self.data_dir)
    }

    /// The source-app Keychain service name for a tenant.
    #[must_use]
    pub fn source_service(&self, tenant: &str) -> String {
        format!("{}.{}", self.keychain.source_service_prefix, tenant)
    }

    /// Resolve the source app's config directory, expanding a leading `~`.
    #[must_use]
    pub fn source_dir_path(&self) -> PathBuf {
        expand_tilde(&self.keychain.source_dir)
    }

    /// A commented-free TOML rendering of the defaults, for `init-config`.
    #[must_use]
    pub fn example_toml() -> String {
        toml::to_string_pretty(&Config::default())
            .unwrap_or_else(|_| "# failed to render defaults\n".to_string())
    }
}

/// Expand a leading `~` / `~/` using `$HOME`.
#[must_use]
pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
    } else if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(path)
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}
