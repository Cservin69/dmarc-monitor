//! IMAP fetch + move-to-Trash, using the mature `imap` crate so that SEARCH/
//! FETCH set encoding and literals are handled correctly. (The prior Python
//! version hand-rolled IMAP SEARCH quoting and broke against real Zoho — this
//! module exists specifically to not repeat that.)
//!
//! TLS is rustls with the pure-Rust `ring` provider (no OpenSSL). Folder
//! selection (which mailboxes to scan) is pure and unit-testable in
//! [`resolve_folders`]; the actual DMARC detection happens in-process in
//! [`crate::email`], so there is no fragile server-side quoting.

use std::net::TcpStream;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::config::ImapConfig;

/// The concrete TLS stream type wrapped by the IMAP session.
pub type ImapStream = StreamOwned<ClientConnection, TcpStream>;
/// A logged-in IMAP session over TLS.
pub type ImapSession = imap::Session<ImapStream>;

/// One fetched message: its UID and raw RFC822 bytes.
pub struct FetchedMessage {
    pub uid: u32,
    pub raw: Vec<u8>,
}

/// Result of scanning one folder.
pub struct FolderScan {
    pub folder: String,
    pub exists_total: u32,
    pub matched: usize,
    pub messages: Vec<FetchedMessage>,
}

/// Inputs to folder selection.
pub struct FolderSelection<'a> {
    pub cli_folders: &'a [String],
    pub config_folders: &'a [String],
    pub all_folders: bool,
}

fn tls_config() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("selecting TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Connect over IMAPS and log in. `password` is the Zoho app password.
pub fn connect(cfg: &ImapConfig, password: &str) -> Result<ImapSession> {
    let tcp = TcpStream::connect((cfg.host.as_str(), cfg.port))
        .with_context(|| format!("TCP connect to {}:{}", cfg.host, cfg.port))?;
    let server_name = ServerName::try_from(cfg.host.clone())
        .map_err(|_| anyhow!("invalid TLS server name: {}", cfg.host))?;
    let connection =
        ClientConnection::new(tls_config()?, server_name).context("TLS handshake setup")?;
    let stream = StreamOwned::new(connection, tcp);

    let client = imap::Client::new(stream);
    let session = client
        .login(&cfg.username, password)
        .map_err(|(e, _client)| e)
        .context("IMAP login")?;
    Ok(session)
}

/// List every mailbox name on the server.
pub fn list_folders(session: &mut ImapSession) -> Result<Vec<String>> {
    let names = session
        .list(Some(""), Some("*"))
        .context("LIST mailboxes")?;
    Ok(names.iter().map(|n| n.name().to_string()).collect())
}

/// Validate an IMAP SEARCH criteria string before it is sent: printable ASCII
/// only, no CR/LF — so a stray/hostile value cannot inject extra IMAP commands.
pub fn validate_search(search: &str) -> Result<()> {
    if search.trim().is_empty() {
        return Err(anyhow!("empty IMAP SEARCH criteria"));
    }
    if search
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || !(0x20..=0x7e).contains(&b))
    {
        return Err(anyhow!(
            "invalid IMAP SEARCH criteria (must be printable ASCII with no CR/LF): {search:?}"
        ));
    }
    Ok(())
}

/// Select a folder, SEARCH it, and fetch matching messages' raw bytes.
///
/// Uses `BODY.PEEK[]` so messages are not marked `\Seen`. Selecting a
/// non-existent folder is an error the caller can skip over.
pub fn scan_folder(session: &mut ImapSession, folder: &str, search: &str) -> Result<FolderScan> {
    validate_search(search)?;
    let mailbox = session
        .select(folder)
        .with_context(|| format!("SELECT {folder}"))?;
    let exists_total = mailbox.exists;

    let uids = session
        .uid_search(search)
        .with_context(|| format!("UID SEARCH {search} in {folder}"))?;
    let matched = uids.len();

    let messages = if uids.is_empty() {
        Vec::new()
    } else {
        let mut sorted: Vec<u32> = uids.into_iter().collect();
        sorted.sort_unstable();
        let set = sorted
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let fetches = session
            .uid_fetch(&set, "(UID BODY.PEEK[])")
            .with_context(|| format!("UID FETCH in {folder}"))?;
        let mut out = Vec::new();
        for fetch in fetches.iter() {
            if let (Some(uid), Some(body)) = (fetch.uid, fetch.body()) {
                out.push(FetchedMessage {
                    uid,
                    raw: body.to_vec(),
                });
            }
        }
        out
    };

    Ok(FolderScan {
        folder: folder.to_string(),
        exists_total,
        matched,
        messages,
    })
}

/// Move a message to Trash by UID (recoverable — never a permanent delete).
pub fn move_to_trash(session: &mut ImapSession, uid: u32, trash_mailbox: &str) -> Result<()> {
    session
        .uid_mv(uid.to_string(), trash_mailbox)
        .with_context(|| format!("UID MOVE {uid} -> {trash_mailbox}"))?;
    Ok(())
}

/// Best-effort logout.
pub fn logout(session: &mut ImapSession) {
    let _ = session.logout();
}

/// Does a folder name look like a DMARC report folder?
#[must_use]
pub fn is_report_folder(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("dmarc") || lower.contains("report")
}

/// Whether selection requires a server LIST (auto mode, all-folders, or a `*`).
#[must_use]
pub fn needs_listing(sel: &FolderSelection) -> bool {
    if sel.all_folders {
        return true;
    }
    let explicit = if sel.cli_folders.is_empty() {
        sel.config_folders
    } else {
        sel.cli_folders
    };
    explicit.is_empty() || explicit.iter().any(|f| is_wildcard(f))
}

fn is_wildcard(folder: &str) -> bool {
    folder == "*" || folder.eq_ignore_ascii_case("all")
}

fn push_unique(out: &mut Vec<String>, value: String) {
    if !out.iter().any(|x| x == &value) {
        out.push(value);
    }
}

/// Resolve which folders to scan (pure; `listed` is the server's folder list).
///
/// Precedence: `--all-folders` → every listed folder; else explicit `--folder`
/// or `config.folders` (with `*`/`ALL` expanded to every listed folder); else
/// **auto** — INBOX plus any listed folder whose name looks like a DMARC/report
/// folder.
#[must_use]
pub fn resolve_folders(sel: &FolderSelection, listed: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();

    if sel.all_folders {
        for name in listed {
            push_unique(&mut out, name.clone());
        }
        if out.is_empty() {
            out.push("INBOX".to_string());
        }
        return out;
    }

    let explicit = if sel.cli_folders.is_empty() {
        sel.config_folders
    } else {
        sel.cli_folders
    };

    if explicit.is_empty() {
        // Auto-discovery.
        out.push("INBOX".to_string());
        for name in listed {
            if is_report_folder(name) {
                push_unique(&mut out, name.clone());
            }
        }
        return out;
    }

    for folder in explicit {
        if is_wildcard(folder) {
            for name in listed {
                push_unique(&mut out, name.clone());
            }
        } else {
            push_unique(&mut out, folder.clone());
        }
    }
    if out.is_empty() {
        out.push("INBOX".to_string());
    }
    out
}

/// True when no `--folder`/`config.folders`/`--all-folders` were given, so the
/// run is in broad auto-discovery mode (and should default SEARCH to `ALL`).
#[must_use]
pub fn is_discovery_mode(sel: &FolderSelection) -> bool {
    sel.all_folders || (sel.cli_folders.is_empty() && sel.config_folders.is_empty())
}
