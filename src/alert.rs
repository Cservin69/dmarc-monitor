//! SMTP alerting via `lettre` (rustls, implicit TLS on port 465).
//!
//! Alerts are sent **only** for serious threats — the caller gates on severity
//! (≥ [`crate::ALERT_THRESHOLD`]). Routine digests never email.

use anyhow::{Context, Result};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};

use crate::config::SmtpConfig;

/// Send a plain-text alert. `password` is the SMTP password (from the Keychain).
pub fn send_alert(cfg: &SmtpConfig, password: &str, subject: &str, body: &str) -> Result<()> {
    let email = Message::builder()
        .from(cfg.from.parse().context("parsing SMTP From address")?)
        .to(cfg.alert_to.parse().context("parsing SMTP To address")?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())
        .context("building alert message")?;

    let creds = Credentials::new(cfg.username.clone(), password.to_string());
    // `relay` => implicit TLS (SMTPS) on 465 using the rustls/ring backend.
    let mailer = SmtpTransport::relay(&cfg.host)
        .context("configuring SMTP relay")?
        .port(cfg.port)
        .credentials(creds)
        .build();

    mailer.send(&email).context("sending alert email")?;
    Ok(())
}
