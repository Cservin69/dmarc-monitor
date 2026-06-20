//! macOS Keychain access via the Security framework API.
//!
//! The password is passed to the API as bytes, never as a process argument, so
//! it is not exposed in `ps`/process listings. The framework crate is macOS-only
//! and target-gated in `Cargo.toml`; the non-macOS build below uses stub
//! functions so Linux CI still compiles, lints, and tests.
//!
//! Because our own binary is the Keychain accessor, the first read after a
//! rebuild may raise a one-time "allow access" prompt — click **Always Allow**.

#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{anyhow, Result};

/// Read a generic-password item from the login Keychain.
#[cfg(target_os = "macos")]
pub fn get_password(service: &str, account: &str) -> Result<String> {
    let bytes =
        security_framework::passwords::get_generic_password(service, account).map_err(|e| {
            anyhow!("Keychain item not found (service={service}, account={account}): {e}")
        })?;
    let password = String::from_utf8(bytes).context("Keychain password is not valid UTF-8")?;
    if password.is_empty() {
        return Err(anyhow!("Keychain returned an empty password"));
    }
    Ok(password)
}

#[cfg(not(target_os = "macos"))]
pub fn get_password(_service: &str, _account: &str) -> Result<String> {
    Err(anyhow!("macOS Keychain access is only available on macOS"))
}

/// Create or update a generic-password item. The password is handed to the
/// Security framework as bytes; it never appears on any command line.
#[cfg(target_os = "macos")]
pub fn set_password(service: &str, account: &str, password: &str) -> Result<()> {
    security_framework::passwords::set_generic_password(service, account, password.as_bytes())
        .map_err(|e| {
            anyhow!("failed to store Keychain item (service={service}, account={account}): {e}")
        })?;
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn set_password(_service: &str, _account: &str, _password: &str) -> Result<()> {
    Err(anyhow!("macOS Keychain access is only available on macOS"))
}
