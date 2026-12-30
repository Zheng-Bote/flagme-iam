//! Einstellungen des Service, ohne Geheimnisse.

use std::path::PathBuf;

use serde::Deserialize;
use service_core::db::Access;
use service_core::server::DefaultTimeout;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub socket: PathBuf,
    pub webauthn_socket: PathBuf,
    /// Adresse der Weboberfläche, Grundlage der Einrichtungslinks.
    pub public_url: String,
    /// Schlüssel für TOTP-Geheimnisse in der Datenbank, das Secret `iam-key` (AD-26).
    pub totp_key_file: PathBuf,
    pub default_timeout_ms: Option<DefaultTimeout>,
    pub access: Access,
}
