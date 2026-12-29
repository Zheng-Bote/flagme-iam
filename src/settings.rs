//! Einstellungen von Service und Migration, ohne Geheimnisse.

use std::path::PathBuf;

use serde::Deserialize;
use service_core::db::{DbSettings, connect_options};
use service_core::secrets::{Key, SecretError, Secrets};
use service_core::server::DefaultTimeout;
use sqlx::postgres::PgConnectOptions;

const SERVICE: &str = "iam";
const PASSWORD_ENTRY: &str = "db_password";

/// Datenbankzugang einer Rolle: Laufzeit und Migration haben getrennte Dateien (AD-26).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub db: DbSettings,
    pub secrets_file: PathBuf,
    pub key_file: PathBuf,
}

impl Access {
    pub fn connect_options(&self, name: &str) -> Result<PgConnectOptions, SecretError> {
        let key = Key::read(&self.key_file)?;
        let password = Secrets::open(&self.secrets_file, key, SERVICE)?.get(PASSWORD_ENTRY)?;
        Ok(connect_options(&self.db, &password, name))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub socket: PathBuf,
    pub webauthn_socket: PathBuf,
    /// Adresse der Weboberfläche, Grundlage der Einrichtungslinks.
    pub public_url: String,
    pub default_timeout_ms: Option<DefaultTimeout>,
    pub access: Access,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrateSettings {
    pub access: Access,
}

/// Zugänge beider Rollen zur Datenbank `flagme_test`, nur für `tests/database.rs`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestSettings {
    pub app: Access,
    pub owner: Access,
}
