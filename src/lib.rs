//! Identität und Zugriff. Konten, Gruppen, Passkeys, TOTP und Sessions.

pub mod accounts;
pub mod audit;
pub mod auth;
pub mod bootstrap;
pub mod link;
pub mod probe;
pub mod service;
pub mod settings;
pub mod token;
pub mod totp;

use service_core::db::migrations_in;
use sqlx::migrate::Migrator;

/// Name in Geheimnisdateien und Logs (AD-26).
pub const SERVICE: &str = "iam";
pub const SCHEMA: &str = "iam";

/// Eingebettete Migrationen; ausgeführt nur von `flagme-iam-migrate`.
#[must_use]
pub fn migrator() -> Migrator {
    migrations_in(SCHEMA, sqlx::migrate!("./migrations"))
}

/// Schemaversion, die dieser Stand des Service mindestens braucht.
pub const MIN_SCHEMA_VERSION: i64 = 6;

#[cfg(test)]
mod tests {
    use super::{MIN_SCHEMA_VERSION, migrator};

    #[test]
    fn minimum_version_is_shipped() {
        assert!(migrator().version_exists(MIN_SCHEMA_VERSION));
        assert_eq!(migrator().table_name, "iam._sqlx_migrations");
    }
}
