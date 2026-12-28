//! Identität und Zugriff. Bisher nur Datenbankzugang und Health (Story 1).

pub mod probe;
pub mod settings;

use sqlx::migrate::Migrator;

/// Eingebettete Migrationen; ausgeführt nur von `flagme-iam-migrate`.
#[must_use]
pub fn migrator() -> Migrator {
    let mut migrator = sqlx::migrate!("./migrations");
    // Historie im eigenen Schema (AD-28), unabhängig vom search_path der Rolle.
    migrator.dangerous_set_table_name("iam._sqlx_migrations");
    migrator
}

/// Schemaversion, die dieser Stand des Service mindestens braucht.
pub const MIN_SCHEMA_VERSION: i64 = 1;

#[cfg(test)]
mod tests {
    use super::{MIN_SCHEMA_VERSION, migrator};

    #[test]
    fn minimum_version_is_shipped() {
        assert!(migrator().version_exists(MIN_SCHEMA_VERSION));
        assert_eq!(migrator().table_name, "iam._sqlx_migrations");
    }
}
