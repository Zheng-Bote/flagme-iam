//! Prüft regelmäßig die Datenbank und meldet das Ergebnis über gRPC Health.

use std::time::Duration;

use service_core::contracts::health::{DB, OVERALL};
use service_core::db::{self, DbError};
use service_core::health::{HealthReporter, Serving};
use sqlx::PgPool;

use crate::{MIN_SCHEMA_VERSION, SCHEMA};

const INTERVAL: Duration = Duration::from_secs(2);

/// Zustände der Health-Einträge `(gesamt, db)`.
#[must_use]
pub fn statuses(result: &Result<(), DbError>) -> (Serving, Serving) {
    match result {
        Ok(()) => (Serving::Serving, Serving::Serving),
        // Die Datenbank antwortet, nur der Service kann mit ihr nicht arbeiten.
        Err(DbError::SchemaMissing | DbError::SchemaTooOld { .. }) => {
            (Serving::NotServing, Serving::Serving)
        }
        Err(_) => (Serving::NotServing, Serving::NotServing),
    }
}

pub async fn check(pool: &PgPool) -> Result<(), DbError> {
    db::check_schema(pool, SCHEMA, MIN_SCHEMA_VERSION).await
}

/// Läuft, bis der Service endet.
pub async fn run(pool: PgPool, reporter: HealthReporter) {
    let mut last = None;
    loop {
        let result = check(&pool).await;
        let (overall, db) = statuses(&result);
        reporter.set_service_status(OVERALL, overall).await;
        reporter.set_service_status(DB, db).await;
        if last.as_ref() != Some(&result) {
            match &result {
                Ok(()) => tracing::info!("Datenbank gesund"),
                Err(error) => tracing::warn!(%error, "Datenbank nicht gesund"),
            }
            last = Some(result);
        }
        tokio::time::sleep(INTERVAL).await;
    }
}
