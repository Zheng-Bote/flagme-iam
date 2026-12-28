//! Prüft regelmäßig die Datenbank und meldet das Ergebnis über gRPC Health.

use std::time::Duration;

use service_core::contracts::health::{DB, OVERALL};
use service_core::health::{HealthReporter, Serving};
use sqlx::postgres::PgConnectOptions;
use sqlx::postgres::{PgPool, PgPoolOptions};

use crate::MIN_SCHEMA_VERSION;

const INTERVAL: Duration = Duration::from_secs(2);
const TIMEOUT: Duration = Duration::from_secs(2);
/// SQLSTATE `undefined_table`: Es lief noch keine Migration.
const UNDEFINED_TABLE: &str = "42P01";

/// Ursache ohne Host, Rolle oder Text des Servers, damit sie ins Log darf.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    #[error("Zeitüberschreitung oder Server nicht erreichbar")]
    Timeout,
    #[error("TLS nicht möglich oder Zertifikat ungültig")]
    Tls,
    #[error("Netzwerkfehler {0:?}")]
    Network(std::io::ErrorKind),
    #[error("PostgreSQL meldet SQLSTATE {0}")]
    Database(String),
    #[error("Schemaversion {found}, benötigt wird {MIN_SCHEMA_VERSION}")]
    SchemaTooOld { found: i64 },
    #[error("unerwarteter Datenbankfehler")]
    Other,
}

impl ProbeError {
    #[must_use]
    pub fn from_sqlstate(code: Option<&str>) -> Self {
        match code {
            Some(UNDEFINED_TABLE) => Self::SchemaTooOld { found: 0 },
            code => Self::Database(code.unwrap_or("?").to_owned()),
        }
    }
}

impl ProbeError {
    /// Vorübergehend: Ein späterer Versuch kann gelingen. Alles andere ist ein Defekt.
    #[must_use]
    pub fn is_outage(&self) -> bool {
        match self {
            Self::Timeout | Self::Tls | Self::Network(_) => true,
            // Verbindung, Konflikt, Ressourcen, Eingriff des Betreibers.
            Self::Database(code) => ["08", "40", "53", "57"]
                .iter()
                .any(|class| code.starts_with(class)),
            Self::SchemaTooOld { .. } | Self::Other => false,
        }
    }
}

impl From<sqlx::Error> for ProbeError {
    fn from(error: sqlx::Error) -> Self {
        match error {
            sqlx::Error::PoolTimedOut => Self::Timeout,
            sqlx::Error::Tls(_) => Self::Tls,
            sqlx::Error::Io(e) => Self::Network(e.kind()),
            sqlx::Error::Database(e) => Self::from_sqlstate(e.code().as_deref()),
            _ => Self::Other,
        }
    }
}

/// Zustände der Health-Einträge `(gesamt, db)`.
#[must_use]
pub fn statuses(result: &Result<(), ProbeError>) -> (Serving, Serving) {
    match result {
        Ok(()) => (Serving::Serving, Serving::Serving),
        // Die Datenbank antwortet, nur der Service kann mit ihr nicht arbeiten.
        Err(ProbeError::SchemaTooOld { .. }) => (Serving::NotServing, Serving::Serving),
        Err(_) => (Serving::NotServing, Serving::NotServing),
    }
}

/// Pool ohne sofortige Verbindung: iam startet auch, wenn die Datenbank fehlt.
#[must_use]
pub fn pool(options: PgConnectOptions) -> PgPool {
    PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(TIMEOUT)
        .connect_lazy_with(options)
}

pub async fn check(pool: &PgPool) -> Result<(), ProbeError> {
    let query = sqlx::query_scalar::<_, i64>(
        "SELECT coalesce(max(version), 0) FROM iam._sqlx_migrations WHERE success",
    );
    let found = tokio::time::timeout(TIMEOUT, query.fetch_one(pool))
        .await
        .map_err(|_| ProbeError::Timeout)??;
    if found < MIN_SCHEMA_VERSION {
        return Err(ProbeError::SchemaTooOld { found });
    }
    Ok(())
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
