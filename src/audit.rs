//! Outbox der Audit-Ereignisse (AD-35): vormerken mit der Änderung, abholen durch die api.

use service_core::context;
use service_core::contracts::Permission;
use service_core::contracts::iam::v1::audit_service_server::AuditService;
use service_core::contracts::iam::v1::{
    AckEventsRequest, AckEventsResponse, AuditEvent, AuditEventKind, ListEventsRequest,
    ListEventsResponse,
};
use service_core::db;
use sqlx::{PgPool, Postgres, Transaction};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::auth::AuthError;

/// Höchstzahl je Abruf, Teil des Vertrags.
const MAX_EVENTS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Bootstrap,
    PasskeyRegistered,
    SignedIn,
    SignedOut,
    /// Die verlangte Berechtigung fehlt dem Konto.
    ActionDenied(Permission),
}

impl Event {
    /// Schreibweise in der Datenbank.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::PasskeyRegistered => "passkey_registered",
            Self::SignedIn => "signed_in",
            Self::SignedOut => "signed_out",
            Self::ActionDenied(_) => "action_denied",
        }
    }

    const fn permission(self) -> Option<&'static str> {
        match self {
            Self::ActionDenied(permission) => Some(permission.as_str()),
            _ => None,
        }
    }
}

/// `Unspecified` für eine Art, die erst ein neueres Schema kennt; die api quittiert sie nicht.
fn kind(stored: &str) -> AuditEventKind {
    match stored {
        "bootstrap" => AuditEventKind::Bootstrap,
        "passkey_registered" => AuditEventKind::PasskeyRegistered,
        "signed_in" => AuditEventKind::SignedIn,
        "signed_out" => AuditEventKind::SignedOut,
        "action_denied" => AuditEventKind::ActionDenied,
        _ => AuditEventKind::Unspecified,
    }
}

/// Merkt ein Ereignis in der Transaktion der eigentlichen Änderung vor: Beides gilt oder
/// keines. Eine Ablehnung ändert nichts und steht allein. Die Request-ID ist die des laufenden Aufrufs.
pub(crate) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    event: Event,
    account: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO iam.audit_outbox (kind, account_id, request_id, permission)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(event.as_str())
    .bind(account)
    .bind(context::request_id())
    .bind(event.permission())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Eine Zeile der Outbox: ID, Art, Konto, Request-ID, Zeit in Mikrosekunden, Berechtigung.
type Row = (Uuid, String, Uuid, Option<Uuid>, i64, Option<String>);

/// Seite der api: Ereignisse abholen und quittieren.
pub struct AuditApi(pub PgPool);

impl AuditApi {
    async fn list(&self) -> Result<ListEventsResponse, AuthError> {
        let mut tx = db::begin(&self.0).await?;
        // UUIDv7 steigt mit der Zeit und ordnet auch Ereignisse derselben Transaktion.
        // Eines mehr als erlaubt zeigt, ob weitere warten.
        let mut rows: Vec<Row> = sqlx::query_as(
            "SELECT id, kind, account_id, request_id,
                    (extract(epoch FROM occurred_at) * 1000000)::bigint, permission
             FROM iam.audit_outbox ORDER BY id LIMIT $1",
        )
        .bind(i64::try_from(MAX_EVENTS + 1).unwrap_or(i64::MAX))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let has_more = rows.len() > MAX_EVENTS;
        rows.truncate(MAX_EVENTS);
        let events = rows
            .into_iter()
            .map(
                |(id, stored, account, request, micros, permission)| AuditEvent {
                    id: id.to_string(),
                    kind: kind(&stored).into(),
                    account_id: account.to_string(),
                    request_id: request.map(|id| id.to_string()),
                    occurred_at_micros: micros,
                    permission,
                },
            )
            .collect();
        Ok(ListEventsResponse { events, has_more })
    }

    async fn ack(&self, ids: &[String]) -> Result<(), AuthError> {
        let ids = ids
            .iter()
            .map(|id| Uuid::parse_str(id))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| AuthError::Rejected)?;
        let mut tx = db::begin(&self.0).await?;
        sqlx::query("DELETE FROM iam.audit_outbox WHERE id = ANY($1)")
            .bind(ids)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[tonic::async_trait]
impl AuditService for AuditApi {
    async fn list_events(
        &self,
        _request: Request<ListEventsRequest>,
    ) -> Result<Response<ListEventsResponse>, Status> {
        Ok(Response::new(self.list().await?))
    }

    async fn ack_events(
        &self,
        request: Request<AckEventsRequest>,
    ) -> Result<Response<AckEventsResponse>, Status> {
        self.ack(&request.into_inner().ids).await?;
        Ok(Response::new(AckEventsResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_survives_the_database() {
        for (event, expected, permission) in [
            (Event::Bootstrap, AuditEventKind::Bootstrap, None),
            (
                Event::PasskeyRegistered,
                AuditEventKind::PasskeyRegistered,
                None,
            ),
            (Event::SignedIn, AuditEventKind::SignedIn, None),
            (Event::SignedOut, AuditEventKind::SignedOut, None),
            (
                Event::ActionDenied(Permission::UserRead),
                AuditEventKind::ActionDenied,
                Some("user.read"),
            ),
        ] {
            assert_eq!(kind(event.as_str()), expected);
            assert_eq!(event.permission(), permission);
        }
        assert_eq!(kind("aus_der_zukunft"), AuditEventKind::Unspecified);
    }
}
