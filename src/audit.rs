//! Outbox der Audit-Ereignisse (AD-35): vormerken mit der Änderung, abholen durch die api.

use service_core::context;
use service_core::contracts::iam::v1::audit_service_server::AuditService;
use service_core::contracts::iam::v1::{
    AckEventsRequest, AckEventsResponse, AuditEvent, AuditEventKind, ListEventsRequest,
    ListEventsResponse,
};
use service_core::contracts::{AccountStatus, Permission, Role};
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
    /// Ab hier handelt ein Konto an einem anderen oder an einer Gruppe. Das neue Konto
    /// hat auch seinen ersten Einrichtungslink.
    AccountCreated {
        target: Uuid,
        role: Role,
    },
    SetupLinkIssued {
        target: Uuid,
    },
    RoleChanged {
        target: Uuid,
        role: Role,
    },
    StatusChanged {
        target: Uuid,
        status: AccountStatus,
    },
    GroupCreated {
        group: Uuid,
    },
    GroupMemberAdded {
        target: Uuid,
        group: Uuid,
    },
    GroupMemberRemoved {
        target: Uuid,
        group: Uuid,
    },
    /// Ein Code hat das neue TOTP bestätigt.
    TotpRegistered,
    /// Alle Passkeys, TOTP und Sessions des Kontos gelöscht.
    FactorsReset {
        target: Uuid,
    },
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
            Self::AccountCreated { .. } => "account_created",
            Self::SetupLinkIssued { .. } => "setup_link_issued",
            Self::RoleChanged { .. } => "role_changed",
            Self::StatusChanged { .. } => "status_changed",
            Self::GroupCreated { .. } => "group_created",
            Self::GroupMemberAdded { .. } => "group_member_added",
            Self::GroupMemberRemoved { .. } => "group_member_removed",
            Self::TotpRegistered => "totp_registered",
            Self::FactorsReset { .. } => "factors_reset",
        }
    }

    const fn permission(self) -> Option<&'static str> {
        match self {
            Self::ActionDenied(permission) => Some(permission.as_str()),
            _ => None,
        }
    }

    /// Das betroffene Konto.
    const fn target(self) -> Option<Uuid> {
        match self {
            Self::AccountCreated { target, .. }
            | Self::SetupLinkIssued { target }
            | Self::RoleChanged { target, .. }
            | Self::StatusChanged { target, .. }
            | Self::GroupMemberAdded { target, .. }
            | Self::GroupMemberRemoved { target, .. }
            | Self::FactorsReset { target } => Some(target),
            _ => None,
        }
    }

    const fn group(self) -> Option<Uuid> {
        match self {
            Self::GroupCreated { group }
            | Self::GroupMemberAdded { group, .. }
            | Self::GroupMemberRemoved { group, .. } => Some(group),
            _ => None,
        }
    }

    const fn new_value(self) -> Option<&'static str> {
        match self {
            Self::AccountCreated { role, .. } | Self::RoleChanged { role, .. } => {
                Some(role.as_str())
            }
            Self::StatusChanged { status, .. } => Some(status.as_str()),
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
        "account_created" => AuditEventKind::AccountCreated,
        "setup_link_issued" => AuditEventKind::SetupLinkIssued,
        "role_changed" => AuditEventKind::RoleChanged,
        "status_changed" => AuditEventKind::StatusChanged,
        "group_created" => AuditEventKind::GroupCreated,
        "group_member_added" => AuditEventKind::GroupMemberAdded,
        "group_member_removed" => AuditEventKind::GroupMemberRemoved,
        "totp_registered" => AuditEventKind::TotpRegistered,
        "factors_reset" => AuditEventKind::FactorsReset,
        _ => AuditEventKind::Unspecified,
    }
}

/// Merkt ein Ereignis in der Transaktion der eigentlichen Änderung vor: Beides gilt oder
/// keines. Eine Ablehnung ändert nichts und steht allein. `account` handelt, die
/// Request-ID ist die des laufenden Aufrufs.
pub(crate) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    event: Event,
    account: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO iam.audit_outbox (kind, account_id, request_id, permission, target_account_id, group_id, new_value)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(event.as_str())
    .bind(account)
    .bind(context::request_id())
    .bind(event.permission())
    .bind(event.target())
    .bind(event.group())
    .bind(event.new_value())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    kind: String,
    account_id: Uuid,
    request_id: Option<Uuid>,
    occurred_at_micros: i64,
    permission: Option<String>,
    target_account_id: Option<Uuid>,
    group_id: Option<Uuid>,
    new_value: Option<String>,
}

/// Seite der api: Ereignisse abholen und quittieren.
pub struct AuditApi(pub PgPool);

impl AuditApi {
    async fn list(&self) -> Result<ListEventsResponse, AuthError> {
        let mut tx = db::begin(&self.0).await?;
        // UUIDv7 steigt mit der Zeit und ordnet auch Ereignisse derselben Transaktion.
        // Eines mehr als erlaubt zeigt, ob weitere warten.
        let mut rows: Vec<Row> = sqlx::query_as(
            "SELECT id, kind, account_id, request_id,
                    (extract(epoch FROM occurred_at) * 1000000)::bigint AS occurred_at_micros,
                    permission, target_account_id, group_id, new_value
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
            .map(|row| AuditEvent {
                id: row.id.to_string(),
                kind: kind(&row.kind).into(),
                account_id: row.account_id.to_string(),
                request_id: row.request_id.map(|id| id.to_string()),
                occurred_at_micros: row.occurred_at_micros,
                permission: row.permission,
                target_account_id: row.target_account_id.map(|id| id.to_string()),
                group_id: row.group_id.map(|id| id.to_string()),
                new_value: row.new_value,
            })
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
        let (target, group) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let (role, status) = (Role::Editor, AccountStatus::Locked);
        // Betroffenes Konto, Gruppe, neuer Wert.
        type Details = (Option<Uuid>, Option<Uuid>, Option<&'static str>);
        const NONE: Details = (None, None, None);
        for (event, expected, details) in [
            (Event::Bootstrap, AuditEventKind::Bootstrap, NONE),
            (
                Event::PasskeyRegistered,
                AuditEventKind::PasskeyRegistered,
                NONE,
            ),
            (Event::SignedIn, AuditEventKind::SignedIn, NONE),
            (Event::SignedOut, AuditEventKind::SignedOut, NONE),
            (
                Event::ActionDenied(Permission::UserRead),
                AuditEventKind::ActionDenied,
                NONE,
            ),
            (
                Event::AccountCreated { target, role },
                AuditEventKind::AccountCreated,
                (Some(target), None, Some("editor")),
            ),
            (
                Event::SetupLinkIssued { target },
                AuditEventKind::SetupLinkIssued,
                (Some(target), None, None),
            ),
            (
                Event::RoleChanged { target, role },
                AuditEventKind::RoleChanged,
                (Some(target), None, Some("editor")),
            ),
            (
                Event::StatusChanged { target, status },
                AuditEventKind::StatusChanged,
                (Some(target), None, Some("locked")),
            ),
            (
                Event::GroupCreated { group },
                AuditEventKind::GroupCreated,
                (None, Some(group), None),
            ),
            (
                Event::GroupMemberAdded { target, group },
                AuditEventKind::GroupMemberAdded,
                (Some(target), Some(group), None),
            ),
            (
                Event::GroupMemberRemoved { target, group },
                AuditEventKind::GroupMemberRemoved,
                (Some(target), Some(group), None),
            ),
            (Event::TotpRegistered, AuditEventKind::TotpRegistered, NONE),
            (
                Event::FactorsReset { target },
                AuditEventKind::FactorsReset,
                (Some(target), None, None),
            ),
        ] {
            assert_eq!(kind(event.as_str()), expected);
            assert_eq!((event.target(), event.group(), event.new_value()), details);
            let denied = matches!(event, Event::ActionDenied(_));
            assert_eq!(event.permission(), denied.then_some("user.read"));
        }
        assert_eq!(kind("aus_der_zukunft"), AuditEventKind::Unspecified);
    }
}
