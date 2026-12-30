//! Konten ansehen. Hier prüft iam als Datenbesitzer die Berechtigung (AD-10).

use service_core::caller;
use service_core::contracts::Permission;
use service_core::contracts::common::v1::principal::Kind;
use service_core::contracts::iam::v1::account_service_server::AccountService;
use service_core::contracts::iam::v1::{Account, ListAccountsRequest, ListAccountsResponse};
use service_core::db;
use sqlx::PgPool;
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::audit::{self, Event};
use crate::auth::AuthError;

/// Höchstzahl je Abruf, Teil des Vertrags.
const MAX_ACCOUNTS: u32 = 100;

#[derive(Clone)]
pub struct Accounts(pub PgPool);

impl Accounts {
    /// Hält eine Ablehnung fest, bevor der Aufrufer davon erfährt. Sie hat keine Änderung,
    /// an die sie sich hängen könnte, deshalb eine eigene Transaktion.
    async fn require(&self, principal: &Kind, permission: Permission) -> Result<Uuid, AuthError> {
        match caller::permitted(principal, permission) {
            Ok(account) => Ok(account),
            Err(denied) => {
                if let Some(account) = denied.account {
                    let mut tx = db::begin(&self.0).await?;
                    audit::record(&mut tx, Event::ActionDenied(permission), account).await?;
                    tx.commit().await?;
                }
                Err(denied.into())
            }
        }
    }

    pub async fn list(
        &self,
        principal: &Kind,
        limit: u32,
        offset: u32,
    ) -> Result<ListAccountsResponse, AuthError> {
        self.require(principal, Permission::UserRead).await?;
        if !(1..=MAX_ACCOUNTS).contains(&limit) {
            return Err(AuthError::Rejected);
        }
        let mut tx = db::begin(&self.0).await?;
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM iam.accounts")
            .fetch_one(&mut *tx)
            .await?;
        let rows: Vec<(Uuid, String, String, String, String)> = sqlx::query_as(
            "SELECT id, user_name, display_name, status, role
             FROM iam.accounts ORDER BY user_name LIMIT $1 OFFSET $2",
        )
        .bind(i64::from(limit))
        .bind(i64::from(offset))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let accounts = rows
            .into_iter()
            .map(|(id, user_name, display_name, status, role)| Account {
                id: id.to_string(),
                user_name,
                display_name,
                status,
                role,
            })
            .collect();
        Ok(ListAccountsResponse {
            accounts,
            total: total.unsigned_abs(),
        })
    }
}

#[tonic::async_trait]
impl AccountService for Accounts {
    async fn list_accounts(
        &self,
        request: Request<ListAccountsRequest>,
    ) -> Result<Response<ListAccountsResponse>, Status> {
        let (_, extensions, request) = request.into_parts();
        let principal = caller::principal(&extensions, request.principal)?;
        let listed = self.list(&principal, request.limit, request.offset).await?;
        Ok(Response::new(listed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use service_core::contracts::common::v1::{Principal, UserPrincipal};
    use service_core::rejection;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tonic::Code;

    /// Ohne geprüften Aufrufer zählt der Principal nicht, und es ist keine Ablehnung des Kontos.
    #[tokio::test]
    async fn a_principal_from_elsewhere_counts_for_nothing() {
        let nowhere = PgConnectOptions::new_without_pgpass().host("/nirgends");
        let accounts = Accounts(PgPoolOptions::new().connect_lazy_with(nowhere));
        let admin = UserPrincipal {
            user_id: Uuid::nil().to_string(),
            group_ids: vec![],
            permissions: vec!["user.read".into()],
        };
        let refused = accounts
            .list_accounts(Request::new(ListAccountsRequest {
                principal: Some(Principal {
                    kind: Some(Kind::User(admin)),
                }),
                limit: 1,
                offset: 0,
            }))
            .await
            .unwrap_err();
        assert_eq!(refused.code(), Code::PermissionDenied);
        assert_eq!(rejection::reason(&refused), None);
    }
}
