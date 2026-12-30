//! Legt den ersten Admin an oder gibt ihm einen neuen Einrichtungslink (Epic R1).

use service_core::contracts::{AccountStatus, Role};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::audit::{self, Event};
use crate::auth::AuthError;
use crate::link;
use crate::token::Token;

/// Sperrt parallele Bootstraps, solange es noch kein Konto gibt.
const BOOTSTRAP_LOCK: i64 = 0x666c_6167_6d65_0001;

#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error("Der erste Admin hat schon einen Passkey. Es wurde nichts geändert.")]
    AlreadySetUp,
    #[error("Der erste Admin ist gesperrt oder deaktiviert. Es wurde nichts geändert.")]
    NotActive,
    #[error("Benutzername ungültig: 1 bis 64 Zeichen aus a-z, 0-9, Punkt, _ und -")]
    UserName,
    #[error("Datenbankfehler")]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Link(#[from] AuthError),
}

pub struct Bootstrap {
    pub user_name: String,
    pub created: bool,
    pub link_token: Token,
}

pub(crate) fn valid_user_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// Ordnet Änderungen an Rolle, Status, Links, Passkeys, TOTP und neue Sessions eines Kontos
/// nacheinander, damit etwa Anmeldung und Sperre sich nicht überholen. Wer mehrere Konten
/// braucht, sperrt sie nach ID sortiert. Gilt bis zum Ende der Transaktion.
pub(crate) async fn lock_account(
    tx: &mut Transaction<'_, Postgres>,
    account: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
        .bind(account)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn run(pool: &PgPool, user_name: &str) -> Result<Bootstrap, BootstrapError> {
    if !valid_user_name(user_name) {
        return Err(BootstrapError::UserName);
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(BOOTSTRAP_LOCK)
        .execute(&mut *tx)
        .await?;
    let existing: Option<(Uuid, String)> =
        sqlx::query_as("SELECT id, user_name FROM iam.accounts WHERE is_bootstrap_admin")
            .fetch_optional(&mut *tx)
            .await?;
    let created = existing.is_none();
    let (account, user_name) = match existing {
        Some(found) => found,
        None => {
            sqlx::query_as(
                "INSERT INTO iam.accounts (user_name, display_name, is_bootstrap_admin, role)
                 VALUES ($1, $1, true, $2) RETURNING id, user_name",
            )
            .bind(user_name)
            .bind(Role::Admin.as_str())
            .fetch_one(&mut *tx)
            .await?
        }
    };
    lock_account(&mut tx, account).await?;
    if link::has_passkey(&mut tx, account).await? {
        return Err(BootstrapError::AlreadySetUp);
    }
    let status: String = sqlx::query_scalar("SELECT status FROM iam.accounts WHERE id = $1")
        .bind(account)
        .fetch_one(&mut *tx)
        .await?;
    // Der Link gälte erst nach dem Aktivieren, und das macht offene Links nicht ungültig.
    if status != AccountStatus::Active.as_str() {
        return Err(BootstrapError::NotActive);
    }
    let link_token = link::issue(&mut tx, account).await?.token;
    audit::record(&mut tx, Event::Bootstrap, account).await?;
    tx.commit().await?;
    Ok(Bootstrap {
        user_name,
        created,
        link_token,
    })
}
