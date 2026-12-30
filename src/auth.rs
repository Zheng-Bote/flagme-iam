//! Einrichten, Anmelden und Sessions. Die Prüfung der Passkeys macht webauthn (AD-24).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use service_core::caller::Denied;
use service_core::client::Channel;
use service_core::context;
use service_core::contracts::Role;
use service_core::contracts::webauthn::v1::webauthn_service_client::WebauthnServiceClient;
use service_core::contracts::webauthn::v1::{
    FinishAuthenticationRequest, FinishRegistrationRequest, StartAuthenticationRequest,
    StartRegistrationRequest,
};
use service_core::db::{self, BeginError, DbError};
use service_core::secrets::{Key, SecretError};
use sqlx::{PgPool, Postgres, Transaction};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

use crate::audit::{self, Event};
use crate::bootstrap::lock_account;
use crate::token::{RandomError, Token, hash_received};

const PURGE_INTERVAL: Duration = Duration::from_secs(60);
/// Nach langem Stillstand kann viel zu löschen sein.
const PURGE_TIMEOUT: Duration = Duration::from_secs(30);

/// Bedingung für eine noch gültige Session `s` des Kontos `a` (AD-47).
macro_rules! session_is_valid {
    () => {
        "a.status = 'active'
               AND s.last_used_at > now() - interval '7 days'
               AND s.created_at > now() - interval '30 days'"
    };
}
pub(crate) use session_is_valid;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// Unbekannt, abgelaufen, ersetzt oder benutzt: nach außen nicht unterscheidbar.
    #[error("Einrichtungslink ungültig")]
    LinkInvalid,
    #[error("Vorgang oder Passkey abgewiesen")]
    Rejected,
    #[error("keine gültige Session")]
    Unauthenticated,
    #[error("Eingabe ungültig")]
    Invalid,
    #[error("Konto unbekannt")]
    AccountNotFound,
    #[error("Benutzername vergeben")]
    UserNameTaken,
    #[error("Gruppenname vergeben")]
    GroupNameTaken,
    /// Nie erlaubt oder nicht in diesem Zustand des Kontos.
    #[error("Änderung nicht erlaubt")]
    ChangeNotAllowed,
    /// Beim Bestätigen; TOTP gilt weiter nicht.
    #[error("TOTP-Code falsch")]
    TotpCodeInvalid,
    #[error("Anmeldung zu alt")]
    LoginTooOld,
    #[error(transparent)]
    Denied(#[from] Denied),
    #[error("Zeit des Aufrufs abgelaufen")]
    Deadline,
    #[error("Datenbank: {0}")]
    Database(DbError),
    #[error("webauthn antwortet nicht: {0:?}")]
    Webauthn(tonic::Code),
    #[error(transparent)]
    Random(#[from] RandomError),
    /// Falscher Schlüssel, vertauschte oder veränderte Zeile.
    #[error(transparent)]
    Secret(#[from] SecretError),
    #[error("mit diesem TOTP-Geheimnis lässt sich nicht rechnen")]
    TotpUnusable,
}

impl AuthError {
    /// Eine Abhängigkeit fehlt gerade; Wiederholen kann helfen (AD-11).
    #[must_use]
    pub fn is_outage(&self) -> bool {
        match self {
            Self::Deadline => true,
            Self::Database(error) => error.is_outage(),
            // `Unknown` meldet tonic auch bei einer abgerissenen Verbindung.
            Self::Webauthn(code) => matches!(
                code,
                tonic::Code::Unavailable | tonic::Code::Cancelled | tonic::Code::Unknown
            ),
            _ => false,
        }
    }
}

impl From<DbError> for AuthError {
    fn from(error: DbError) -> Self {
        match error {
            DbError::Deadline => Self::Deadline,
            error => Self::Database(error),
        }
    }
}

impl From<sqlx::Error> for AuthError {
    fn from(error: sqlx::Error) -> Self {
        DbError::from(error).into()
    }
}

impl From<BeginError> for AuthError {
    fn from(error: BeginError) -> Self {
        DbError::from(error).into()
    }
}

impl From<tonic::Status> for AuthError {
    fn from(status: tonic::Status) -> Self {
        match status.code() {
            tonic::Code::InvalidArgument => Self::Rejected,
            tonic::Code::DeadlineExceeded => Self::Deadline,
            code => Self::Webauthn(code),
        }
    }
}

pub struct Ceremony {
    pub id: Uuid,
    pub options_json: String,
}

/// Ein Konto mit gültiger Session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: Uuid,
    /// `None`, wenn dieser Stand die Rolle nicht kennt; dann ist nichts erlaubt (AD-10).
    pub role: Option<Role>,
    pub groups: Vec<Uuid>,
    /// Nur ein bestätigtes TOTP zählt.
    pub has_totp: bool,
}

pub struct SignedIn {
    pub account: Account,
    pub session: Token,
}

#[derive(Clone)]
pub struct Auth {
    pub(crate) pool: PgPool,
    webauthn: WebauthnServiceClient<Channel>,
    /// Nur für TOTP-Geheimnisse, getrennt vom Schlüssel der Geheimnisdatei (AD-26).
    pub(crate) totp_key: Arc<Key>,
}

/// Nur die Kennung des Passkeys; den Rest prüft webauthn.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialRef {
    raw_id: String,
}

fn credential_id(response_json: &str) -> Option<Vec<u8>> {
    let parsed: CredentialRef = serde_json::from_str(response_json).ok()?;
    URL_SAFE_NO_PAD.decode(parsed.raw_id).ok()
}

/// Jede neue Session ist eine Anmeldung und steht als solche im Audit-Log. Verlangt vorher
/// `lock_account` und danach die Prüfung des Status: Sonst überlebte die Session eine
/// gleichzeitige Sperre.
pub(crate) async fn open_session(
    tx: &mut Transaction<'_, Postgres>,
    account: Uuid,
) -> Result<SignedIn, AuthError> {
    let session = Token::random()?;
    let (role, groups, has_totp): (String, Vec<Uuid>, bool) = sqlx::query_as(
        "INSERT INTO iam.sessions AS s (account_id, token_hash) VALUES ($1, $2)
         RETURNING (SELECT a.role FROM iam.accounts a WHERE a.id = s.account_id),
                   ARRAY(SELECT m.group_id FROM iam.group_members m
                         WHERE m.account_id = s.account_id ORDER BY m.group_id),
                   EXISTS (SELECT FROM iam.totp t
                           WHERE t.account_id = s.account_id AND t.confirmed_at IS NOT NULL)",
    )
    .bind(account)
    .bind(session.hash())
    .fetch_one(&mut **tx)
    .await?;
    audit::record(tx, Event::SignedIn, account).await?;
    Ok(SignedIn {
        account: Account {
            id: account,
            role: Role::from_name(&role),
            groups,
            has_totp,
        },
        session,
    })
}

impl Auth {
    #[must_use]
    pub fn new(pool: PgPool, webauthn: Channel, totp_key: Key) -> Self {
        Self {
            pool,
            webauthn: WebauthnServiceClient::new(webauthn),
            totp_key: Arc::new(totp_key),
        }
    }

    pub async fn start_setup(&self, link_token: &str) -> Result<Ceremony, AuthError> {
        let hash = hash_received(link_token).ok_or(AuthError::LinkInvalid)?;
        let mut tx = db::begin(&self.pool).await?;
        let (link, account, user_name, display_name): (Uuid, Uuid, String, String) =
            sqlx::query_as(
                "SELECT l.id, a.id, a.user_name, a.display_name
                 FROM iam.setup_links l JOIN iam.accounts a ON a.id = l.account_id
                 WHERE l.token_hash = $1 AND l.used_at IS NULL AND l.revoked_at IS NULL
                   AND l.expires_at > now() AND a.status = 'active'",
            )
            .bind(hash)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AuthError::LinkInvalid)?;
        let exclude_credential_ids =
            sqlx::query_scalar("SELECT credential_id FROM iam.passkeys WHERE account_id = $1")
                .bind(account)
                .fetch_all(&mut *tx)
                .await?;
        tx.commit().await?;
        let started = self
            .webauthn
            .clone()
            .start_registration(StartRegistrationRequest {
                user_id: account.to_string(),
                user_name,
                display_name,
                exclude_credential_ids,
            })
            .await?
            .into_inner();

        let mut tx = db::begin(&self.pool).await?;
        lock_account(&mut tx, account).await?;
        // Ein neuer Start ersetzt den vorigen Zwischenstand desselben Links.
        sqlx::query("DELETE FROM iam.ceremonies WHERE setup_link_id = $1")
            .bind(link)
            .execute(&mut *tx)
            .await?;
        // Der Link kann inzwischen ersetzt oder benutzt worden sein.
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO iam.ceremonies (setup_link_id, kind, state, expires_at)
             SELECT id, 'setup', $2, now() + interval '5 minutes' FROM iam.setup_links
             WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > now()
             RETURNING id",
        )
        .bind(link)
        .bind(started.state)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::LinkInvalid)?;
        tx.commit().await?;
        Ok(Ceremony {
            id,
            options_json: started.options_json,
        })
    }

    pub async fn finish_setup(
        &self,
        ceremony: Uuid,
        response_json: String,
    ) -> Result<SignedIn, AuthError> {
        // Sofort gelöscht und festgeschrieben: Jeder Zwischenstand gilt nur einmal.
        let mut tx = db::begin(&self.pool).await?;
        let (link, state): (Uuid, Vec<u8>) = sqlx::query_as(
            "DELETE FROM iam.ceremonies WHERE id = $1 AND kind = 'setup' AND expires_at > now()
             RETURNING setup_link_id, state",
        )
        .bind(ceremony)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::Rejected)?;
        tx.commit().await?;
        let passkey = self
            .webauthn
            .clone()
            .finish_registration(FinishRegistrationRequest {
                state,
                response_json,
            })
            .await?
            .into_inner();

        let mut tx = db::begin(&self.pool).await?;
        let account: Uuid =
            sqlx::query_scalar("SELECT account_id FROM iam.setup_links WHERE id = $1")
                .bind(link)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(AuthError::Rejected)?;
        lock_account(&mut tx, account).await?;
        let used = sqlx::query(
            "UPDATE iam.setup_links l SET used_at = now() FROM iam.accounts a
             WHERE l.id = $1 AND l.used_at IS NULL AND l.revoked_at IS NULL
               AND l.expires_at > now() AND a.id = l.account_id AND a.status = 'active'",
        )
        .bind(link)
        .execute(&mut *tx)
        .await?;
        if used.rows_affected() != 1 {
            return Err(AuthError::Rejected);
        }
        let stored = sqlx::query(
            "INSERT INTO iam.passkeys (account_id, credential_id, credential)
             VALUES ($1, $2, $3) ON CONFLICT (credential_id) DO NOTHING",
        )
        .bind(account)
        .bind(passkey.credential_id)
        .bind(passkey.credential)
        .execute(&mut *tx)
        .await?;
        if stored.rows_affected() != 1 {
            return Err(AuthError::Rejected);
        }
        audit::record(&mut tx, Event::PasskeyRegistered, account).await?;
        let signed_in = open_session(&mut tx, account).await?;
        tx.commit().await?;
        tracing::info!(%account, "Passkey eingerichtet");
        Ok(signed_in)
    }

    pub async fn start_login(&self) -> Result<Ceremony, AuthError> {
        let started = self
            .webauthn
            .clone()
            .start_authentication(StartAuthenticationRequest {})
            .await?
            .into_inner();
        let mut tx = db::begin(&self.pool).await?;
        let id = sqlx::query_scalar(
            "INSERT INTO iam.ceremonies (kind, state, expires_at)
             VALUES ('login', $1, now() + interval '5 minutes') RETURNING id",
        )
        .bind(started.state)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Ceremony {
            id,
            options_json: started.options_json,
        })
    }

    pub async fn finish_login(
        &self,
        ceremony: Uuid,
        response_json: String,
    ) -> Result<SignedIn, AuthError> {
        let mut tx = db::begin(&self.pool).await?;
        let state: Vec<u8> = sqlx::query_scalar(
            "DELETE FROM iam.ceremonies WHERE id = $1 AND kind = 'login' AND expires_at > now()
             RETURNING state",
        )
        .bind(ceremony)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::Rejected)?;
        // Schon hier festgeschrieben: Auch eine abgewiesene Antwort verbraucht den Vorgang.
        tx.commit().await?;
        let credential_id = credential_id(&response_json).ok_or(AuthError::Rejected)?;

        let mut tx = db::begin(&self.pool).await?;
        let (passkey, account, credential): (Uuid, Uuid, Vec<u8>) = sqlx::query_as(
            "SELECT p.id, a.id, p.credential
             FROM iam.passkeys p JOIN iam.accounts a ON a.id = p.account_id
             WHERE p.credential_id = $1 AND a.status = 'active'",
        )
        .bind(credential_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::Rejected)?;
        tx.commit().await?;
        let verified = self
            .webauthn
            .clone()
            .finish_authentication(FinishAuthenticationRequest {
                state,
                response_json,
                credential: credential.clone(),
                user_id: account.to_string(),
            })
            .await?
            .into_inner();
        let mut tx = db::begin(&self.pool).await?;
        lock_account(&mut tx, account).await?;
        // Nur wenn der geprüfte Stand noch gilt: Sonst hat eine gleichzeitige Anmeldung
        // den Zähler schon erhöht, oder das Konto ist inzwischen gesperrt. Während des
        // Aufrufs an webauthn bleibt so keine Datenbankverbindung belegt.
        let updated = sqlx::query(
            "UPDATE iam.passkeys p SET credential = $2, last_used_at = now()
             FROM iam.accounts a
             WHERE p.id = $1 AND p.credential = $3
               AND a.id = p.account_id AND a.status = 'active'",
        )
        .bind(passkey)
        .bind(verified.credential)
        .bind(credential)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(AuthError::Rejected);
        }
        let signed_in = open_session(&mut tx, account).await?;
        tx.commit().await?;
        tracing::info!(%account, "angemeldet");
        Ok(signed_in)
    }

    /// Liest Rolle und Gruppen jedes Mal neu: Ein Wechsel wirkt ab der nächsten Anfrage.
    pub async fn resolve_session(&self, token: &str) -> Result<Account, AuthError> {
        let hash = hash_received(token).ok_or(AuthError::Unauthenticated)?;
        let mut tx = db::begin(&self.pool).await?;
        type Found = (Uuid, Uuid, String, Vec<Uuid>, bool, bool);
        let (session, id, role, groups, has_totp, stale): Found = sqlx::query_as(concat!(
            "SELECT s.id, a.id, a.role,
                    ARRAY(SELECT m.group_id FROM iam.group_members m
                          WHERE m.account_id = a.id ORDER BY m.group_id),
                    EXISTS (SELECT FROM iam.totp t
                            WHERE t.account_id = a.id AND t.confirmed_at IS NOT NULL),
                    s.last_used_at < now() - interval '5 minutes'
             FROM iam.sessions s JOIN iam.accounts a ON a.id = s.account_id
             WHERE s.token_hash = $1 AND ",
            session_is_valid!()
        ))
        .bind(hash)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::Unauthenticated)?;
        // Nicht bei jedem Request schreiben; fünf Minuten sind gegen sieben Tage belanglos.
        if stale {
            sqlx::query("UPDATE iam.sessions SET last_used_at = now() WHERE id = $1")
                .bind(session)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(Account {
            id,
            role: Role::from_name(&role),
            groups,
            has_totp,
        })
    }

    /// Löscht Abgelaufenes. Gültig ist es schon vorher nicht mehr, das prüft jede Abfrage selbst.
    pub async fn purge(&self) -> Result<(), AuthError> {
        let mut tx = db::begin(&self.pool).await?;
        sqlx::query("DELETE FROM iam.ceremonies WHERE expires_at <= now()")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM iam.totp
             WHERE confirmed_at IS NULL AND created_at <= now() - interval '15 minutes'",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM iam.sessions WHERE id IN (
                 SELECT id FROM iam.sessions
                 WHERE last_used_at <= now() - interval '7 days'
                    OR created_at <= now() - interval '30 days'
                 ORDER BY id FOR UPDATE)",
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Außer dem Sperren eines Kontos und dem Zurücksetzen seiner Faktoren löscht nur dies
    /// mehrere Zeilen auf einmal. Alle nehmen TOTP vor den Sessions und Sessions in der
    /// Reihenfolge ihrer ID, damit sie sich nicht verklemmen. Läuft, bis der Service endet.
    pub async fn run_purge(&self) {
        loop {
            tokio::time::sleep(PURGE_INTERVAL).await;
            if let Err(error) = context::limit(PURGE_TIMEOUT, self.purge()).await {
                tracing::warn!(%error, "Aufräumen fehlgeschlagen");
            }
        }
    }

    /// Löscht die Session. Ein Ereignis ist das nur, wenn sie noch galt; von mehreren
    /// gleichzeitigen Aufrufen löscht genau einer die Zeile.
    pub async fn logout(&self, token: &str) -> Result<(), AuthError> {
        if let Some(hash) = hash_received(token) {
            let mut tx = db::begin(&self.pool).await?;
            let ended: Option<(Uuid, bool)> = sqlx::query_as(concat!(
                "DELETE FROM iam.sessions s USING iam.accounts a
                 WHERE s.token_hash = $1 AND a.id = s.account_id
                 RETURNING a.id, ",
                session_is_valid!()
            ))
            .bind(hash)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some((account, true)) = ended {
                audit::record(&mut tx, Event::SignedOut, account).await?;
            }
            tx.commit().await?;
        }
        Ok(())
    }
}
