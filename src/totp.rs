//! TOTP nach RFC 6238: einrichten, bestätigen und damit anmelden (AD-47).
//!
//! Zählen, Prüfen und Verbrauchen eines Codes laufen unter der Sperre des Kontos, und es
//! gilt die Uhr der Datenbank.

use qrcodegen::{QrCode, QrCodeEcc};
use service_core::db;
use service_core::secrets::SealedValue;
use sqlx::{Postgres, Transaction};
use totp_rs::{Builder, Totp};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{self, Event};
use crate::auth::{Auth, AuthError, SignedIn, open_session, session_is_valid};
use crate::bootstrap::{lock_account, valid_user_name};
use crate::link::has_passkey;
use crate::token::{RandomError, hash_received};

const TABLE: &str = "iam.totp";
/// Empfohlene Länge für SHA-1 (RFC 4226, Abschnitt 4).
const SECRET_LEN: usize = 20;
const ISSUER: &str = "FlagMe";

/// Rechnet für Namen ohne TOTP mit, damit die Antwortzeit wenig verrät; das Ergebnis zählt nie.
const STAND_IN: ([u8; SECRET_LEN], i64) = ([0; SECRET_LEN], 1_000_000_000);

/// So viele Fehlversuche in Folge bleiben ohne Bremse.
const FREE_FAILURES: i32 = 4;
const FIRST_PAUSE_SECONDS: i32 = 60;
const LONGEST_PAUSE_SECONDS: i32 = 60 * 60;

/// Ein offener Versuch. Ohne `Debug`, damit das Geheimnis nicht versehentlich im Log landet.
pub struct TotpSetup {
    /// Base32 ohne Auffüllung.
    pub secret: Zeroizing<String>,
    /// Je Zeile des QR-Codes ein Text aus `0` und `1`.
    pub qr_rows: Vec<String>,
}

/// SHA-1, sechs Stellen, 30 Sekunden, ein Schritt Abweichung: Das verstehen alle Apps.
fn totp(secret: &[u8], user_name: &str) -> Result<Totp, AuthError> {
    Builder::new()
        .with_secret(secret)
        .with_issuer(Some(ISSUER))
        .with_account_name(user_name)
        .build()
        .map_err(|_| AuthError::TotpUnusable)
}

/// Der Zeitschritt, zu dem der Code gehört, wenn er um `now` (Sekunden seit 1970) gilt.
fn matched_step(totp: &Totp, code: &str, now: i64) -> Option<i64> {
    let step = totp.check(code, u64::try_from(now).ok()?)?;
    i64::try_from(step).ok()
}

fn qr_rows(totp: &Totp) -> Result<Vec<String>, AuthError> {
    let url = Zeroizing::new(totp.to_url().map_err(|_| AuthError::TotpUnusable)?);
    let code = QrCode::encode_text(&url, QrCodeEcc::Medium).map_err(|_| AuthError::TotpUnusable)?;
    let row = |y| {
        (0..code.size())
            .map(|x| if code.get_module(x, y) { '1' } else { '0' })
            .collect()
    };
    Ok((0..code.size()).map(row).collect())
}

/// Sekunden, für die nach so vielen Fehlversuchen in Folge kein Code mehr zählt.
fn pause_seconds(failures: i32) -> Option<i32> {
    let doublings = u32::try_from(failures - FREE_FAILURES - 1).ok()?;
    let factor = 2_i32.saturating_pow(doublings);
    Some(
        FIRST_PAUSE_SECONDS
            .saturating_mul(factor)
            .min(LONGEST_PAUSE_SECONDS),
    )
}

/// Konto und Name zu einer höchstens zehn Minuten alten Anmeldung. Sperrt das Konto.
async fn recent_login(
    tx: &mut Transaction<'_, Postgres>,
    session_token: &str,
) -> Result<(Uuid, String), AuthError> {
    let hash = hash_received(session_token).ok_or(AuthError::Unauthenticated)?;
    let account: Uuid =
        sqlx::query_scalar("SELECT account_id FROM iam.sessions WHERE token_hash = $1")
            .bind(&hash)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(AuthError::Unauthenticated)?;
    lock_account(tx, account).await?;
    // Erst jetzt geprüft: Eine gleichzeitige Sperre des Kontos hat die Session gelöscht.
    let (user_name, recent): (String, bool) = sqlx::query_as(concat!(
        "SELECT a.user_name, s.created_at >= now() - interval '10 minutes'
         FROM iam.sessions s JOIN iam.accounts a ON a.id = s.account_id
         WHERE s.token_hash = $1 AND ",
        session_is_valid!()
    ))
    .bind(hash)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(AuthError::Unauthenticated)?;
    if recent {
        Ok((account, user_name))
    } else {
        Err(AuthError::LoginTooOld)
    }
}

#[derive(sqlx::FromRow)]
struct Open {
    key_id: String,
    secret: Vec<u8>,
    now: i64,
}

#[derive(sqlx::FromRow)]
struct Active {
    key_id: String,
    secret: Vec<u8>,
    last_step: i64,
    failures: i32,
    braked: bool,
    now: i64,
}

impl Auth {
    fn open_secret(
        &self,
        account: Uuid,
        key_id: String,
        ciphertext: Vec<u8>,
    ) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        let sealed = SealedValue { key_id, ciphertext };
        Ok(self.totp_key.open_value(TABLE, account, &sealed)?)
    }

    /// Neues Geheimnis für ein Konto ohne aktives TOTP; ein offener Versuch gilt nicht mehr.
    pub async fn start_totp(&self, session_token: &str) -> Result<TotpSetup, AuthError> {
        let mut tx = db::begin(&self.pool).await?;
        let (account, user_name) = recent_login(&mut tx, session_token).await?;
        // TOTP ist immer der zweite Faktor neben einem Passkey, nie der einzige.
        if !has_passkey(&mut tx, account).await? {
            return Err(AuthError::ChangeNotAllowed);
        }
        let mut secret = Zeroizing::new([0_u8; SECRET_LEN]);
        getrandom::fill(secret.as_mut_slice()).map_err(|_| RandomError)?;
        let sealed = self
            .totp_key
            .seal_value(TABLE, account, secret.as_slice())?;
        sqlx::query("DELETE FROM iam.totp WHERE account_id = $1 AND confirmed_at IS NULL")
            .bind(account)
            .execute(&mut *tx)
            .await?;
        // Übrig ist höchstens ein aktives TOTP, und das bleibt.
        let stored = sqlx::query(
            "INSERT INTO iam.totp (account_id, key_id, secret) VALUES ($1, $2, $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(account)
        .bind(sealed.key_id)
        .bind(sealed.ciphertext)
        .execute(&mut *tx)
        .await?;
        if stored.rows_affected() != 1 {
            return Err(AuthError::ChangeNotAllowed);
        }
        let totp = totp(secret.as_slice(), &user_name)?;
        let setup = TotpSetup {
            secret: Zeroizing::new(totp.secret().to_base32()),
            qr_rows: qr_rows(&totp)?,
        };
        tx.commit().await?;
        Ok(setup)
    }

    /// Aktiviert den offenen Versuch. Der Code ist damit verbraucht.
    pub async fn finish_totp(&self, session_token: &str, code: &str) -> Result<(), AuthError> {
        let mut tx = db::begin(&self.pool).await?;
        let (account, user_name) = recent_login(&mut tx, session_token).await?;
        // `FOR UPDATE`: Das Aufräumen löscht offene Versuche ohne die Sperre des Kontos.
        let open: Open = sqlx::query_as(
            "SELECT key_id, secret, floor(extract(epoch FROM clock_timestamp()))::bigint AS now
             FROM iam.totp WHERE account_id = $1 AND confirmed_at IS NULL
               AND created_at > now() - interval '15 minutes'
             FOR UPDATE",
        )
        .bind(account)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::ChangeNotAllowed)?;
        let secret = self.open_secret(account, open.key_id, open.secret)?;
        let step = matched_step(&totp(&secret, &user_name)?, code, open.now)
            .ok_or(AuthError::TotpCodeInvalid)?;
        sqlx::query(
            "UPDATE iam.totp SET confirmed_at = now(), last_step = $2 WHERE account_id = $1",
        )
        .bind(account)
        .bind(step)
        .execute(&mut *tx)
        .await?;
        audit::record(&mut tx, Event::TotpRegistered, account).await?;
        tx.commit().await?;
        tracing::info!(%account, "TOTP eingerichtet");
        Ok(())
    }

    /// Jede Abweisung ist `Rejected`. Ein Name ohne aktives TOTP nimmt denselben Weg mit
    /// einer Konto-ID, zu der es keine Zeile gibt. Sie hängt nur vom Namen ab, damit
    /// gleichzeitige Versuche auch bei unbekannten Namen aufeinander warten.
    pub async fn login_with_totp(
        &self,
        user_name: &str,
        code: &str,
    ) -> Result<SignedIn, AuthError> {
        // Was kein Name sein kann, etwa mit NUL, nimmt PostgreSQL gar nicht erst an.
        let user_name = if valid_user_name(user_name) {
            user_name
        } else {
            ""
        };
        let mut tx = db::begin(&self.pool).await?;
        let account: Uuid = sqlx::query_scalar(
            "SELECT coalesce((SELECT id FROM iam.accounts WHERE user_name = $1), md5($1)::uuid)",
        )
        .bind(user_name)
        .fetch_one(&mut *tx)
        .await?;
        lock_account(&mut tx, account).await?;
        let active: Option<Active> = sqlx::query_as(
            "SELECT t.key_id, t.secret, t.last_step, t.failures,
                    coalesce(t.locked_until > clock_timestamp(), false) AS braked,
                    floor(extract(epoch FROM clock_timestamp()))::bigint AS now
             FROM iam.totp t JOIN iam.accounts a ON a.id = t.account_id
             WHERE t.account_id = $1 AND t.confirmed_at IS NOT NULL AND a.status = 'active'",
        )
        .bind(account)
        .fetch_optional(&mut *tx)
        .await?;

        let (secret, last_step, failures, usable, now) = match active {
            Some(active) => (
                self.open_secret(account, active.key_id, active.secret)?,
                active.last_step,
                active.failures,
                !active.braked,
                active.now,
            ),
            None => (
                Zeroizing::new(STAND_IN.0.to_vec()),
                i64::MAX,
                0,
                false,
                STAND_IN.1,
            ),
        };
        let step =
            matched_step(&totp(&secret, "")?, code, now).filter(|&step| usable && step > last_step);

        let Some(step) = step else {
            // Während der Bremse zählt nichts, sonst hielte ein Angreifer sie ewig aufrecht.
            let failures = failures.saturating_add(1);
            sqlx::query(
                "UPDATE iam.totp SET failures = $2,
                        locked_until = clock_timestamp() + make_interval(secs => $3)
                 WHERE account_id = $1 AND $4",
            )
            .bind(account)
            .bind(failures)
            .bind(pause_seconds(failures).map(f64::from))
            .bind(usable)
            .execute(&mut *tx)
            .await?;
            // Vor der Antwort festgeschrieben: Der Fehlversuch bleibt gespeichert.
            tx.commit().await?;
            return Err(AuthError::Rejected);
        };
        sqlx::query(
            "UPDATE iam.totp SET last_step = $2, failures = 0, locked_until = NULL
             WHERE account_id = $1",
        )
        .bind(account)
        .bind(step)
        .execute(&mut *tx)
        .await?;
        let signed_in = open_session(&mut tx, account).await?;
        tx.commit().await?;
        tracing::info!(%account, "mit TOTP angemeldet");
        Ok(signed_in)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238, Anhang B, SHA-1; von den acht Stellen dort gelten hier die letzten sechs.
    const RFC_SECRET: &[u8] = b"12345678901234567890";
    const RFC_VECTORS: [(i64, &str); 6] = [
        (59, "287082"),
        (1_111_111_109, "081804"),
        (1_111_111_111, "050471"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
        (20_000_000_000, "353130"),
    ];

    #[test]
    fn codes_follow_rfc_6238() {
        let totp = totp(RFC_SECRET, "eva").unwrap();
        for (time, code) in RFC_VECTORS {
            let step = time / 30;
            assert_eq!(matched_step(&totp, code, time), Some(step), "{time}");
            // Ein Schritt Abweichung in beide Richtungen, nicht mehr.
            for (now, expected) in [
                (step * 30 - 30, Some(step)),
                (step * 30 + 59, Some(step)),
                (step * 30 - 31, None),
                (step * 30 + 60, None),
            ] {
                if now >= 0 {
                    assert_eq!(matched_step(&totp, code, now), expected, "{time} um {now}");
                }
            }
        }
    }

    #[test]
    fn only_six_digits_are_a_code() {
        let totp = totp(RFC_SECRET, "eva").unwrap();
        for code in [
            "", "28708", "2870820", "94287082", "+87082", " 87082", "28708a", "２87082",
        ] {
            assert_eq!(matched_step(&totp, code, 59), None, "{code:?}");
        }
        assert_eq!(matched_step(&totp, "287082", -1), None);
    }

    #[test]
    fn the_pause_doubles_up_to_an_hour() {
        let minutes: Vec<_> = (0..=13)
            .map(|n| pause_seconds(n).map(|seconds| seconds / 60))
            .collect();
        let none = [None; 5];
        assert_eq!(minutes[..5], none);
        assert_eq!(
            minutes[5..],
            [1, 2, 4, 8, 16, 32, 60, 60, 60].map(Some),
            "ab dem fünften Fehlversuch"
        );
        assert_eq!(pause_seconds(i32::MAX), Some(3600));
    }

    #[test]
    fn the_app_gets_issuer_name_and_secret() {
        let totp = totp(RFC_SECRET, "eva").unwrap();
        // Ohne Angabe gelten in jeder App SHA-1, sechs Stellen und 30 Sekunden.
        assert_eq!(
            totp.to_url().unwrap(),
            "otpauth://totp/FlagMe:eva?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=FlagMe"
        );
        let rows = qr_rows(&totp).unwrap();
        assert!(rows.len() >= 21);
        for row in &rows {
            assert_eq!(row.len(), rows.len());
            assert!(row.bytes().all(|b| matches!(b, b'0' | b'1')));
        }
        // Suchmuster oben links.
        assert!(rows[0].starts_with("11111110"));
        assert!(rows[1].starts_with("10000010"));
        // Auch der längste Name passt hinein.
        let longest = super::totp(RFC_SECRET, &"a".repeat(64)).unwrap();
        assert!(qr_rows(&longest).is_ok());
    }
}
