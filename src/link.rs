//! Einrichtungslinks: ausstellen, ungültig machen, Adresse bauen.

use sqlx::{Postgres, Transaction};
use url::Url;
use uuid::Uuid;

use crate::auth::AuthError;
use crate::token::Token;

/// Adresse der Seite, die einen Einrichtungslink entgegennimmt.
#[derive(Debug, Clone)]
pub struct SetupPage(Url);

impl SetupPage {
    /// `public_url` ist die Adresse der Weboberfläche.
    pub fn new(public_url: &str) -> Result<Self, url::ParseError> {
        Url::parse(public_url)?.join("setup").map(Self)
    }

    /// Im Fragment, damit der Token in keinem Serverlog steht.
    #[must_use]
    pub fn link(&self, token: &Token) -> String {
        let mut link = self.0.clone();
        link.set_fragment(Some(&format!("token={}", token.expose())));
        link.into()
    }
}

/// Ein offener Link mit seinem Ablauf in Mikrosekunden seit 1970-01-01 UTC.
pub(crate) struct Issued {
    pub token: Token,
    pub expires_at_micros: i64,
}

/// Verlangt wie [`issue`] vorher `lock_account`.
pub(crate) async fn revoke_open(
    tx: &mut Transaction<'_, Postgres>,
    account: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE iam.setup_links SET revoked_at = now()
         WHERE account_id = $1 AND used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(account)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Neuer Link, der jeden offenen ersetzt.
pub(crate) async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    account: Uuid,
) -> Result<Issued, AuthError> {
    revoke_open(tx, account).await?;
    let token = Token::random()?;
    let expires_at_micros = sqlx::query_scalar(
        "INSERT INTO iam.setup_links (account_id, token_hash, expires_at)
         VALUES ($1, $2, now() + interval '24 hours')
         RETURNING (extract(epoch FROM expires_at) * 1000000)::bigint",
    )
    .bind(account)
    .bind(token.hash())
    .fetch_one(&mut **tx)
    .await?;
    Ok(Issued {
        token,
        expires_at_micros,
    })
}

pub(crate) async fn has_passkey(
    tx: &mut Transaction<'_, Postgres>,
    account: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT FROM iam.passkeys WHERE account_id = $1)")
        .bind(account)
        .fetch_one(&mut **tx)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_is_only_in_the_fragment() {
        let token = Token::random().unwrap();
        for base in ["https://bilder.example", "https://bilder.example/"] {
            assert_eq!(
                SetupPage::new(base).unwrap().link(&token),
                format!("https://bilder.example/setup#token={}", token.expose())
            );
        }
        assert!(SetupPage::new("bilder.example").is_err());
    }
}
