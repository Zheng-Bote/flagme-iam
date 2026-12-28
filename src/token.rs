//! Geheime Zufallswerte für Einrichtungslinks und Sessions.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

const LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
#[error("keine Zufallszahlen verfügbar")]
pub struct RandomError;

/// Klartext geht genau einmal an den Empfänger; gespeichert wird nur [`hash`].
/// Ohne `Debug` und `Display`, damit er nicht versehentlich im Log landet.
pub struct Token(Zeroizing<String>);

impl Token {
    pub fn random() -> Result<Self, RandomError> {
        let mut bytes = Zeroizing::new([0_u8; LEN]);
        getrandom::fill(bytes.as_mut_slice()).map_err(|_| RandomError)?;
        Ok(Self(Zeroizing::new(
            URL_SAFE_NO_PAD.encode(bytes.as_slice()),
        )))
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn hash(&self) -> Vec<u8> {
        digest(self.expose())
    }
}

fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Hash eines empfangenen Tokens; `None`, wenn es keines von uns sein kann.
#[must_use]
pub fn hash_received(token: &str) -> Option<Vec<u8>> {
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(token).ok()?);
    (bytes.len() == LEN).then(|| digest(token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_unique_and_recognised() {
        let (a, b) = (Token::random().unwrap(), Token::random().unwrap());
        assert_ne!(a.expose(), b.expose());
        assert_eq!(a.expose().len(), 43);
        assert_eq!(hash_received(a.expose()), Some(a.hash()));
        for foreign in ["", "abc", "not base64!", &"A".repeat(44)] {
            assert_eq!(hash_received(foreign), None);
        }
    }
}
