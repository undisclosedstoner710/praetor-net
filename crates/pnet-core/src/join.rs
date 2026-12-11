//! Signed, expiring join tokens.
//!
//! A token is a bearer credential signed with Ed25519. The server keeps only
//! the public half; the token issuer keeps `join.key`. An optional subject
//! binds a token to the handshake name.

use std::fmt;

use anyhow::{bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;

pub const TOKEN_MAGIC: [u8; 4] = *b"PJNT";
pub const TOKEN_VERSION: u8 = 1;
pub const JOIN_PK_LEN: usize = 32;
pub const JOIN_SK_LEN: usize = 32;
pub const TOKEN_MAX_SUBJECT: usize = 32;
pub const TOKEN_SIG_LEN: usize = 64;
/// magic + version + issued + expires + subject length + max subject + signature
pub const TOKEN_MAX_LEN: usize = 4 + 1 + 8 + 8 + 1 + TOKEN_MAX_SUBJECT + TOKEN_SIG_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    pub issued_at: u64,
    pub expires_at: u64,
    /// Empty means that the token is not bound to a player name.
    pub subject: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenError {
    Malformed,
    BadSignature,
    Expired,
    NameMismatch,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed join token",
            Self::BadSignature => "bad join token signature",
            Self::Expired => "join token expired",
            Self::NameMismatch => "join token is for another name",
        })
    }
}

impl std::error::Error for TokenError {}

/// Generate an Ed25519 signing seed and its public verification key.
pub fn generate_keypair() -> Result<([u8; JOIN_SK_LEN], [u8; JOIN_PK_LEN])> {
    let signing = SigningKey::generate(&mut OsRng);
    Ok((signing.to_bytes(), signing.verifying_key().to_bytes()))
}

/// Issue a URL-safe token. `subject` empty means any handshake name.
pub fn issue(
    signing_key: &[u8],
    subject: Option<&str>,
    ttl_secs: u64,
    now_unix: u64,
) -> Result<String> {
    if signing_key.len() != JOIN_SK_LEN {
        bail!("join secret key must be {JOIN_SK_LEN} bytes");
    }
    if ttl_secs == 0 {
        bail!("join token lifetime must be more than zero seconds");
    }
    let subject = subject.unwrap_or("").trim();
    if subject.len() > TOKEN_MAX_SUBJECT {
        bail!("join token subject must be at most {TOKEN_MAX_SUBJECT} bytes");
    }
    if subject.chars().any(char::is_control) {
        bail!("join token subject must not contain control characters");
    }
    let expires_at = now_unix
        .checked_add(ttl_secs)
        .ok_or_else(|| anyhow::anyhow!("join token lifetime overflows the clock"))?;
    let payload = payload(now_unix, expires_at, subject);
    let key = SigningKey::from_bytes(signing_key.try_into().expect("length checked above"));
    let signature = key.sign(&payload).to_bytes();
    let mut token = payload;
    token.extend_from_slice(&signature);
    Ok(URL_SAFE_NO_PAD.encode(token))
}

/// Decode a token string. The bytes are not trusted until `verify` runs.
pub fn decode(token: &str) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(token.trim())
        .map_err(|_| anyhow::anyhow!("join token is not valid base64"))?;
    if bytes.len() > TOKEN_MAX_LEN {
        bail!("join token is too large");
    }
    Ok(bytes)
}

/// Verify a token and return its claims.
///
/// A token with no subject is valid for any handshake name. A token with a
/// subject must match `expected_subject`.
pub fn verify(
    token: &[u8],
    public_key: &[u8; JOIN_PK_LEN],
    expected_subject: Option<&str>,
    now_unix: u64,
) -> Result<Claims, TokenError> {
    if token.len() < 4 + 1 + 8 + 8 + 1 + TOKEN_SIG_LEN || token.len() > TOKEN_MAX_LEN {
        return Err(TokenError::Malformed);
    }
    if token[..4] != TOKEN_MAGIC || token[4] != TOKEN_VERSION {
        return Err(TokenError::Malformed);
    }
    let subject_len = token[21] as usize;
    let body_len = 22 + subject_len;
    if subject_len > TOKEN_MAX_SUBJECT || token.len() != body_len + TOKEN_SIG_LEN {
        return Err(TokenError::Malformed);
    }
    let subject_bytes = &token[22..body_len];
    let subject = if subject_bytes.is_empty() {
        None
    } else {
        Some(
            std::str::from_utf8(subject_bytes)
                .map_err(|_| TokenError::Malformed)?
                .to_string(),
        )
    };
    if subject
        .as_ref()
        .is_some_and(|name| name.chars().any(char::is_control))
    {
        return Err(TokenError::Malformed);
    }
    let verifying = VerifyingKey::from_bytes(public_key).map_err(|_| TokenError::Malformed)?;
    let signature = Signature::from_bytes(
        token[body_len..]
            .try_into()
            .map_err(|_| TokenError::Malformed)?,
    );
    verifying
        .verify_strict(&token[..body_len], &signature)
        .map_err(|_| TokenError::BadSignature)?;
    if now_unix > u64::from_le_bytes(token[13..21].try_into().expect("checked length")) {
        return Err(TokenError::Expired);
    }
    if let (Some(expected), Some(actual)) = (expected_subject, subject.as_deref()) {
        if expected != actual {
            return Err(TokenError::NameMismatch);
        }
    }
    Ok(Claims {
        issued_at: u64::from_le_bytes(token[5..13].try_into().expect("checked length")),
        expires_at: u64::from_le_bytes(token[13..21].try_into().expect("checked length")),
        subject,
    })
}

fn payload(issued_at: u64, expires_at: u64, subject: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + subject.len());
    out.extend_from_slice(&TOKEN_MAGIC);
    out.push(TOKEN_VERSION);
    out.extend_from_slice(&issued_at.to_le_bytes());
    out.extend_from_slice(&expires_at.to_le_bytes());
    out.push(subject.len() as u8);
    out.extend_from_slice(subject.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;

    #[test]
    fn roundtrip_and_name_binding() {
        let (seed, public) = generate_keypair().unwrap();
        let token = issue(&seed, Some("Alice"), 60, NOW).unwrap();
        let claims = verify(&decode(&token).unwrap(), &public, Some("Alice"), NOW + 1).unwrap();
        assert_eq!(claims.subject.as_deref(), Some("Alice"));
        assert_eq!(claims.expires_at, NOW + 60);
        assert_eq!(
            verify(&decode(&token).unwrap(), &public, Some("Bob"), NOW + 1),
            Err(TokenError::NameMismatch)
        );
    }

    #[test]
    fn wildcard_token_and_expiry() {
        let (seed, public) = generate_keypair().unwrap();
        let token = issue(&seed, None, 1, NOW).unwrap();
        let bytes = decode(&token).unwrap();
        assert!(verify(&bytes, &public, Some("anyone"), NOW).is_ok());
        assert_eq!(
            verify(&bytes, &public, Some("anyone"), NOW + 2),
            Err(TokenError::Expired)
        );
    }

    #[test]
    fn bad_signature_is_rejected() {
        let (seed, public) = generate_keypair().unwrap();
        let mut bytes = decode(&issue(&seed, Some("Alice"), 60, NOW).unwrap()).unwrap();
        bytes[30] ^= 1;
        assert_eq!(
            verify(&bytes, &public, Some("Alice"), NOW),
            Err(TokenError::BadSignature)
        );
    }

    #[test]
    fn another_signing_key_is_rejected() {
        let (seed, _) = generate_keypair().unwrap();
        let (_, other_public) = generate_keypair().unwrap();
        let token = issue(&seed, Some("Alice"), 60, NOW).unwrap();
        assert_eq!(
            verify(&decode(&token).unwrap(), &other_public, Some("Alice"), NOW),
            Err(TokenError::BadSignature)
        );
    }
}
