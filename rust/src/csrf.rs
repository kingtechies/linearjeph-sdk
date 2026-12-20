//! HMAC-bound double-submit CSRF tokens.
//!
//! Token `<b64url nonce>.<b64url hmac(secret, "lofcsrf1|" + session_id + "|" + <nonce text>)>`. Put it in a cookie and
//! echo it in a header or form field; [`verify`] checks both copies match and that the token belongs to the
//! session, so a token planted by a sub-domain attacker for another session fails.

use crate::crypto::hmac_sha256;
use crate::session::MIN_SECRET;
use crate::{b64url, ct_eq, random_bytes, unb64url};

/// The MAC covers the nonce as it appears in the token (its base64url text).
fn mac(secret: &[u8], session_id: &str, nonce_text: &str) -> Vec<u8> {
    hmac_sha256(
        secret,
        format!("lofcsrf1|{session_id}|{nonce_text}").as_bytes(),
    )
}

/// New token for `session_id`. Returns `None` when the secret is shorter than 32 bytes.
#[must_use]
pub fn issue(session_id: &str, secret: &[u8]) -> Option<String> {
    if secret.len() < MIN_SECRET {
        return None;
    }
    issue_with_nonce(session_id, secret, &b64url(&random_bytes(18)))
}

/// Deterministic variant for test vectors: `nonce` is the base64url nonce text (the vectors use 24 chars).
#[must_use]
pub fn issue_with_nonce(session_id: &str, secret: &[u8], nonce: &str) -> Option<String> {
    if secret.len() < MIN_SECRET || nonce.is_empty() || nonce.contains('.') {
        return None;
    }
    Some(format!(
        "{nonce}.{}",
        b64url(&mac(secret, session_id, nonce))
    ))
}

/// Verify the cookie copy and the submitted copy (header or form field).
#[must_use]
pub fn verify(session_id: &str, secret: &[u8], cookie_token: &str, submitted_token: &str) -> bool {
    if secret.len() < MIN_SECRET
        || cookie_token.len() > 256
        || !ct_eq(cookie_token.as_bytes(), submitted_token.as_bytes())
    {
        return false;
    }
    let Some((n, m)) = cookie_token.split_once('.') else {
        return false;
    };
    if n.is_empty() || unb64url(n).is_none() {
        return false;
    }
    let Some(got) = unb64url(m) else {
        return false;
    };
    ct_eq(&got, &mac(secret, session_id, n))
}
