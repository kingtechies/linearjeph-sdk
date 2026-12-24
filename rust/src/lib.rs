//! LOF (Layers of Fintech) SDK for Rust.
//!
//! Always available:
//! * [`lof`]: identifier tokens (`lofh1_`), normalisation, masking.
//! * [`money`]: integer kobo (`i64`) with checked arithmetic.
//! * [`nuban`]: NUBAN check digit.
//! * [`crypto`]: scrypt PIN hashing, webhook verification, AES-256-GCM sealing.
//! * [`webhooks`], [`session`], [`refresh`], [`replay`], [`headers`], [`waf`], [`url`], [`redact`]: v2 hardening
//!   helpers (signed sessions, cookies, CSRF, refresh rotation, nonce replay, request signing, security headers,
//!   WAF heuristics, SSRF and open-redirect guards, log redaction).
//!
//! Feature `json` (on with the default `client`): [`jwt`], [`audit`], [`bundle`], [`guard`], [`kobo`],
//! [`idempotency`]. Feature `client` (default): blocking API client, server side only. Optional features:
//! `jwt-rs256`, `jwt-es256`, `jwt-eddsa`, `tower`, `tracing-redact`. Feature `client` also has [`prophecy`].

pub mod crypto;
pub mod csrf;
pub mod error;
pub mod headers;
pub mod lof;
pub mod money;
pub mod nuban;
pub mod redact;
pub mod refresh;
pub mod replay;
pub mod session;
pub mod url;
pub mod waf;
pub mod webhooks;

#[cfg(feature = "json")]
pub mod audit;
#[cfg(feature = "json")]
pub mod bundle;
#[cfg(feature = "json")]
pub mod canon;
#[cfg(feature = "json")]
pub mod firewall;
#[cfg(feature = "json")]
pub mod guard;
#[cfg(feature = "json")]
pub mod idempotency;
#[cfg(feature = "json")]
pub mod jwt;
#[cfg(feature = "json")]
pub mod kobo;
#[cfg(feature = "tower")]
pub mod tower;

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "client")]
pub mod prophecy;

pub use error::{LofError, Result};
pub use lof::{mask, normalize, tokenize};

#[cfg(feature = "client")]
pub use client::Client;

/// Cryptographically secure random bytes from the OS.
pub(crate) fn random_bytes(n: usize) -> Vec<u8> {
    use aes_gcm::aead::{rand_core::RngCore, OsRng};
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    b
}

#[cfg(feature = "json")]
pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub(crate) fn b64url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub(crate) fn unb64url(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()
}

/// Constant-time byte comparison.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
