//! Nonce replay protection and service-to-service request signing.

use crate::crypto::hmac_sha256;
use crate::lof::{hex, unhex};
use crate::session::MIN_SECRET;
use crate::{ct_eq, error::LofError, error::Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

/// Storage for seen nonces. `insert_if_absent` must be atomic and return `true` only for the first caller.
pub trait NonceStore {
    fn insert_if_absent(&self, nonce: &str, ttl_s: i64, now: i64) -> bool;
}

/// `true` when the nonce is fresh (and is now recorded for `ttl_s`), `false` for a replay or a bad nonce.
pub fn check(store: &dyn NonceStore, nonce: &str, ttl_s: i64, now: i64) -> bool {
    if nonce.is_empty() || nonce.len() > 256 || ttl_s <= 0 {
        return false;
    }
    store.insert_if_absent(nonce, ttl_s, now)
}

/// In-memory nonce store; expired entries are pruned on insert.
#[derive(Default)]
pub struct MemoryNonceStore {
    seen: Mutex<HashMap<String, i64>>,
}

impl MemoryNonceStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.lock().map_or(0, |g| g.len())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl NonceStore for MemoryNonceStore {
    fn insert_if_absent(&self, nonce: &str, ttl_s: i64, now: i64) -> bool {
        let Ok(mut g) = self.seen.lock() else {
            return false;
        };
        if g.len() > 10_000 {
            g.retain(|_, exp| *exp > now);
        }
        match g.get(nonce) {
            Some(exp) if *exp > now => false,
            _ => {
                g.insert(nonce.to_string(), now.saturating_add(ttl_s));
                true
            }
        }
    }
}

fn signing_string(method: &str, path: &str, body: &[u8], ts: i64) -> String {
    format!(
        "lofreq1\n{}\n{path}\n{ts}\n{}",
        method.to_ascii_uppercase(),
        hex(&Sha256::digest(body))
    )
}

/// Header value `t=<unix>,v1=<hex hmac-sha256(secret, "lofreq1\nMETHOD\npath\n<t>\nsha256hex(body)")>`.
pub fn sign_request(
    secret: &[u8],
    method: &str,
    path: &str,
    body: &[u8],
    ts: i64,
) -> Result<String> {
    if secret.len() < MIN_SECRET {
        return Err(LofError::invalid(
            "signing secret must be at least 32 bytes",
        ));
    }
    let mac = hmac_sha256(secret, signing_string(method, path, body, ts).as_bytes());
    Ok(format!("t={ts},v1={}", hex(&mac)))
}

/// Verify a header made by [`sign_request`], within `tolerance_s` of `now`.
#[must_use]
pub fn verify_request(
    secret: &[u8],
    method: &str,
    path: &str,
    body: &[u8],
    header: &str,
    now: i64,
    tolerance_s: i64,
) -> bool {
    if secret.len() < MIN_SECRET {
        return false;
    }
    let mut t: Option<i64> = None;
    let mut sigs = Vec::new();
    for part in header.split(',') {
        match part.split_once('=') {
            Some(("t", v)) => match v.trim().parse() {
                Ok(x) => t = Some(x),
                Err(_) => return false,
            },
            Some(("v1", v)) => sigs.push(v.trim()),
            _ => {}
        }
    }
    let Some(t) = t else { return false };
    if now
        .checked_sub(t)
        .map(i64::unsigned_abs)
        .map_or(true, |d| d > tolerance_s.unsigned_abs())
    {
        return false;
    }
    let want = hmac_sha256(secret, signing_string(method, path, body, t).as_bytes());
    let mut ok = false;
    for s in sigs {
        if let Some(got) = unhex(s) {
            ok |= ct_eq(&got, &want);
        }
    }
    ok
}
