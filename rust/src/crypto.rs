//! PIN hashing (scrypt), webhook verification and AES-256-GCM sealing.

use crate::error::{LofError, Result};
use crate::lof::{hex, unhex};
use aes_gcm::aead::{rand_core::RngCore, Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::alphabet;
use base64::engine::{general_purpose::GeneralPurpose, general_purpose::GeneralPurposeConfig};
use base64::engine::{DecodePaddingMode, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

const LOG_N: u8 = 15;
const R: u32 = 8;
const P: u32 = 1;
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 32;
// Upper bounds accepted when verifying a stored hash, so a corrupted or hostile row cannot demand unbounded memory.
const MAX_LOG_N: u32 = 17;
const MAX_R: u32 = 16;
const MAX_P: u32 = 4;

/// Standard base64, padded on output, padding optional on input.
const B64: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

fn scrypt_raw(pin: &str, salt: &[u8], log_n: u8, r: u32, p: u32, len: usize) -> Result<Vec<u8>> {
    let params = scrypt::Params::new(log_n, r, p, len)
        .map_err(|_| LofError::invalid("bad scrypt parameters"))?;
    let mut out = vec![0u8; len];
    scrypt::scrypt(pin.as_bytes(), salt, &params, &mut out)
        .map_err(|_| LofError::invalid("scrypt failed"))?;
    Ok(out)
}

/// `scrypt$N$r$p$salt_b64$hash_b64` with N=2^15, r=8, p=1, 16-byte salt, 32-byte hash.
pub fn hash_pin(pin: &str) -> Result<String> {
    if pin.is_empty() {
        return Err(LofError::invalid("pin required"));
    }
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let h = scrypt_raw(pin, &salt, LOG_N, R, P, HASH_LEN)?;
    Ok(format!(
        "scrypt${}${R}${P}${}${}",
        1u32 << LOG_N,
        B64.encode(salt),
        B64.encode(h)
    ))
}

/// Constant-time verify. Returns false for malformed or foreign hashes.
pub fn verify_pin(pin: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 6 || parts[0] != "scrypt" {
        return false;
    }
    let (Ok(n), Ok(r), Ok(p)) = (
        parts[1].parse::<u32>(),
        parts[2].parse::<u32>(),
        parts[3].parse::<u32>(),
    ) else {
        return false;
    };
    if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 || r > MAX_R || p > MAX_P {
        return false;
    }
    let log_n = n.trailing_zeros();
    if log_n > MAX_LOG_N {
        return false;
    }
    let (Ok(salt), Ok(want)) = (B64.decode(parts[4]), B64.decode(parts[5])) else {
        return false;
    };
    if salt.is_empty() || want.is_empty() {
        return false;
    }
    match scrypt_raw(pin, &salt, log_n as u8, r, p, want.len()) {
        Ok(got) => got.ct_eq(&want).into(),
        Err(_) => false,
    }
}

pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

/// Header `t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>`. `tolerance_s` is normally 300.
pub fn verify_webhook(secret: &str, body: &str, header: &str, now: i64, tolerance_s: i64) -> bool {
    let mut t: Option<i64> = None;
    let mut sigs: Vec<&str> = Vec::new();
    for part in header.split(',') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k.trim() {
            "t" => match v.trim().parse::<i64>() {
                Ok(x) => t = Some(x),
                Err(_) => return false,
            },
            "v1" => sigs.push(v.trim()),
            _ => {}
        }
    }
    let Some(t) = t else { return false };
    if sigs.is_empty() {
        return false;
    }
    match now.checked_sub(t) {
        Some(d) if d.unsigned_abs() <= tolerance_s.unsigned_abs() => {}
        _ => return false,
    }
    let want = hmac_sha256(secret.as_bytes(), format!("{t}.{body}").as_bytes());
    let mut ok = false;
    for s in sigs {
        if let Some(got) = unhex(s) {
            ok |= bool::from(got.ct_eq(&want));
        }
    }
    ok
}

/// Builds a valid header (tests, or services that send LOF-style webhooks).
pub fn sign_webhook(secret: &str, body: &str, unix: i64) -> String {
    let mac = hmac_sha256(secret.as_bytes(), format!("{unix}.{body}").as_bytes());
    format!("t={unix},v1={}", hex(&mac))
}

/// AES-256-GCM. Output `lofe1.<nonce_b64>.<ct_b64>` (ct includes the 16-byte tag).
pub fn seal(key32: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<String> {
    let cipher = Aes256Gcm::new_from_slice(key32)
        .map_err(|_| LofError::invalid("key must be 32 bytes"))?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| LofError::invalid("seal failed"))?;
    Ok(format!("lofe1.{}.{}", B64.encode(nonce), B64.encode(ct)))
}

/// Opens a `lofe1.` value. Fails with [`LofError::Decrypt`] on wrong key/aad, tampering or bad input.
pub fn open(key32: &[u8], sealed: &str, aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key32)
        .map_err(|_| LofError::invalid("key must be 32 bytes"))?;
    let parts: Vec<&str> = sealed.split('.').collect();
    if parts.len() != 3 || parts[0] != "lofe1" {
        return Err(LofError::Decrypt);
    }
    let nonce = B64.decode(parts[1]).map_err(|_| LofError::Decrypt)?;
    let ct = B64.decode(parts[2]).map_err(|_| LofError::Decrypt)?;
    if nonce.len() != 12 {
        return Err(LofError::Decrypt);
    }
    cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad })
        .map_err(|_| LofError::Decrypt)
}
