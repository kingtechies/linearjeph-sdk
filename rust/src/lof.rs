//! Identifier tokens (`lofh1_`), normalisation and masking. See docs/lof/CONTRACT.md section 2.

use crate::error::{LofError, Result};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

pub const TOKEN_PREFIX: &str = "lofh1_";

fn digits_only(s: &str) -> String {
    s.chars().filter(char::is_ascii_digit).collect()
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn bad(kind: &str) -> LofError {
    LofError::invalid(format!("invalid {kind}"))
}

/// Returns the canonical form for `kind`, or an error.
pub fn normalize(kind: &str, value: &str) -> Result<String> {
    match kind {
        "bvn" | "nin" => {
            let d = digits_only(value);
            if d.len() != 11 {
                return Err(bad(kind));
            }
            Ok(d)
        }
        "phone" => {
            let mut d = digits_only(value);
            if d.len() == 11 && d.starts_with('0') {
                d = format!("234{}", &d[1..]);
            } else if d.len() == 10 && matches!(d.as_bytes()[0], b'7' | b'8' | b'9') {
                d = format!("234{d}");
            }
            if d.len() != 13 || !d.starts_with("234") {
                return Err(bad(kind));
            }
            Ok(d)
        }
        "email" => normalize_email(value),
        "account" => normalize_account(value),
        "device" => {
            let t = value.trim();
            if t.is_empty() || t.chars().count() > 256 {
                return Err(bad(kind));
            }
            Ok(t.to_string())
        }
        "ip" => normalize_ip(value),
        _ => Err(LofError::invalid(format!("unknown kind: {kind}"))),
    }
}

fn normalize_email(value: &str) -> Result<String> {
    let s = value.trim().to_lowercase();
    let mut parts = s.split('@');
    let (local, domain) = match (parts.next(), parts.next(), parts.next()) {
        (Some(l), Some(d), None) => (l, d),
        _ => return Err(bad("email")),
    };
    let mut local = local.split('+').next().unwrap_or("").to_string();
    let mut domain = domain.to_string();
    if domain == "googlemail.com" {
        domain = "gmail.com".to_string();
    }
    if domain == "gmail.com" {
        local = local.replace('.', "");
    }
    if local.is_empty() || !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.')
    {
        return Err(bad("email"));
    }
    Ok(format!("{local}@{domain}"))
}

fn normalize_account(value: &str) -> Result<String> {
    let s = value.trim();
    let seps: Vec<usize> = s
        .char_indices()
        .filter(|(_, c)| matches!(c, ':' | '/' | '-'))
        .map(|(i, _)| i)
        .collect();
    if seps.len() != 1 {
        return Err(bad("account"));
    }
    let (bank, acct) = (&s[..seps[0]], &s[seps[0] + 1..]);
    if !(bank.len() == 3 || bank.len() == 6) || !all_digits(bank) {
        return Err(bad("account"));
    }
    if acct.len() != 10 || !all_digits(acct) {
        return Err(bad("account"));
    }
    let bank = if bank.len() == 3 {
        format!("000{bank}")
    } else {
        bank.to_string()
    };
    Ok(format!("{bank}:{acct}"))
}

fn normalize_ip(value: &str) -> Result<String> {
    let ip = IpAddr::from_str(value.trim()).map_err(|_| bad("ip"))?;
    Ok(match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => compress_v6(&v6),
    })
}

/// RFC 5952 text form (embedded IPv4 is printed as hex groups, like the other SDKs).
fn compress_v6(ip: &Ipv6Addr) -> String {
    let g = ip.segments();
    let (mut best_start, mut best_len) = (usize::MAX, 0usize);
    let mut i = 0;
    while i < 8 {
        if g[i] != 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < 8 && g[j] == 0 {
            j += 1;
        }
        if j - i > best_len {
            best_len = j - i;
            best_start = i;
        }
        i = j;
    }
    if best_len < 2 {
        best_start = usize::MAX;
    }
    let mut out = String::new();
    let mut i = 0;
    while i < 8 {
        if i == best_start {
            out.push_str("::");
            i += best_len;
            continue;
        }
        if !out.is_empty() && !out.ends_with(':') {
            out.push(':');
        }
        out.push_str(&format!("{:x}", g[i]));
        i += 1;
    }
    out
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// `"lofh1_" + hex(SHA256("lof:v1:" + kind + ":" + normalized))`.
pub fn tokenize(kind: &str, value: &str) -> Result<String> {
    let n = normalize(kind, value)?;
    let digest = Sha256::digest(format!("lof:v1:{kind}:{n}").as_bytes());
    Ok(format!("{TOKEN_PREFIX}{}", hex(&digest)))
}

/// Display mask: bvn/nin `222*****678`, phone `+234803****567`, email `a***@example.ng`, account `012****789`.
pub fn mask(kind: &str, value: &str) -> Result<String> {
    let n = normalize(kind, value)?;
    match kind {
        "bvn" | "nin" => Ok(format!("{}*****{}", &n[..3], &n[8..])),
        "phone" => Ok(format!("+{}****{}", &n[..6], &n[10..])),
        "email" => {
            let at = n.find('@').unwrap_or(0);
            let first = n.chars().next().unwrap_or('*');
            Ok(format!("{first}***{}", &n[at..]))
        }
        "account" => {
            let acct = &n[n.find(':').map_or(0, |i| i + 1)..];
            Ok(format!("{}****{}", &acct[..3], &acct[7..]))
        }
        _ => Err(LofError::invalid(format!(
            "mask is not defined for kind: {kind}"
        ))),
    }
}
