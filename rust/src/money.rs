//! Integer kobo helpers (`i64`). Never a float. Arithmetic is checked.

use crate::error::{LofError, Result};

fn bad() -> LofError {
    LofError::invalid("invalid amount")
}

/// Parses `-?(0|[1-9]\d{0,15})(\.\d{1,2})?` to kobo. Rejects floats, exponents and commas.
pub fn parse(text: &str) -> Result<i64> {
    let (neg, rest) = match text.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, text),
    };
    let (int_part, frac_part) = match rest.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (rest, None),
    };
    let ib = int_part.as_bytes();
    if ib.is_empty() || ib.len() > 16 || !ib.iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    if ib.len() > 1 && ib[0] == b'0' {
        return Err(bad());
    }
    let whole: i64 = int_part.parse().map_err(|_| bad())?;
    let frac: i64 = match frac_part {
        None => 0,
        Some(f) => {
            let fb = f.as_bytes();
            if fb.is_empty() || fb.len() > 2 || !fb.iter().all(u8::is_ascii_digit) {
                return Err(bad());
            }
            let v: i64 = f.parse().map_err(|_| bad())?;
            if fb.len() == 1 {
                v * 10
            } else {
                v
            }
        }
    };
    let kobo = whole
        .checked_mul(100)
        .and_then(|k| k.checked_add(frac))
        .ok_or(LofError::Overflow)?;
    Ok(if neg { -kobo } else { kobo })
}

/// Formats kobo as `"12.30"`.
pub fn format(kobo: i64) -> String {
    let neg = kobo < 0;
    let abs = kobo.unsigned_abs();
    format!("{}{}.{:02}", if neg { "-" } else { "" }, abs / 100, abs % 100)
}

pub fn add(a: i64, b: i64) -> Result<i64> {
    a.checked_add(b).ok_or(LofError::Overflow)
}

pub fn sub(a: i64, b: i64) -> Result<i64> {
    a.checked_sub(b).ok_or(LofError::Overflow)
}

pub fn mul(a: i64, k: i64) -> Result<i64> {
    a.checked_mul(k).ok_or(LofError::Overflow)
}

/// Largest-remainder split; ties go to the lower index. The parts always sum to `total`.
pub fn allocate(total: i64, ratios: &[i64]) -> Result<Vec<i64>> {
    if total < 0 {
        return Err(LofError::invalid("total must be >= 0"));
    }
    if ratios.is_empty() || ratios.iter().any(|r| *r < 0) {
        return Err(LofError::invalid("ratios must be non-empty and >= 0"));
    }
    let sum: i128 = ratios.iter().map(|r| i128::from(*r)).sum();
    if sum == 0 {
        return Err(LofError::invalid("ratios must not all be zero"));
    }
    let t = i128::from(total);
    let mut parts: Vec<i128> = Vec::with_capacity(ratios.len());
    let mut rems: Vec<i128> = Vec::with_capacity(ratios.len());
    for r in ratios {
        let p = t * i128::from(*r);
        parts.push(p / sum);
        rems.push(p % sum);
    }
    let mut left = t - parts.iter().sum::<i128>();
    while left > 0 {
        let mut best = 0;
        for i in 1..rems.len() {
            if rems[i] > rems[best] {
                best = i;
            }
        }
        parts[best] += 1;
        rems[best] = -1;
        left -= 1;
    }
    Ok(parts.into_iter().map(|p| p as i64).collect())
}

/// Fee in basis points, half-up: `(amount*bps+5000) // 10000`.
pub fn fee_bps(amount_kobo: i64, bps: i64) -> Result<i64> {
    if amount_kobo < 0 || bps < 0 {
        return Err(LofError::invalid("amount and bps must be >= 0"));
    }
    let n = amount_kobo
        .checked_mul(bps)
        .and_then(|v| v.checked_add(5000))
        .ok_or(LofError::Overflow)?;
    Ok(n / 10_000)
}
