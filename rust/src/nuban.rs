//! NUBAN check digit: weights `3,7,3,3,7,3,3,7,3,3,7,3,3,7,3` over `bank(6) + serial(9)`.

use crate::error::{LofError, Result};

const WEIGHTS: [u32; 15] = [3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3, 3, 7, 3];

fn digits(s: &str, len: &[usize]) -> bool {
    len.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn pad_bank(bank: &str) -> Option<String> {
    if !digits(bank, &[3, 6]) {
        return None;
    }
    Some(if bank.len() == 3 {
        format!("000{bank}")
    } else {
        bank.to_string()
    })
}

/// Check digit for a 9-digit serial under `bank_code` (3 or 6 digits).
pub fn check_digit(bank_code: &str, serial9: &str) -> Result<u32> {
    let bank = pad_bank(bank_code)
        .ok_or_else(|| LofError::invalid("bank code must be 3 or 6 digits"))?;
    if !digits(serial9, &[9]) {
        return Err(LofError::invalid("serial must be 9 digits"));
    }
    let sum: u32 = bank
        .bytes()
        .chain(serial9.bytes())
        .zip(WEIGHTS)
        .map(|(b, w)| u32::from(b - b'0') * w)
        .sum();
    Ok((10 - sum % 10) % 10)
}

/// True when the 10-digit account carries the right check digit for the bank.
pub fn valid(bank_code: &str, account: &str) -> bool {
    if pad_bank(bank_code).is_none() || !digits(account, &[10]) {
        return false;
    }
    match check_digit(bank_code, &account[..9]) {
        Ok(c) => c == u32::from(account.as_bytes()[9] - b'0'),
        Err(_) => false,
    }
}
