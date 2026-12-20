//! PII and secret redaction for logs, plus a [`Secret`] wrapper whose `Debug` never prints the value.
//!
//! [`redact_text`] masks: `ljk_`, `lofbk_`, `whsec_`, `lofr1_`, `lofs1.` secrets, bearer tokens, e-mail
//! addresses, 11-digit identifiers (BVN, NIN, phone) and 13-19 digit card numbers that pass the Luhn check
//! (also when grouped by spaces or dashes). [`RedactWriter`] applies it line by line to any `io::Write`;
//! with feature `tracing-redact`, [`RedactMakeWriter`] plugs into `tracing_subscriber::fmt`.

use std::fmt;
use std::io::{self, Write};

const SECRET_PREFIXES: &[&str] = &["ljk_", "lofbk_", "whsec_", "lofr1_", "lofs1."];

fn luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(*d - b'0');
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn redact_emails(chars: &[char]) -> Vec<char> {
    let local_ok = |c: char| c.is_ascii_alphanumeric() || "._%+-".contains(c);
    let dom_ok = |c: char| c.is_ascii_alphanumeric() || ".-".contains(c);
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '@' {
            let mut j = i + 1;
            while j < chars.len() && dom_ok(chars[j]) {
                j += 1;
            }
            let domain: String = chars[i + 1..j].iter().collect();
            let mut k = out.len();
            while k > 0 && local_ok(out[k - 1]) {
                k -= 1;
            }
            if k < out.len()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
            {
                out.truncate(k);
                out.extend("[email]".chars());
                i = j;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Redact secrets and personal identifiers from a text.
#[must_use]
pub fn redact_text(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let chars = redact_emails(&chars);
    let n = chars.len();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < n {
        let c = chars[i];
        let boundary = i == 0 || !is_word(chars[i - 1]);
        // secret prefixes
        if boundary {
            let rest: String = chars[i..n.min(i + 8)].iter().collect();
            let lower = rest.to_ascii_lowercase();
            if let Some(p) = SECRET_PREFIXES.iter().find(|p| lower.starts_with(*p)) {
                let mut j = i + p.len();
                while j < n && (is_word(chars[j]) || chars[j] == '-' || chars[j] == '.') {
                    j += 1;
                }
                out.push_str(p);
                out.push_str("[redacted]");
                i = j;
                continue;
            }
            if lower.starts_with("bearer ") {
                let mut j = i + 7;
                let st = j;
                while j < n && (is_word(chars[j]) || "-._~+/=".contains(chars[j])) {
                    j += 1;
                }
                if j > st {
                    out.push_str("Bearer [redacted]");
                    i = j;
                    continue;
                }
            }
        }
        if c.is_ascii_digit() && (i == 0 || !chars[i - 1].is_ascii_digit()) {
            // digit run, possibly grouped for cards
            let mut digits: Vec<u8> = Vec::new();
            let mut j = i;
            let mut end_first = i;
            let mut first_len = 0;
            loop {
                let st = j;
                while j < n && chars[j].is_ascii_digit() && digits.len() < 20 {
                    digits.push(chars[j] as u8);
                    j += 1;
                }
                if st == i {
                    end_first = j;
                    first_len = digits.len();
                }
                if j < n
                    && (chars[j] == ' ' || chars[j] == '-')
                    && j + 1 < n
                    && chars[j + 1].is_ascii_digit()
                    && digits.len() < 19
                {
                    j += 1;
                } else {
                    break;
                }
            }
            let total = digits.len();
            let single_digit_after = |e: usize| e < n && chars[e].is_ascii_digit();
            if (13..=19).contains(&total) && !single_digit_after(j) && luhn(&digits) {
                out.push_str("[pan]");
                i = j;
                continue;
            }
            if !single_digit_after(end_first) {
                if first_len == 11 {
                    out.push_str("[id11]");
                    i = end_first;
                    continue;
                }
                if (13..=19).contains(&first_len) && luhn(&digits[..first_len]) {
                    out.push_str("[pan]");
                    i = end_first;
                    continue;
                }
            }
            // not sensitive: emit the first run unchanged
            for ch in &chars[i..end_first] {
                out.push(*ch);
            }
            i = end_first;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Wraps an `io::Write`; complete lines are redacted before they reach the inner writer. Any trailing partial
/// line is redacted and written on `flush` or drop.
pub struct RedactWriter<W: Write> {
    inner: W,
    buf: Vec<u8>,
}

impl<W: Write> RedactWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::new(),
        }
    }

    fn drain(&mut self, all: bool) -> io::Result<()> {
        while let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line[..line.len() - 1]).into_owned();
            self.inner.write_all(redact_text(&text).as_bytes())?;
            self.inner.write_all(b"\n")?;
        }
        if all && !self.buf.is_empty() {
            let rest: Vec<u8> = std::mem::take(&mut self.buf);
            self.inner
                .write_all(redact_text(&String::from_utf8_lossy(&rest)).as_bytes())?;
        }
        Ok(())
    }
}

impl<W: Write> Write for RedactWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() > (1 << 20) {
            self.drain(true)?;
        } else {
            self.drain(false)?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.drain(true)?;
        self.inner.flush()
    }
}

impl<W: Write> Drop for RedactWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

/// `MakeWriter` for `tracing_subscriber::fmt` that redacts everything the inner writer would receive.
#[cfg(feature = "tracing-redact")]
pub struct RedactMakeWriter<M>(pub M);

#[cfg(feature = "tracing-redact")]
impl<'a, M> tracing_subscriber::fmt::MakeWriter<'a> for RedactMakeWriter<M>
where
    M: tracing_subscriber::fmt::MakeWriter<'a>,
{
    type Writer = RedactWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactWriter::new(self.0.make_writer())
    }
}

/// Holds a value that must never reach logs: `Debug` and `Display` print `[redacted]`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    pub fn new(v: T) -> Self {
        Self(v)
    }

    /// Access the value deliberately.
    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}
