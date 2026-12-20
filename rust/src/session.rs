//! Signed session tokens and a strict cookie builder.
//!
//! Token format `lofs1.<b64url canonical({"exp","iat","v"})>.<b64url hmac>`; the HMAC-SHA256 covers
//! `"lofs1." + <payload b64url>` (docs/lof/CONTRACT-v2.md). Secrets must be at least 32 bytes.

use crate::crypto::hmac_sha256;
use crate::error::{LofError, Result};
use crate::{b64url, ct_eq, unb64url};

const PREFIX: &str = "lofs1";
/// Minimum secret length in bytes.
pub const MIN_SECRET: usize = 32;
const MAX_TOKEN: usize = 4096;

/// Sign `value` so it expires `ttl_s` seconds after `now`. `ttl_s` must be positive.
pub fn sign(value: &str, secret: &[u8], ttl_s: i64, now: i64) -> Result<String> {
    if secret.len() < MIN_SECRET {
        return Err(LofError::invalid(
            "session secret must be at least 32 bytes",
        ));
    }
    if ttl_s <= 0 {
        return Err(LofError::invalid("ttl must be positive"));
    }
    let exp = now.checked_add(ttl_s).ok_or(LofError::Overflow)?;
    // canonical JSON: keys sorted exp, iat, v
    let payload = format!(
        "{{\"exp\":{exp},\"iat\":{now},\"v\":{}}}",
        serde_json_string(value)
    );
    let head = format!("{PREFIX}.{}", b64url(payload.as_bytes()));
    let mac = hmac_sha256(secret, head.as_bytes());
    Ok(format!("{head}.{}", b64url(&mac)))
}

/// JSON string literal with the escapes JSON requires, non-ASCII kept as UTF-8 (canonical form).
fn serde_json_string(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parse the canonical payload `{"exp":<int>,"iat":<int>,"v":"<string>"}` (keys in any order).
fn parse_payload(text: &str) -> Option<(i64, i64, String)> {
    let mut c = Cur {
        s: text.as_bytes(),
        i: 0,
    };
    c.eat(b'{')?;
    let (mut exp, mut iat, mut v) = (None, None, None);
    loop {
        let key = c.string()?;
        c.eat(b':')?;
        match key.as_str() {
            "exp" => exp = Some(c.int()?),
            "iat" => iat = Some(c.int()?),
            "v" => v = Some(c.string()?),
            _ => return None,
        }
        match c.next()? {
            b',' => {}
            b'}' => break,
            _ => return None,
        }
    }
    if c.i != c.s.len() {
        return None;
    }
    Some((exp?, iat?, v?))
}

struct Cur<'a> {
    s: &'a [u8],
    i: usize,
}

impl Cur<'_> {
    fn next(&mut self) -> Option<u8> {
        let b = *self.s.get(self.i)?;
        self.i += 1;
        Some(b)
    }
    fn eat(&mut self, want: u8) -> Option<()> {
        (self.next()? == want).then_some(())
    }
    fn int(&mut self) -> Option<i64> {
        let start = self.i;
        while self
            .s
            .get(self.i)
            .is_some_and(|b| b.is_ascii_digit() || *b == b'-')
        {
            self.i += 1;
        }
        std::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .parse()
            .ok()
    }
    fn hex4(&mut self) -> Option<u32> {
        let mut n = 0u32;
        for _ in 0..4 {
            n = n * 16 + char::from(self.next()?).to_digit(16)?;
        }
        Some(n)
    }
    fn string(&mut self) -> Option<String> {
        self.eat(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            match self.next()? {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let ch = match self.next()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{08}',
                        b'f' => '\u{0c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                self.eat(b'\\')?;
                                self.eat(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            char::from_u32(cp)?
                        }
                        _ => return None,
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                b => out.push(b),
            }
        }
    }
}

/// A verified session token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub value: String,
    pub iat: i64,
    pub exp: i64,
}

/// Returns the value when the MAC is valid and the token has not expired.
#[must_use]
pub fn verify(token: &str, secret: &[u8], now: i64) -> Option<String> {
    verify_full(token, secret, now).map(|v| v.value)
}

/// Like [`verify`] but also returns `iat` and `exp`. A token is valid while `now < exp`.
#[must_use]
pub fn verify_full(token: &str, secret: &[u8], now: i64) -> Option<Verified> {
    if secret.len() < MIN_SECRET || token.len() > MAX_TOKEN {
        return None;
    }
    let (head, mac_b64) = token.rsplit_once('.')?;
    let mac = unb64url(mac_b64)?;
    let want = hmac_sha256(secret, head.as_bytes());
    if !ct_eq(&mac, &want) {
        return None;
    }
    let (prefix, payload) = head.split_once('.')?;
    if prefix != PREFIX || payload.contains('.') {
        return None;
    }
    let text = String::from_utf8(unb64url(payload)?).ok()?;
    let (exp, iat, value) = parse_payload(&text)?;
    if now >= exp {
        return None;
    }
    Some(Verified { value, iat, exp })
}

/// `SameSite` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    Lax,
    Strict,
    /// Requires `Secure`.
    None,
}

/// Cookie builder with safe defaults: `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`.
#[derive(Debug, Clone)]
pub struct Cookie {
    name: String,
    value: String,
    secure: bool,
    http_only: bool,
    same_site: SameSite,
    path: String,
    domain: Option<String>,
    max_age: Option<i64>,
    host_prefix: bool,
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_cookie_value(s: &str) -> bool {
    s.bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'"' | b',' | b';' | b'\\'))
}

impl Cookie {
    #[must_use]
    pub fn new(name: &str, value: &str) -> Self {
        Self {
            name: name.to_string(),
            value: value.to_string(),
            secure: true,
            http_only: true,
            same_site: SameSite::Lax,
            path: "/".to_string(),
            domain: None,
            max_age: None,
            host_prefix: false,
        }
    }

    #[must_use]
    pub fn secure(mut self, v: bool) -> Self {
        self.secure = v;
        self
    }

    #[must_use]
    pub fn http_only(mut self, v: bool) -> Self {
        self.http_only = v;
        self
    }

    #[must_use]
    pub fn same_site(mut self, v: SameSite) -> Self {
        self.same_site = v;
        self
    }

    #[must_use]
    pub fn path(mut self, v: &str) -> Self {
        self.path = v.to_string();
        self
    }

    #[must_use]
    pub fn domain(mut self, v: &str) -> Self {
        self.domain = Some(v.to_string());
        self
    }

    #[must_use]
    pub fn max_age(mut self, seconds: i64) -> Self {
        self.max_age = Some(seconds);
        self
    }

    /// Prefix the name with `__Host-` (forces Secure, Path=/, no Domain).
    #[must_use]
    pub fn host_prefix(mut self) -> Self {
        self.host_prefix = true;
        self
    }

    /// The `Set-Cookie` header value, or an error when the combination is unsafe or malformed.
    pub fn to_header(&self) -> Result<String> {
        let name = if self.host_prefix && !self.name.starts_with("__Host-") {
            format!("__Host-{}", self.name)
        } else {
            self.name.clone()
        };
        if !is_token(&name) {
            return Err(LofError::invalid("bad cookie name"));
        }
        if !is_cookie_value(&self.value) {
            return Err(LofError::invalid("bad cookie value"));
        }
        if name.starts_with("__Host-") {
            if !self.secure || self.path != "/" || self.domain.is_some() {
                return Err(LofError::invalid(
                    "__Host- cookies need Secure, Path=/ and no Domain",
                ));
            }
        } else if name.starts_with("__Secure-") && !self.secure {
            return Err(LofError::invalid("__Secure- cookies need Secure"));
        }
        if self.same_site == SameSite::None && !self.secure {
            return Err(LofError::invalid("SameSite=None needs Secure"));
        }
        if self.path.bytes().any(|b| b < 0x20 || b == b';') {
            return Err(LofError::invalid("bad cookie path"));
        }
        let mut out = format!("{name}={}; Path={}", self.value, self.path);
        if let Some(d) = &self.domain {
            if !d
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return Err(LofError::invalid("bad cookie domain"));
            }
            out.push_str(&format!("; Domain={d}"));
        }
        if let Some(m) = self.max_age {
            out.push_str(&format!("; Max-Age={m}"));
        }
        if self.secure {
            out.push_str("; Secure");
        }
        if self.http_only {
            out.push_str("; HttpOnly");
        }
        out.push_str(match self.same_site {
            SameSite::Lax => "; SameSite=Lax",
            SameSite::Strict => "; SameSite=Strict",
            SameSite::None => "; SameSite=None",
        });
        Ok(out)
    }
}
