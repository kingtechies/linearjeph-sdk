//! Security response headers with a per-response CSP nonce.

use crate::{b64url, random_bytes};

/// Options for [`secure`].
#[derive(Debug, Clone)]
pub struct Options {
    /// Use your own nonce (base64url characters only); a random one is generated when `None`.
    pub csp_nonce: Option<String>,
    pub hsts_max_age: u64,
    pub hsts_include_subdomains: bool,
    pub hsts_preload: bool,
    /// Extra `script-src` / `connect-src` sources (origins). Entries containing `;`, `,` or whitespace are ignored.
    pub extra_script_src: Vec<String>,
    pub extra_connect_src: Vec<String>,
    pub report_uri: Option<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            csp_nonce: None,
            hsts_max_age: 63_072_000,
            hsts_include_subdomains: true,
            hsts_preload: false,
            extra_script_src: Vec::new(),
            extra_connect_src: Vec::new(),
            report_uri: None,
        }
    }
}

/// The headers plus the nonce to stamp on inline `<script nonce=...>` and `<style nonce=...>`.
#[derive(Debug, Clone)]
pub struct SecureHeaders {
    pub nonce: String,
    pub headers: Vec<(String, String)>,
}

impl SecureHeaders {
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn clean_source(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b';' || b == b',' || b < 0x20 || b == b'\'')
}

fn good_nonce(n: &str) -> bool {
    n.len() >= 16
        && n.len() <= 128
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Build the header set: nonce-based CSP, HSTS and the usual hardening headers.
#[must_use]
pub fn secure(opts: &Options) -> SecureHeaders {
    let nonce = match &opts.csp_nonce {
        Some(n) if good_nonce(n) => n.clone(),
        _ => b64url(&random_bytes(18)),
    };
    let join = |extra: &[String]| -> String {
        extra
            .iter()
            .filter(|s| clean_source(s))
            .fold(String::new(), |mut a, s| {
                a.push(' ');
                a.push_str(s);
                a
            })
    };
    let mut csp = format!(
        "default-src 'self'; script-src 'self' 'nonce-{nonce}'{}; style-src 'self' 'nonce-{nonce}'; \
         img-src 'self' data:; connect-src 'self'{}; object-src 'none'; base-uri 'none'; \
         frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests",
        join(&opts.extra_script_src),
        join(&opts.extra_connect_src)
    );
    if let Some(r) = opts.report_uri.as_deref().filter(|r| clean_source(r)) {
        csp.push_str(&format!("; report-uri {r}"));
    }
    let mut hsts = format!("max-age={}", opts.hsts_max_age);
    if opts.hsts_include_subdomains {
        hsts.push_str("; includeSubDomains");
    }
    if opts.hsts_preload && opts.hsts_include_subdomains && opts.hsts_max_age >= 31_536_000 {
        hsts.push_str("; preload");
    }
    let h = |n: &str, v: &str| (n.to_string(), v.to_string());
    SecureHeaders {
        nonce,
        headers: vec![
            h("Content-Security-Policy", &csp),
            h("Strict-Transport-Security", &hsts),
            h("X-Content-Type-Options", "nosniff"),
            h("X-Frame-Options", "DENY"),
            h("Referrer-Policy", "strict-origin-when-cross-origin"),
            h(
                "Permissions-Policy",
                "camera=(), microphone=(), geolocation=(), payment=(self)",
            ),
            h("Cross-Origin-Opener-Policy", "same-origin"),
            h("Cross-Origin-Resource-Policy", "same-origin"),
            h("X-Permitted-Cross-Domain-Policies", "none"),
        ],
    }
}
