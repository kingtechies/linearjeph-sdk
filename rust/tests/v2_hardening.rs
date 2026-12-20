//! v2 helpers that need no JSON: sessions, cookies, CSRF, refresh rotation, nonces, request signing,
//! headers, WAF, SSRF and redirect guards, redaction.

use linearjeph_lof::redact::{redact_text, RedactWriter, Secret};
use linearjeph_lof::refresh::{self, MemoryStore, RefreshError};
use linearjeph_lof::replay::{self, MemoryNonceStore};
use linearjeph_lof::session::{self, Cookie, SameSite};
use linearjeph_lof::url::{is_blocked_ip, safe_outbound_with, safe_redirect, OutboundOptions};
use linearjeph_lof::{csrf, headers, waf, webhooks};
use std::io::Write;
use std::net::IpAddr;

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

// ---- sessions ----

#[test]
fn session_roundtrip_and_expiry() {
    let t = session::sign("user:42", SECRET, 600, 1000).unwrap();
    assert_eq!(
        session::verify(&t, SECRET, 1500).as_deref(),
        Some("user:42")
    );
    assert_eq!(session::verify(&t, SECRET, 1600), None, "expired at exp");
}

#[test]
fn session_tamper_and_wrong_secret() {
    let t = session::sign("user:42", SECRET, 600, 1000).unwrap();
    // payload swapped for one with a far-future exp but the old MAC
    let parts: Vec<&str> = t.split('.').collect();
    let evil = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"exp":9999999999,"iat":1000,"v":"user:42"}"#)
    };
    let forged = format!("lofs1.{evil}.{}", parts[2]);
    assert_eq!(session::verify(&forged, SECRET, 1500), None);
    assert_eq!(
        session::verify(&t, b"another-secret-another-secret-xx!", 1500),
        None
    );
    let mut bytes = t.into_bytes();
    let n = bytes.len() - 3;
    bytes[n] = if bytes[n] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        session::verify(&String::from_utf8(bytes).unwrap(), SECRET, 1500),
        None
    );
}

#[test]
fn session_rejects_weak_secret_and_bad_ttl() {
    assert!(session::sign("x", b"short", 60, 0).is_err());
    assert!(session::sign("x", SECRET, 0, 0).is_err());
    assert_eq!(session::verify("lofs1.1.2.3", b"short", 0), None);
}

#[test]
fn session_value_with_dots_survives() {
    let t = session::sign("a.b.c;d", SECRET, 60, 0).unwrap();
    assert_eq!(session::verify(&t, SECRET, 1).as_deref(), Some("a.b.c;d"));
}

// ---- cookies ----

#[test]
fn cookie_defaults_are_safe() {
    let h = Cookie::new("sid", "abc").to_header().unwrap();
    assert_eq!(h, "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax");
}

#[test]
fn cookie_host_prefix_and_rules() {
    let h = Cookie::new("sid", "abc")
        .host_prefix()
        .same_site(SameSite::Strict)
        .max_age(60)
        .to_header()
        .unwrap();
    assert!(h.starts_with("__Host-sid=abc; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Strict"));
    assert!(Cookie::new("sid", "a")
        .host_prefix()
        .domain("example.ng")
        .to_header()
        .is_err());
    assert!(Cookie::new("sid", "a")
        .host_prefix()
        .path("/app")
        .to_header()
        .is_err());
    assert!(Cookie::new("sid", "a")
        .host_prefix()
        .secure(false)
        .to_header()
        .is_err());
    assert!(Cookie::new("sid", "a")
        .same_site(SameSite::None)
        .secure(false)
        .to_header()
        .is_err());
}

#[test]
fn cookie_refuses_injection() {
    assert!(Cookie::new("sid", "a; Domain=evil").to_header().is_err());
    assert!(Cookie::new("sid", "a\r\nSet-Cookie: x=y")
        .to_header()
        .is_err());
    assert!(Cookie::new("bad name", "a").to_header().is_err());
    assert!(Cookie::new("sid", "a").path("/;x").to_header().is_err());
}

// ---- CSRF ----

#[test]
fn csrf_issue_and_verify() {
    let t = csrf::issue("sess-1", SECRET).unwrap();
    assert!(csrf::verify("sess-1", SECRET, &t, &t));
    assert!(
        !csrf::verify("sess-2", SECRET, &t, &t),
        "bound to the session"
    );
    let other = csrf::issue("sess-1", SECRET).unwrap();
    assert!(
        !csrf::verify("sess-1", SECRET, &t, &other),
        "cookie and field must match"
    );
    assert!(!csrf::verify("sess-1", SECRET, "", ""));
    assert!(!csrf::verify("sess-1", b"short", &t, &t));
    assert!(csrf::issue("s", b"short").is_none());
}

// ---- refresh rotation ----

#[test]
fn refresh_rotation_chain() {
    let store = MemoryStore::new();
    let a = refresh::issue(&store, "fam1");
    let b = refresh::rotate(&store, &a.token).unwrap();
    assert_eq!(b.family, "fam1");
    assert_ne!(a.token, b.token);
    let c = refresh::rotate(&store, &b.token).unwrap();
    assert!(refresh::rotate(&store, &c.token).is_ok());
}

#[test]
fn refresh_reuse_revokes_family() {
    let store = MemoryStore::new();
    let a = refresh::issue(&store, "fam1");
    let b = refresh::rotate(&store, &a.token).unwrap();
    // thief replays the old token
    assert_eq!(
        refresh::rotate(&store, &a.token),
        Err(RefreshError::Reused {
            family: "fam1".into()
        })
    );
    // the legitimate newest token is now dead too
    assert_eq!(
        refresh::rotate(&store, &b.token),
        Err(RefreshError::Revoked {
            family: "fam1".into()
        })
    );
}

#[test]
fn refresh_other_family_unaffected_and_unknown_rejected() {
    let store = MemoryStore::new();
    let a = refresh::issue(&store, "fam1");
    let z = refresh::issue(&store, "fam2");
    let _ = refresh::rotate(&store, &a.token);
    let _ = refresh::rotate(&store, &a.token);
    assert!(refresh::rotate(&store, &z.token).is_ok());
    assert_eq!(
        refresh::rotate(&store, "lofr1_nope"),
        Err(RefreshError::Unknown)
    );
    assert_eq!(
        refresh::rotate(&store, "garbage"),
        Err(RefreshError::Unknown)
    );
}

// ---- nonce + request signing ----

#[test]
fn nonce_replay_and_expiry() {
    let s = MemoryNonceStore::new();
    assert!(replay::check(&s, "n1", 60, 100));
    assert!(!replay::check(&s, "n1", 60, 120), "replay inside ttl");
    assert!(replay::check(&s, "n1", 60, 161), "allowed again after ttl");
    assert!(!replay::check(&s, "", 60, 100));
    assert!(!replay::check(&s, "n2", 0, 100));
}

#[test]
fn request_signing_matches_reference_vector() {
    let secret = [b'S'; 32];
    let h = replay::sign_request(&secret, "post", "/v1/pay", br#"{"a":1}"#, 1_766_200_000).unwrap();
    // computed independently with python hmac/hashlib
    assert_eq!(
        h,
        "t=1766200000,v1=d73d71dbb3ae2d79087c31e3d66a9820239c1f684a973bdea6f8f564db7ab10a"
    );
}

#[test]
fn request_signing_verify_paths() {
    let secret = [b'S'; 32];
    let body = br#"{"a":1}"#;
    let h = replay::sign_request(&secret, "POST", "/v1/pay", body, 1000).unwrap();
    assert!(replay::verify_request(
        &secret, "POST", "/v1/pay", body, &h, 1100, 300
    ));
    assert!(
        !replay::verify_request(&secret, "POST", "/v1/pay", body, &h, 2000, 300),
        "stale"
    );
    assert!(
        !replay::verify_request(&secret, "GET", "/v1/pay", body, &h, 1000, 300),
        "method bound"
    );
    assert!(
        !replay::verify_request(&secret, "POST", "/v1/other", body, &h, 1000, 300),
        "path bound"
    );
    assert!(
        !replay::verify_request(&secret, "POST", "/v1/pay", b"{}", &h, 1000, 300),
        "body bound"
    );
    assert!(!replay::verify_request(
        &secret, "POST", "/v1/pay", body, "t=1000", 1000, 300
    ));
    assert!(replay::sign_request(b"short", "POST", "/", b"", 0).is_err());
}

// ---- headers ----

#[test]
fn headers_have_nonce_csp_and_hsts() {
    let h = headers::secure(&headers::Options::default());
    let csp = h.get("content-security-policy").unwrap();
    assert!(csp.contains(&format!("'nonce-{}'", h.nonce)));
    assert!(csp.contains("object-src 'none'") && csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("unsafe-inline"));
    assert!(h
        .get("Strict-Transport-Security")
        .unwrap()
        .starts_with("max-age=63072000"));
    assert_eq!(h.get("X-Content-Type-Options"), Some("nosniff"));
    let h2 = headers::secure(&headers::Options::default());
    assert_ne!(h.nonce, h2.nonce, "fresh nonce per response");
}

#[test]
fn headers_reject_csp_injection() {
    let o = headers::Options {
        extra_script_src: vec!["https://cdn.example.ng".into(), "x; script-src *".into()],
        csp_nonce: Some("bad nonce;".into()),
        ..headers::Options::default()
    };
    let h = headers::secure(&o);
    let csp = h.get("Content-Security-Policy").unwrap();
    assert!(csp.contains("https://cdn.example.ng"));
    assert!(!csp.contains("script-src *"));
    assert!(!csp.contains("bad nonce"));
}

// ---- WAF ----

#[test]
fn waf_flags_each_family() {
    assert!(waf::inspect(&["1 UNION SELECT password FROM users"]).score >= 5);
    assert!(waf::inspect(&["<script>alert(1)</script>"])
        .hits
        .contains(&"xss.script_tag"));
    assert!(waf::inspect(&["../../etc/passwd"])
        .hits
        .contains(&"traversal.dotdot"));
    assert!(waf::inspect(&["x; cat /etc/shadow"])
        .hits
        .contains(&"cmdi.chain"));
}

#[test]
fn waf_decodes_encoded_payloads() {
    let v = waf::inspect(&["%252e%252e%252fetc%252fpasswd"]);
    assert!(v.score >= 5, "{v:?}");
    assert!(waf::inspect(&["%3Cscript%3E"]).score >= 5);
}

#[test]
fn waf_leaves_normal_input_alone() {
    let v = waf::inspect(&[
        "/api/transfers/123",
        "amount=2500",
        "O'Brien & Sons",
        "pay rent -- january",
    ]);
    assert_eq!(v.score, 0, "{v:?}");
}

// ---- SSRF ----

fn fixed(ips: &'static [&'static str]) -> impl Fn(&str, u16) -> std::io::Result<Vec<IpAddr>> {
    move |_, _| Ok(ips.iter().map(|s| s.parse().unwrap()).collect())
}

#[test]
fn ssrf_blocks_private_loopback_linklocal_and_metadata() {
    for ip in [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "2002:7f00:1::1",
        "64:ff9b::a00:1",
    ] {
        assert!(
            is_blocked_ip(&ip.parse().unwrap()),
            "{ip} should be blocked"
        );
    }
    for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
        assert!(
            !is_blocked_ip(&ip.parse().unwrap()),
            "{ip} should be allowed"
        );
    }
}

#[test]
fn ssrf_resolves_and_checks_every_answer() {
    let o = OutboundOptions::default();
    let ok = safe_outbound_with(
        "https://api.example.ng/hook",
        &o,
        &fixed(&["93.184.216.34"]),
    )
    .unwrap();
    assert_eq!((ok.port, ok.host.as_str()), (443, "api.example.ng"));
    // DNS rebinding style: one public and one private record
    assert!(safe_outbound_with(
        "https://x.example.ng/",
        &o,
        &fixed(&["93.184.216.34", "10.0.0.7"])
    )
    .is_err());
    assert!(safe_outbound_with("https://x.example.ng/", &o, &fixed(&["169.254.169.254"])).is_err());
}

#[test]
fn ssrf_scheme_userinfo_and_literals() {
    let o = OutboundOptions::default();
    let r = fixed(&["93.184.216.34"]);
    assert!(safe_outbound_with("http://example.ng/", &o, &r).is_err());
    assert!(safe_outbound_with("file:///etc/passwd", &o, &r).is_err());
    assert!(safe_outbound_with("https://user:pw@example.ng/", &o, &r).is_err());
    assert!(safe_outbound_with("https://127.0.0.1/", &o, &r).is_err());
    assert!(safe_outbound_with("https://[::1]:8443/", &o, &r).is_err());
    assert!(safe_outbound_with("https://localhost/", &o, &r).is_err());
    assert!(safe_outbound_with("https://metadata.google.internal/", &o, &r).is_err());
    assert!(safe_outbound_with("https://example.ng:0/", &o, &r).is_err());
    assert!(safe_outbound_with("https://exa mple.ng/", &o, &r).is_err());
    let http = OutboundOptions {
        allow_http: true,
        ..OutboundOptions::default()
    };
    assert!(safe_outbound_with("http://example.ng/", &http, &r).is_ok());
    let ports = OutboundOptions {
        allowed_ports: Some(vec![443]),
        ..OutboundOptions::default()
    };
    assert!(safe_outbound_with("https://example.ng:8443/", &ports, &r).is_err());
}

#[test]
fn ssrf_system_resolver_refuses_localhost_names() {
    assert!(linearjeph_lof::url::safe_outbound("https://localhost/").is_err());
    assert!(linearjeph_lof::url::safe_outbound("https://127.0.0.1:9/").is_err());
}

// ---- open redirect ----

#[test]
fn redirect_allows_relative_and_allowlisted_https() {
    assert!(safe_redirect("/dashboard?x=1", &[]));
    assert!(safe_redirect(
        "https://app.example.ng/home",
        &["app.example.ng"]
    ));
    assert!(safe_redirect(
        "https://APP.example.ng./home",
        &["app.example.ng"]
    ));
}

#[test]
fn redirect_blocks_tricks() {
    let allow = ["app.example.ng"];
    for t in [
        "//evil.com",
        "/\\evil.com",
        "\\\\evil.com",
        "https://evil.com",
        "https://app.example.ng.evil.com/",
        "https://app.example.ng@evil.com/",
        "http://app.example.ng/",
        "javascript:alert(1)",
        "",
        "/ok\r\nSet-Cookie: x=1",
        "https://evil.com#app.example.ng",
        "evil.com",
    ] {
        assert!(!safe_redirect(t, &allow), "{t:?} must be refused");
    }
}

// ---- redaction ----

#[test]
fn redact_identifiers_and_secrets() {
    let key = format!("{}{}", "ljk_", "abcdEFGH12345678");
    let out = redact_text(&format!(
        "key {key} bvn 22212345678 mail ada.o@example.ng card 4111 1111 1111 1111 ok"
    ));
    assert!(!out.contains("abcdEFGH") && !out.contains("22212345678") && !out.contains("ada.o"));
    assert!(!out.contains("4111"));
    assert!(out.contains("[id11]") && out.contains("[email]") && out.contains("[pan]"));
    assert!(out.contains("ljk_[redacted]"));
}

#[test]
fn redact_keeps_harmless_numbers() {
    assert_eq!(
        redact_text("amount=250000 at 1766200000 id 1234567890"),
        "amount=250000 at 1766200000 id 1234567890"
    );
    assert_eq!(
        redact_text("4111111111111112 not luhn"),
        "4111111111111112 not luhn"
    );
    assert_eq!(
        redact_text("Authorization: Bearer abc.def-123"),
        "Authorization: Bearer [redacted]"
    );
}

#[test]
fn redact_writer_redacts_line_by_line() {
    let mut out = Vec::new();
    {
        let mut w = RedactWriter::new(&mut out);
        w.write_all(b"login bvn 222123").unwrap();
        w.write_all(b"45678 ok\nnext a@b.ng").unwrap();
    }
    let s = String::from_utf8(out).unwrap();
    assert_eq!(s, "login bvn [id11] ok\nnext [email]");
}

#[test]
fn secret_wrapper_never_prints() {
    let s = Secret::new("hunter2".to_string());
    assert!(!format!("{s:?}").contains("hunter2") && !format!("{s}").contains("hunter2"));
    assert_eq!(s.expose(), "hunter2");
}

// ---- webhook alias ----

#[test]
fn webhooks_verify_uses_lof_signature_format() {
    let h = linearjeph_lof::crypto::sign_webhook("whsec_test", "{\"a\":1}", 1000);
    assert_eq!(webhooks::HEADER, "LOF-Signature");
    assert!(webhooks::verify("whsec_test", "{\"a\":1}", &h, 1100));
    assert!(!webhooks::verify("whsec_test", "{\"a\":1}", &h, 2000));
    assert!(!webhooks::verify("whsec_other", "{\"a\":1}", &h, 1000));
}
