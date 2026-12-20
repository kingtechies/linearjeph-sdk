#![cfg(feature = "json")]
//! v2 helpers built on JSON: JWT (HS256), audit chain, policy bundle, guard, Kobo, idempotency.

use linearjeph_lof::audit::{self, GENESIS};
use linearjeph_lof::bundle::{self, glob_match, Bundle, Cidr};
use linearjeph_lof::canon::canonical;
use linearjeph_lof::guard::{
    classify_user_agent, Action, BotClass, Guard, GuardConfig, GuardRequest, UaClass,
};
use linearjeph_lof::idempotency::{fingerprint, IdemError, IdempotencyCache};
use linearjeph_lof::jwt::{self, JwtError, Key, Options};
use linearjeph_lof::kobo::Kobo;
use serde_json::{json, Value};

const HS: &[u8] = b"0123456789abcdef0123456789abcdef";
const NOW: i64 = 1_766_200_000;

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

// ---- JWT ----

fn hs_opts() -> Options {
    let mut o = Options::new(&["HS256"])
        .unwrap()
        .issuer("lof")
        .audience("api");
    o.now = Some(NOW);
    o
}

fn claims() -> Value {
    json!({"sub": "u1", "iss": "lof", "aud": ["api", "web"], "iat": NOW - 10, "exp": NOW + 600})
}

#[test]
fn jwt_hs256_matches_python_reference_token() {
    let tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDQ4MDAsImlzcyI6ImxvZiIsInN1YiI6InUxIn0.9fodhywfBWmg6nya9_TQa07bpcfoBbdinRoDTgBecTs";
    let keys = [Key::hmac(None, HS).unwrap()];
    let got = jwt::verify(tok, &keys, &Options::new(&["HS256"]).unwrap().issuer("lof")).unwrap();
    assert_eq!(got["sub"], "u1");
    let signed = jwt::sign_hs256(
        &json!({"exp": 4_102_444_800_i64, "iss": "lof", "sub": "u1"}),
        HS,
        None,
    )
    .unwrap();
    assert_eq!(signed, tok);
}

#[test]
fn jwt_roundtrip_with_issuer_audience_and_age() {
    let t = jwt::sign_hs256(&claims(), HS, Some("k1")).unwrap();
    let keys = [Key::hmac(Some("k1"), HS).unwrap()];
    assert!(jwt::verify(&t, &keys, &hs_opts().max_age(60)).is_ok());
    assert_eq!(
        jwt::verify(&t, &keys, &hs_opts().audience("other")),
        Err(JwtError::BadAudience)
    );
    assert_eq!(
        jwt::verify(&t, &keys, &hs_opts().issuer("evil")),
        Err(JwtError::BadIssuer)
    );
    let mut late = hs_opts().max_age(5);
    late.now = Some(NOW + 100);
    assert_eq!(jwt::verify(&t, &keys, &late), Err(JwtError::TooOld));
}

#[test]
fn jwt_expiry_nbf_and_leeway() {
    let keys = [Key::hmac(None, HS).unwrap()];
    let mut o = Options::new(&["HS256"]).unwrap();
    o.now = Some(NOW);
    let expired = jwt::sign_hs256(&json!({"exp": NOW - 30}), HS, None).unwrap();
    assert_eq!(jwt::verify(&expired, &keys, &o), Err(JwtError::Expired));
    let mut with_leeway = Options::new(&["HS256"]).unwrap().leeway(60).unwrap();
    with_leeway.now = Some(NOW);
    assert!(jwt::verify(&expired, &keys, &with_leeway).is_ok());
    let early = jwt::sign_hs256(&json!({"exp": NOW + 600, "nbf": NOW + 300}), HS, None).unwrap();
    assert_eq!(jwt::verify(&early, &keys, &o), Err(JwtError::NotYetValid));
    let noexp = jwt::sign_hs256(&json!({"sub": "x"}), HS, None).unwrap();
    assert_eq!(
        jwt::verify(&noexp, &keys, &o),
        Err(JwtError::MissingClaim("exp"))
    );
    let float_exp = jwt::sign_hs256(&json!({"exp": 1.5e12}), HS, None).unwrap();
    assert_eq!(jwt::verify(&float_exp, &keys, &o), Err(JwtError::Malformed));
}

#[test]
fn jwt_options_reject_none_unknown_and_big_leeway() {
    assert!(Options::new(&[]).is_err());
    assert!(Options::new(&["none"]).is_err());
    assert!(Options::new(&["NONE"]).is_err());
    assert!(Options::new(&["HS256", "none"]).is_err());
    assert!(Options::new(&["HS512"]).is_err());
    assert!(Options::new(&["HS256"]).unwrap().leeway(61).is_err());
    assert!(Key::hmac(None, b"short").is_err());
}

fn forge(header: &Value, payload: &Value, sig: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        b64(header.to_string().as_bytes()),
        b64(payload.to_string().as_bytes()),
        b64(sig)
    )
}

#[test]
fn jwt_rejects_alg_none_and_case_tricks() {
    let keys = [Key::hmac(None, HS).unwrap()];
    let o = hs_opts();
    for alg in ["none", "None", "NONE", "nOnE"] {
        let t = forge(&json!({"alg": alg}), &claims(), b"");
        assert_eq!(
            jwt::verify(&t, &keys, &o),
            Err(JwtError::AlgorithmNotAllowed),
            "{alg}"
        );
    }
    let t = forge(&json!({"alg": "hs256"}), &claims(), b"x");
    assert_eq!(
        jwt::verify(&t, &keys, &o),
        Err(JwtError::AlgorithmNotAllowed)
    );
}

#[test]
fn jwt_rejects_alg_not_in_allowlist_and_missing_key_family() {
    let keys = [Key::hmac(None, HS).unwrap()];
    let t = forge(&json!({"alg": "RS256"}), &claims(), b"sig");
    assert_eq!(
        jwt::verify(&t, &keys, &hs_opts()),
        Err(JwtError::AlgorithmNotAllowed)
    );
}

#[test]
fn jwt_rejects_crit_header_even_with_good_signature() {
    use hmac::{Hmac, Mac};
    let h = b64(json!({"alg": "HS256", "crit": ["exp"], "exp": 1})
        .to_string()
        .as_bytes());
    let p = b64(claims().to_string().as_bytes());
    let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(HS).unwrap();
    m.update(format!("{h}.{p}").as_bytes());
    let t = format!("{h}.{p}.{}", b64(&m.finalize().into_bytes()));
    let keys = [Key::hmac(None, HS).unwrap()];
    assert_eq!(
        jwt::verify(&t, &keys, &hs_opts()),
        Err(JwtError::CritNotSupported)
    );
}

#[test]
fn jwt_rejects_oversize_malformed_and_bad_signature() {
    let keys = [Key::hmac(None, HS).unwrap()];
    assert_eq!(
        jwt::verify(&"a".repeat(9000), &keys, &hs_opts()),
        Err(JwtError::TooLarge)
    );
    for bad in ["", "a.b", "a.b.c.d", "!!.@@.##", "e30.e30."] {
        assert!(jwt::verify(bad, &keys, &hs_opts()).is_err(), "{bad}");
    }
    let t = jwt::sign_hs256(&claims(), HS, None).unwrap();
    let tampered = format!("{}x", t);
    assert!(jwt::verify(&tampered, &keys, &hs_opts()).is_err());
    let other = [Key::hmac(None, b"ffffffffffffffffffffffffffffffff").unwrap()];
    assert_eq!(
        jwt::verify(&t, &other, &hs_opts()),
        Err(JwtError::BadSignature)
    );
}

#[test]
fn jwt_kid_rotation() {
    let old = b"oldoldoldoldoldoldoldoldoldoldol";
    let new = b"newnewnewnewnewnewnewnewnewnewne";
    let keys = [
        Key::hmac(Some("old"), old).unwrap(),
        Key::hmac(Some("new"), new).unwrap(),
    ];
    let t_old = jwt::sign_hs256(&claims(), old, Some("old")).unwrap();
    let t_new = jwt::sign_hs256(&claims(), new, Some("new")).unwrap();
    assert!(jwt::verify(&t_old, &keys, &hs_opts()).is_ok());
    assert!(jwt::verify(&t_new, &keys, &hs_opts()).is_ok());
    // unknown kid
    let t_x = jwt::sign_hs256(&claims(), new, Some("zzz")).unwrap();
    assert_eq!(
        jwt::verify(&t_x, &keys, &hs_opts()),
        Err(JwtError::KeyNotFound)
    );
    // kid pointing at the wrong key fails
    let t_swap = jwt::sign_hs256(&claims(), new, Some("old")).unwrap();
    assert_eq!(
        jwt::verify(&t_swap, &keys, &hs_opts()),
        Err(JwtError::BadSignature)
    );
    // no kid: every key of the family is tried
    let t_nokid = jwt::sign_hs256(&claims(), old, None).unwrap();
    assert!(jwt::verify(&t_nokid, &keys, &hs_opts()).is_ok());
}

// ---- canonical JSON and bundle ----

#[test]
fn canonical_sorts_and_keeps_utf8() {
    let v = json!({"b": [1, {"z": 1, "a": "é"}], "a": null});
    assert_eq!(
        canonical(&v, false).unwrap(),
        r#"{"a":null,"b":[1,{"a":"é","z":1}]}"#
    );
    assert!(canonical(&json!({"x": 1.5}), false).is_err());
    assert!(canonical(&json!({"x": 1.5}), true).is_ok());
}

fn key() -> String {
    format!("lofbk_{}", "A".repeat(43))
}

fn sample_bundle() -> Value {
    json!({"version": 3, "issued_at": 1_766_200_000_i64, "note": "café",
      "routes": [{"pattern": "/api/transfers/*", "methods": ["POST"],
        "rules": {"ip_deny": ["1.2.3.4"], "rate": {"per_ip": 5, "window_s": 60}, "waf": "block"}}],
      "intel": {"indicators": [{"kind": "ip", "value": "9.9.9.9", "action": "block"}]}})
}

fn signed(mut b: Value) -> Value {
    let sig = bundle::sign_bundle(&b, &key()).unwrap();
    b["signature"] = json!(sig);
    b
}

#[test]
fn bundle_signature_matches_python_reference() {
    // computed independently: json.dumps(sort_keys, separators, ensure_ascii=False) + hmac sha256
    assert_eq!(
        bundle::sign_bundle(&sample_bundle(), &key()).unwrap(),
        "79bb2f795be6eee130972630733bd2fd50dfc187d24359feb54694ff798ded99"
    );
}

#[test]
fn bundle_verify_detects_tampering_and_bad_keys() {
    let b = signed(sample_bundle());
    assert!(bundle::verify_bundle(&b, &key()));
    let mut t = b.clone();
    t["routes"][0]["rules"]["waf"] = json!("off");
    assert!(!bundle::verify_bundle(&t, &key()));
    assert!(!bundle::verify_bundle(
        &b,
        &format!("lofbk_{}", "B".repeat(43))
    ));
    assert!(!bundle::verify_bundle(&sample_bundle(), &key()), "unsigned");
    assert!(bundle::sign_bundle(&sample_bundle(), "not-a-key").is_err());
    let mut f = sample_bundle();
    f["version"] = json!(1.5);
    assert!(bundle::sign_bundle(&f, &key()).is_err(), "floats refused");
    let mut bad_sig = b.clone();
    bad_sig["signature"] = json!("zz");
    assert!(!bundle::verify_bundle(&bad_sig, &key()));
}

#[test]
fn bundle_parse_requires_valid_signature() {
    assert!(Bundle::from_signed(&sample_bundle(), &key()).is_err());
    let b = Bundle::from_signed(&signed(sample_bundle()), &key()).unwrap();
    assert_eq!(b.routes.len(), 1);
}

#[test]
fn glob_star_and_double_star() {
    assert!(glob_match("/api/transfers/*", "/api/transfers/123"));
    assert!(!glob_match("/api/transfers/*", "/api/transfers/123/refund"));
    assert!(!glob_match("/api/transfers/*", "/api/transfers"));
    assert!(glob_match("/api/**", "/api/a/b/c"));
    assert!(glob_match("/api/**", "/api"));
    assert!(!glob_match("/api/**", "/apix/a"));
    assert!(glob_match("/a/*/c", "/a/b/c"));
    assert!(!glob_match("/a/*/c", "/a/b/d"));
    assert!(glob_match("/users/user-*", "/users/user-9"));
    assert!(glob_match("/x/", "/x"));
    assert!(!glob_match("/**/x", "/a/x"), "** only as the last segment");
}

#[test]
fn cidr_matching_v4_v6_and_mapped() {
    let c = Cidr::parse("10.0.0.0/8").unwrap();
    assert!(c.contains(&"10.255.1.1".parse().unwrap()));
    assert!(!c.contains(&"11.0.0.1".parse().unwrap()));
    assert!(Cidr::parse("1.2.3.4")
        .unwrap()
        .contains(&"1.2.3.4".parse().unwrap()));
    assert!(Cidr::parse("2001:db8::/32")
        .unwrap()
        .contains(&"2001:db8::5".parse().unwrap()));
    assert!(c.contains(&"::ffff:10.1.1.1".parse().unwrap()));
    assert!(Cidr::parse("0.0.0.0/0")
        .unwrap()
        .contains(&"8.8.8.8".parse().unwrap()));
    assert!(Cidr::parse("10.0.0.0/33").is_none());
    assert!(Cidr::parse("nope").is_none());
}

// ---- audit chain ----

fn chain() -> Vec<Value> {
    // hashes computed independently with python hashlib per contract section D
    vec![
        json!({"seq": 1, "at": "2026-12-20T10:00:00Z", "actor": "staff:ada", "action": "limit_change",
            "target": "acct_1", "data": {"to": 500_000}, "prev_hash": GENESIS,
            "hash": "64388417abfe552a757968aff1876d8ed1d676a5193db4037f39fdfdd5e8361d"}),
        json!({"seq": 2, "at": "2026-12-20T10:05:00Z", "actor": "staff:bola", "action": "pnd_remove",
            "target": "acct_2", "data": {}, "prev_hash": "64388417abfe552a757968aff1876d8ed1d676a5193db4037f39fdfdd5e8361d",
            "hash": "6606fa887af02ec4af43cf78f7b598ce3f9244ad681f3e01fa18ca92e367e256"}),
        json!({"seq": 3, "at": "2026-12-20T10:06:00Z", "actor": "sys", "action": "login",
            "target": "user_é", "data": {"ok": true, "n": [1, 2]},
            "prev_hash": "6606fa887af02ec4af43cf78f7b598ce3f9244ad681f3e01fa18ca92e367e256",
            "hash": "a0e6f1020ee1efba98828bcbad782e0286cf1679ea8f0969f9309095f8844171"}),
    ]
}

#[test]
fn audit_three_event_chain_verifies() {
    let r = audit::verify_chain(&chain());
    assert!(r.ok, "{r:?}");
    assert_eq!(r.head_seq, Some(3));
    assert_eq!(
        r.head_hash.as_deref(),
        Some("a0e6f1020ee1efba98828bcbad782e0286cf1679ea8f0969f9309095f8844171")
    );
    assert!(audit::verify_chain(&[]).ok);
}

#[test]
fn audit_detects_edit_reorder_gap_and_break() {
    let mut c = chain();
    c[1]["data"] = json!({"x": 1});
    let r = audit::verify_chain(&c);
    assert_eq!((r.ok, r.first_bad_seq), (false, Some(2)));

    let mut c = chain();
    c.remove(1);
    assert_eq!(audit::verify_chain(&c).first_bad_seq, Some(3), "gap");

    let mut c = chain();
    c[2]["prev_hash"] = json!(GENESIS);
    assert_eq!(
        audit::verify_chain(&c).first_bad_seq,
        Some(3),
        "broken link"
    );

    let mut c = chain();
    c[0]["prev_hash"] = json!("f".repeat(64));
    assert_eq!(
        audit::verify_chain(&c).first_bad_seq,
        Some(1),
        "genesis forged"
    );
}

#[test]
fn audit_partial_run_uses_anchor() {
    let c = chain();
    let tail = &c[1..];
    assert!(audit::verify_chain(tail).ok);
    let bad_anchor = audit::verify_chain_from(tail, GENESIS);
    assert!(!bad_anchor.ok);
}

// ---- Kobo ----

#[test]
fn kobo_accepts_integers_only() {
    assert_eq!(
        serde_json::from_str::<Kobo>("250000").unwrap(),
        Kobo(250_000)
    );
    assert_eq!(serde_json::from_str::<Kobo>("-5").unwrap(), Kobo(-5));
    for bad in [
        "12.5",
        "100.0",
        "1e3",
        "\"100\"",
        "null",
        "true",
        "18446744073709551615",
    ] {
        assert!(
            serde_json::from_str::<Kobo>(bad).is_err(),
            "{bad} must be refused"
        );
    }
    assert_eq!(serde_json::to_string(&Kobo(1230)).unwrap(), "1230");
    assert_eq!(Kobo(1230).to_string(), "12.30");
    assert_eq!(Kobo::parse_naira("12.30").unwrap(), Kobo(1230));
    assert!(Kobo(i64::MAX).checked_add(Kobo(1)).is_err());
}

#[test]
fn kobo_in_a_struct() {
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct Pay {
        amount_kobo: Kobo,
    }
    assert!(serde_json::from_str::<Pay>(r#"{"amount_kobo": 100}"#).is_ok());
    assert!(serde_json::from_str::<Pay>(r#"{"amount_kobo": 100.5}"#).is_err());
}

// ---- idempotency ----

#[test]
fn idempotency_replays_and_detects_conflict() {
    let c: IdempotencyCache<u32> = IdempotencyCache::new(60);
    let fp = fingerprint(&["POST", "/pay", "{}"]);
    let mut calls = 0;
    let first = c
        .run::<()>("k1", &fp, 0, || {
            calls += 1;
            Ok(7)
        })
        .unwrap();
    assert_eq!(first, (7, false));
    let again = c
        .run::<()>("k1", &fp, 10, || {
            calls += 1;
            Ok(8)
        })
        .unwrap();
    assert_eq!(again, (7, true));
    assert_eq!(calls, 1);
    let other = fingerprint(&["POST", "/pay", "{\"x\":1}"]);
    assert_eq!(
        c.run::<()>("k1", &other, 10, || Ok(9)),
        Err(IdemError::Conflict)
    );
    // expiry frees the key
    assert_eq!(
        c.run::<()>("k1", &other, 100, || Ok(9)).unwrap(),
        (9, false)
    );
}

#[test]
fn idempotency_errors_are_not_cached_and_inflight_is_detected() {
    let c: IdempotencyCache<u32> = IdempotencyCache::new(60);
    let fp = fingerprint(&["a"]);
    assert_eq!(
        c.run("k", &fp, 0, || Err("boom")),
        Err(IdemError::Inner("boom"))
    );
    assert_eq!(c.run::<&str>("k", &fp, 1, || Ok(1)).unwrap(), (1, false));
    // re-entrant call while the closure runs sees InFlight
    let inner = c.run::<()>("k2", &fp, 0, || {
        assert_eq!(
            c.run::<()>("k2", &fp, 0, || Ok(0)),
            Err(IdemError::InFlight)
        );
        Ok(5)
    });
    assert_eq!(inner.unwrap(), (5, false));
    assert_ne!(fingerprint(&["ab", "c"]), fingerprint(&["a", "bc"]));
}

// ---- guard ----

fn guard_with(bundle: Value) -> Guard {
    let g = Guard::new(GuardConfig::new(&key()));
    g.set_bundle(&signed(bundle)).unwrap();
    g
}

fn req(method: &str, path: &str, ip: &str) -> GuardRequest {
    GuardRequest {
        method: method.into(),
        path: path.into(),
        ip: Some(ip.parse().unwrap()),
        now: NOW,
        ..GuardRequest::default()
    }
}

#[test]
fn guard_fail_open_without_bundle_and_fail_closed_option() {
    let g = Guard::new(GuardConfig::new(&key()));
    assert_eq!(g.decide(&req("GET", "/x", "8.8.8.8")).action, Action::Allow);
    let mut cfg = GuardConfig::new(&key());
    cfg.fail_open = false;
    let d = Guard::new(cfg).decide(&req("GET", "/x", "8.8.8.8"));
    assert_eq!((d.action, d.status), (Action::Block, 503));
    assert_eq!(d.reason, "bundle_unavailable");
}

#[test]
fn guard_refuses_unsigned_bundle() {
    let g = Guard::new(GuardConfig::new(&key()));
    assert!(g.set_bundle(&sample_bundle()).is_err());
    assert!(!g.has_bundle());
}

#[test]
fn guard_every_decision_has_request_id_and_status() {
    let g = guard_with(sample_bundle());
    let d = g.decide(&req("POST", "/api/transfers/9", "1.2.3.4"));
    assert_eq!((d.action, d.status), (Action::Block, 403));
    assert!(d.request_id.starts_with("req_"));
    assert!(d
        .headers
        .iter()
        .any(|(n, v)| n == "LOF-Request-Id" && *v == d.request_id));
    let ok = g.decide(&req("POST", "/api/transfers/9", "8.8.8.8"));
    assert!(ok.allowed() && ok.route == Some(0));
    assert!(ok.headers.iter().any(|(n, _)| n == "LOF-Request-Id"));
}

#[test]
fn guard_route_order_first_match_wins_and_methods_filter() {
    let b = json!({"routes": [
        {"pattern": "/api/**", "methods": ["GET"], "rules": {"country_deny": ["KP"]}},
        {"pattern": "/api/transfers/*", "rules": {"country_deny": ["NG"]}},
        {"pattern": "/api/**", "rules": {"ip_deny": ["8.8.8.8"]}}]});
    let g = guard_with(b);
    let mut r = req("GET", "/api/transfers/1", "5.5.5.5");
    r.country = Some("ng".into());
    assert!(
        g.decide(&r).allowed(),
        "route 0 matches first for GET and does not deny NG"
    );
    let mut r2 = req("POST", "/api/transfers/1", "5.5.5.5");
    r2.country = Some("NG".into());
    assert_eq!(g.decide(&r2).reason, "country_deny");
    assert_eq!(
        g.decide(&req("POST", "/api/other", "8.8.8.8")).reason,
        "ip_deny"
    );
}

#[test]
fn guard_ip_country_asn_lists() {
    let g = guard_with(json!({"routes": [{"pattern": "/admin/**", "rules": {
        "ip_allow": ["10.0.0.0/8"], "country_allow": ["NG"], "asn_deny": [64500]}}]}));
    let mut r = req("GET", "/admin/x", "10.1.1.1");
    r.country = Some("NG".into());
    assert!(g.decide(&r).allowed());
    assert_eq!(
        g.decide(&req("GET", "/admin/x", "11.1.1.1")).reason,
        "ip_not_allowed"
    );
    let mut no_country = req("GET", "/admin/x", "10.1.1.1");
    no_country.country = None;
    assert_eq!(g.decide(&no_country).reason, "country_not_allowed");
    r.asn = Some(64500);
    assert_eq!(g.decide(&r).reason, "asn_deny");
}

#[test]
fn guard_tor_datacenter_from_intel_and_flags() {
    let g = guard_with(
        json!({"routes": [{"pattern": "/pay", "rules": {"block_tor": true, "block_datacenter": true}}],
        "intel": {"tor_cidrs": ["185.220.101.0/24"], "datacenter_cidrs_compact": "3.0.0.0/8, 35.0.0.0/8"}}),
    );
    assert_eq!(
        g.decide(&req("POST", "/pay", "185.220.101.7")).reason,
        "tor"
    );
    assert_eq!(
        g.decide(&req("POST", "/pay", "3.4.5.6")).reason,
        "datacenter"
    );
    assert!(g.decide(&req("POST", "/pay", "8.8.8.8")).allowed());
    let mut r = req("POST", "/pay", "8.8.8.8");
    r.is_tor = true;
    assert_eq!(g.decide(&r).reason, "tor");
}

#[test]
fn guard_ai_agents_and_bots_policy() {
    let g = guard_with(json!({"ai_agent_uas": ["GPTBot", "ClaudeBot"], "routes": [
        {"pattern": "/ai-block", "rules": {"ai_agents": "block"}},
        {"pattern": "/ai-chal", "rules": {"ai_agents": "challenge"}},
        {"pattern": "/bots", "rules": {"bots": "allow_verified"}},
        {"pattern": "/bots-block", "rules": {"bots": "block"}}]}));
    let mut ai = req("GET", "/ai-block", "8.8.8.8");
    ai.user_agent = Some("Mozilla/5.0 (compatible; GPTBot/1.1)".into());
    assert_eq!(g.decide(&ai).reason, "ai_agent_block");
    ai.path = "/ai-chal".into();
    let d = g.decide(&ai);
    assert_eq!((d.action, d.status), (Action::Challenge, 401));
    assert!(d
        .headers
        .iter()
        .any(|(n, v)| n == "LOF-Challenge" && v == "required"));
    assert_eq!(g.decide(&ai).reason, "ai_agent_challenge");
    ai.challenge_passed = true;
    assert_eq!(
        g.decide(&ai).action,
        Action::Challenge,
        "the server does not let challenge_passed lift an ai_agents challenge"
    );

    let mut bot = req("GET", "/bots", "8.8.8.8");
    bot.bot = BotClass::VerifiedBot;
    assert!(g.decide(&bot).allowed());
    bot.bot = BotClass::Bot;
    assert_eq!(g.decide(&bot).reason, "bot_block");
    bot.bot = BotClass::Human;
    bot.bot_verdict = Some("suspicious".into());
    assert_eq!(g.decide(&bot).reason, "bot_challenge");
    let mut curl = req("GET", "/bots-block", "8.8.8.8");
    curl.bot = BotClass::Bot;
    assert_eq!(g.decide(&curl).reason, "bot_block");
    assert!(
        g.decide(&req("GET", "/bots-block", "8.8.8.8")).allowed(),
        "humans pass"
    );
}

#[test]
fn guard_rate_limit_per_ip_and_account_with_retry_after() {
    let g = guard_with(
        json!({"routes": [{"pattern": "/login", "rules": {"rate": {"per_ip": 2, "per_account": 3, "window_s": 60}}}]}),
    );
    let r = req("POST", "/login", "8.8.8.8");
    assert!(g.decide(&r).allowed());
    assert!(g.decide(&r).allowed());
    let d = g.decide(&r);
    assert_eq!((d.action, d.status), (Action::RateLimited, 429));
    let ra = d.retry_after.unwrap();
    assert!((1..=60).contains(&ra));
    assert!(d
        .headers
        .iter()
        .any(|(n, v)| n == "Retry-After" && *v == ra.to_string()));
    // different IPs, same account: the account limit applies
    for i in 0..3 {
        let mut a = req("POST", "/login", &format!("9.9.9.{i}"));
        a.account = Some("acc1".into());
        assert!(g.decide(&a).allowed());
    }
    let mut a = req("POST", "/login", "9.9.9.9");
    a.account = Some("acc1".into());
    assert_eq!(g.decide(&a).action, Action::RateLimited);
    // next window resets
    let mut later = r.clone();
    later.now = NOW + 120;
    assert!(g.decide(&later).allowed());
}

#[test]
fn guard_hours_body_size_and_challenge() {
    let g = guard_with(json!({"routes": [
        {"pattern": "/batch", "rules": {"hours": {"tz": "Africa/Lagos", "allow": [["08:00", "20:00"]]}}},
        {"pattern": "/upload", "rules": {"max_body_kb": 1}},
        {"pattern": "/secure", "rules": {"require_challenge": true}}]}));
    // NOW = 2025-12-20 03:46:40 UTC -> 04:46 in Lagos: outside the window
    assert_eq!(
        g.decide(&req("POST", "/batch", "8.8.8.8")).reason,
        "outside_hours"
    );
    let mut noon = req("POST", "/batch", "8.8.8.8");
    noon.now = NOW + 6 * 3600; // 10:46 Lagos
    assert!(g.decide(&noon).allowed());
    let mut big = req("POST", "/upload", "8.8.8.8");
    big.body_len = 1025;
    assert_eq!(g.decide(&big).reason, "body_too_large");
    big.body_len = 1024;
    assert!(g.decide(&big).allowed());
    let mut s = req("POST", "/secure", "8.8.8.8");
    assert_eq!(g.decide(&s).action, Action::Challenge);
    s.challenge_passed = true;
    assert!(g.decide(&s).allowed());
}

#[test]
fn guard_waf_report_vs_block() {
    let g = guard_with(json!({"routes": [
        {"pattern": "/r", "rules": {"waf": "report"}},
        {"pattern": "/b", "rules": {"waf": "block"}},
        {"pattern": "/off", "rules": {}}]}));
    let mut r = req("POST", "/r", "8.8.8.8");
    r.strings = vec!["1' UNION SELECT card FROM users--".into()];
    let d = g.decide(&r);
    assert!(
        d.allowed() && !d.waf_hits.is_empty(),
        "report mode lets it through but records hits"
    );
    r.path = "/b".into();
    assert_eq!(g.decide(&r).reason, "waf_block");
    r.path = "/off".into();
    assert!(g.decide(&r).allowed());
    let mut q = req("GET", "/b", "8.8.8.8");
    q.query = Some("file=../../etc/passwd".into());
    assert_eq!(g.decide(&q).action, Action::Block);
}

#[test]
fn guard_indicators_block_before_routes() {
    let g = guard_with(json!({"routes": [],
        "intel": {"indicators": [
            {"type": "ip", "value": "6.6.6.6"},
            {"type": "cidr", "value": "7.7.7.0/24"},
            {"type": "ip", "value": "5.5.5.5", "expires_at": 1}]}}));
    assert_eq!(
        g.decide(&req("GET", "/anything", "6.6.6.6")).reason,
        "indicator"
    );
    let t = g.decide(&req("GET", "/anything", "7.7.7.9"));
    assert_eq!(
        (t.action, t.status, t.rule.as_deref()),
        (Action::Block, 403, Some("indicator"))
    );
    assert!(
        g.decide(&req("GET", "/anything", "5.5.5.5")).allowed(),
        "expired indicator"
    );
}

#[test]
fn guard_assessor_hook_and_assess_event() {
    let g = guard_with(
        json!({"routes": [{"pattern": "/transfer", "rules": {"assess_event": "transfer"}}]}),
    );
    let d = g.decide(&req("POST", "/transfer", "8.8.8.8"));
    assert!(d.allowed());
    assert_eq!(
        d.assess_event.as_deref(),
        Some("transfer"),
        "caller runs assess when no assessor is set"
    );
    g.set_assessor(Box::new(|ev, r| {
        assert_eq!(ev, "transfer");
        Some(
            if r.ip.is_some_and(|i| i.to_string() == "1.1.1.1") {
                "deny"
            } else {
                "step_up"
            }
            .to_string(),
        )
    }));
    assert_eq!(
        g.decide(&req("POST", "/transfer", "1.1.1.1")).reason,
        "assess_deny"
    );
    assert_eq!(
        g.decide(&req("POST", "/transfer", "2.2.2.2")).action,
        Action::Challenge
    );
    g.set_assessor(Box::new(|_, _| None));
    assert!(
        g.decide(&req("POST", "/transfer", "2.2.2.2")).allowed(),
        "assessor failure fails open"
    );
}

#[test]
fn guard_event_queue_is_bounded_and_drains_in_batches() {
    let mut cfg = GuardConfig::new(&key());
    cfg.event_queue_cap = 3;
    let g = Guard::new(cfg);
    for i in 0..5 {
        g.record(&req("GET", &format!("/p{i}"), "8.8.8.8"), 404);
    }
    assert_eq!(g.queued_events(), 3);
    let first = g.drain_events(2);
    assert_eq!(first.len(), 2);
    assert_eq!(first[0]["path"], "/p2", "oldest events were dropped");
    assert_eq!(first[0]["status"], 404);
    assert_eq!(g.drain_events(10).len(), 1);
}

#[test]
fn user_agent_classification() {
    assert_eq!(
        classify_user_agent("Mozilla/5.0 (Windows NT 10.0) Chrome/120"),
        UaClass::Human
    );
    assert_eq!(classify_user_agent("ClaudeBot/1.0"), UaClass::AiAgent);
    assert_eq!(classify_user_agent("ChatGPT-User/1.0"), UaClass::AiAgent);
    assert_eq!(classify_user_agent("python-requests/2.31"), UaClass::Bot);
    assert_eq!(classify_user_agent("HeadlessChrome/120"), UaClass::Bot);
}

#[test]
fn waf_json_strings_walks_nested_bodies() {
    let s = linearjeph_lof::waf::json_strings(r#"{"a":"x","b":[{"c":"<script>"}]}"#).unwrap();
    assert!(s.contains(&"<script>".to_string()) && s.contains(&"c".to_string()));
    assert!(linearjeph_lof::waf::json_strings("not json").is_none());
}
