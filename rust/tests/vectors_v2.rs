//! Cross-language vectors: `docs/lof/vectors-v2.json` (canonical JSON, JWT, session, CSRF, request signing,
//! bundle signature, audit chain, glob) and `docs/lof/vectors-v2-firewall.json` (bundle signature, glob,
//! request -> decision). Loaded from the monorepo; a package-local copy under `tests/` is the fallback once
//! the crate is published on its own. Every case must pass, a missing file fails the test.
#![cfg(feature = "json")]

use linearjeph_lof::bundle::{self, glob_match, Bundle};
use linearjeph_lof::canon::canonical;
use linearjeph_lof::firewall::{evaluate, EvalRequest};
use linearjeph_lof::jwt::{self, Key, Options};
use linearjeph_lof::{audit, csrf, replay, session};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn load(name: &str) -> Value {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let candidates: [PathBuf; 2] = [
        root.join("../../docs/lof").join(name),
        root.join("tests").join(name),
    ];
    for p in &candidates {
        if let Ok(text) = std::fs::read_to_string(p) {
            return serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
    panic!("{name} not found in docs/lof or tests/");
}

fn s(v: &Value) -> &str {
    v.as_str()
        .unwrap_or_else(|| panic!("expected string, got {v}"))
}

// ------------------------------------------------------------------------------------------- v2

#[test]
fn v2_canonical_json() {
    let v = load("vectors-v2.json");
    for c in v["canonical_json"].as_array().unwrap() {
        assert_eq!(canonical(&c["input"], false).unwrap(), s(&c["canonical"]));
    }
    for c in v["canonical_json_invalid"].as_array().unwrap() {
        let input: Value = serde_json::from_str(s(&c["input_json"])).unwrap();
        assert!(canonical(&input, false).is_err(), "{}", c["note"]);
    }
}

#[cfg(feature = "jwt-rs256")]
fn pem_der(pem: &str) -> Vec<u8> {
    use base64::Engine;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap()
}

fn jwt_keys(key: &Value, _alg: &str) -> Vec<Key> {
    match s(&key["type"]) {
        "hmac" => vec![Key::hmac(None, s(&key["value"]).as_bytes()).unwrap()],
        "hmac_map" => key["keys"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(kid, sec)| Key::hmac(Some(kid), s(sec).as_bytes()).unwrap())
            .collect(),
        "public_pem" => pem_keys(s(&key["pem"])),
        other => panic!("key type {other}"),
    }
}

/// A public key PEM becomes one key of whichever family it belongs to (SPKI algorithm identifier).
fn pem_keys(pem: &str) -> Vec<Key> {
    #[cfg(any(feature = "jwt-rs256", feature = "jwt-es256", feature = "jwt-eddsa"))]
    {
        use base64::Engine;
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap();
        let has = |oid: &[u8]| der.windows(oid.len()).any(|w| w == oid);
        #[cfg(feature = "jwt-eddsa")]
        if has(&[0x2b, 0x65, 0x70]) {
            let raw: [u8; 32] = der[der.len() - 32..].try_into().unwrap();
            return vec![Key::ed25519(
                None,
                ed25519_dalek::VerifyingKey::from_bytes(&raw).unwrap(),
            )];
        }
        #[cfg(feature = "jwt-es256")]
        if has(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]) {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&der[der.len() - 65..]).unwrap();
            return vec![Key::p256(None, vk)];
        }
        #[cfg(feature = "jwt-rs256")]
        if has(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]) {
            use rsa::pkcs8::DecodePublicKey;
            let pk = rsa::RsaPublicKey::from_public_key_der(&pem_der(pem)).unwrap();
            return vec![Key::rsa(None, pk)];
        }
    }
    let _ = pem;
    Vec::new()
}

#[test]
fn v2_jwt() {
    let v = load("vectors-v2.json");
    let (mut ran, mut skipped) = (0, 0);
    for c in v["jwt"]["cases"].as_array().unwrap() {
        let name = s(&c["name"]);
        let o = &c["options"];
        let algs: Vec<&str> = o["algorithms"].as_array().unwrap().iter().map(s).collect();
        let Ok(mut opts) = Options::new(&algs) else {
            skipped += 1; // algorithm not compiled in (enable jwt-rs256, jwt-es256, jwt-eddsa)
            eprintln!("skip (feature off): {name}");
            continue;
        };
        if let Some(i) = o.get("issuer").and_then(Value::as_str) {
            opts = opts.issuer(i);
        }
        if let Some(a) = o.get("audience").and_then(Value::as_str) {
            opts = opts.audience(a);
        }
        if let Some(m) = o.get("max_age").and_then(Value::as_u64) {
            opts = opts.max_age(m);
        }
        if let Some(l) = o.get("leeway").and_then(Value::as_u64) {
            opts = opts.leeway(l).unwrap();
        }
        opts.now = o["now"].as_i64();
        let keys = jwt_keys(&c["key"], "");
        let got = jwt::verify(s(&c["token"]), &keys, &opts);
        let e = &c["expect"];
        if e["ok"].as_bool().unwrap() {
            assert_eq!(got.as_ref().ok(), Some(&e["payload"]), "{name}: {got:?}");
        } else {
            assert_eq!(
                got.as_ref().err().map(jwt::JwtError::code),
                Some(s(&e["code"])),
                "{name}: {got:?}"
            );
        }
        ran += 1;
    }
    eprintln!("jwt: {ran} ran, {skipped} skipped");
    assert!(ran >= 12, "too few JWT cases ran");
    assert_eq!(ran + skipped, v["jwt"]["cases"].as_array().unwrap().len());
}

#[test]
fn v2_session() {
    let v = load("vectors-v2.json");
    let secret = s(&v["session"]["secret"]).as_bytes();
    for c in v["session"]["cases"].as_array().unwrap() {
        if let (Some(now), Some(ttl)) = (c.get("now"), c.get("ttl")) {
            let t = session::sign(
                s(&c["value"]),
                secret,
                ttl.as_i64().unwrap(),
                now.as_i64().unwrap(),
            )
            .unwrap();
            assert_eq!(t, s(&c["token"]), "sign");
        }
        let got = session::verify_full(s(&c["token"]), secret, c["verify_at"].as_i64().unwrap());
        let e = &c["expect"];
        if e["ok"].as_bool().unwrap() {
            let g = got.expect("session should verify");
            assert_eq!(g.value, s(&e["value"]));
            assert_eq!(Some(g.iat), e["iat"].as_i64());
            assert_eq!(Some(g.exp), e["exp"].as_i64());
        } else {
            assert!(got.is_none(), "session must be refused: {c}");
        }
    }
}

#[test]
fn v2_csrf() {
    let v = load("vectors-v2.json");
    let secret = s(&v["csrf"]["secret"]).as_bytes();
    for c in v["csrf"]["cases"].as_array().unwrap() {
        let issued = csrf::issue_with_nonce(s(&c["session_id"]), secret, s(&c["nonce"])).unwrap();
        assert_eq!(issued, s(&c["token"]), "issue");
        let t = s(&c["token"]);
        assert_eq!(
            csrf::verify(s(&c["verify_session_id"]), secret, t, t),
            c["valid"].as_bool().unwrap()
        );
    }
}

#[test]
fn v2_request_signing() {
    let v = load("vectors-v2.json");
    let secret = s(&v["request_signing"]["secret"]).as_bytes();
    for c in v["request_signing"]["cases"].as_array().unwrap() {
        let (m, p, body) = (s(&c["method"]), s(&c["path"]), s(&c["body"]).as_bytes());
        let ok = replay::verify_request(
            secret,
            m,
            p,
            body,
            s(&c["header"]),
            c["verify_at"].as_i64().unwrap(),
            300,
        );
        assert_eq!(ok, c["valid"].as_bool().unwrap(), "{c}");
        if c["valid"].as_bool().unwrap() {
            let made = replay::sign_request(secret, m, p, body, c["t"].as_i64().unwrap()).unwrap();
            assert_eq!(made, s(&c["header"]));
        }
    }
}

#[test]
fn v2_bundle_signature() {
    let v = load("vectors-v2.json");
    let b = &v["bundle"];
    assert_eq!(
        bundle::canonical_bundle(&b["bundle"]).unwrap(),
        s(&b["canonical"])
    );
    assert!(bundle::verify_bundle(&b["bundle"], s(&b["key"])));
    assert_eq!(
        bundle::sign_bundle(&b["bundle"], s(&b["key"])).unwrap(),
        s(&b["bundle"]["signature"])
    );
    let mut t = b["bundle"].clone();
    t["version"] = Value::from(43);
    assert_eq!(
        bundle::verify_bundle(&t, s(&b["key"])),
        b["tampered_valid"].as_bool().unwrap()
    );
    assert!(Bundle::from_signed(&b["bundle"], s(&b["key"])).is_ok());
}

#[test]
fn v2_audit_chain() {
    let v = load("vectors-v2.json");
    let a = &v["audit_chain"];
    assert_eq!(audit::GENESIS, s(&a["genesis"]));
    let events = a["events"].as_array().unwrap();
    let r = audit::verify_chain(events);
    assert!(r.ok);
    assert_eq!(r.head_hash.as_deref(), Some(s(&a["head_hash"])));
    let r = audit::verify_chain(a["tampered_events"].as_array().unwrap());
    assert!(!r.ok);
    assert_eq!(r.first_bad_seq, a["tampered_first_bad_seq"].as_i64());
    let r = audit::verify_chain(a["gap_events"].as_array().unwrap());
    assert!(!r.ok);
    assert_eq!(r.first_bad_seq, a["gap_first_bad_seq"].as_i64());
}

#[test]
fn v2_glob() {
    let v = load("vectors-v2.json");
    for c in v["glob"].as_array().unwrap() {
        assert_eq!(
            glob_match(s(&c["pattern"]), s(&c["path"])),
            c["match"].as_bool().unwrap(),
            "{c}"
        );
    }
}

// ------------------------------------------------------------------------------------------- firewall

#[test]
fn firewall_signatures() {
    let v = load("vectors-v2-firewall.json");
    for c in v["signature_cases"].as_array().unwrap() {
        let name = s(&c["name"]);
        assert_eq!(
            bundle::canonical_bundle(&c["bundle"]).unwrap(),
            s(&c["canonical"]),
            "{name}: canonical"
        );
        assert_eq!(
            bundle::verify_bundle(&c["bundle"], s(&c["key"])),
            c["valid"].as_bool().unwrap(),
            "{name}"
        );
    }
    for (name, b) in v["bundles"].as_object().unwrap() {
        assert!(
            bundle::verify_bundle(b, s(&v["bundle_key"])),
            "bundle {name}"
        );
    }
}

#[test]
fn firewall_glob() {
    let v = load("vectors-v2-firewall.json");
    for c in v["glob_cases"].as_array().unwrap() {
        assert_eq!(
            glob_match(s(&c["pattern"]), s(&c["path"])),
            c["match"].as_bool().unwrap(),
            "{c}"
        );
    }
}

#[test]
fn firewall_cases() {
    let v = load("vectors-v2-firewall.json");
    let key = s(&v["bundle_key"]);
    let bundles: std::collections::BTreeMap<String, Bundle> = v["bundles"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, b)| (k.clone(), Bundle::from_signed(b, key).unwrap()))
        .collect();
    let cases = v["cases"].as_array().unwrap();
    let mut failed = Vec::new();
    for c in cases {
        let b = &bundles[s(&c["bundle"])];
        let got = evaluate(b, &EvalRequest::from_json(&c["request"]));
        let e = &c["expect"];
        let want = (
            s(&e["decision"]).to_string(),
            e["rule"].as_str().map(str::to_string),
            s(&e["reason"]).to_string(),
        );
        let have = (got.decision.as_str().to_string(), got.rule, got.reason);
        if want != have {
            failed.push(format!("{}: want {want:?} got {have:?}", s(&c["name"])));
        }
    }
    eprintln!(
        "firewall cases: {}/{} pass",
        cases.len() - failed.len(),
        cases.len()
    );
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
