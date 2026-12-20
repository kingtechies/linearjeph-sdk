//! Cross-language vectors (copy of docs/lof/vectors.json) plus edge cases.

use linearjeph_lof::{crypto, lof, money, nuban, LofError};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors.json")).expect("vectors.json parses")
}

fn s(v: &Value) -> &str {
    v.as_str().expect("string")
}

fn arr(v: &Value) -> &Vec<Value> {
    v.as_array().expect("array")
}

fn i(v: &Value) -> i64 {
    v.as_i64().expect("integer")
}

#[test]
fn vectors_version() {
    assert_eq!(s(&vectors()["version"]), "lof-vectors/1");
}

#[test]
fn tokenize_vectors() {
    for c in arr(&vectors()["tokenize"]) {
        let (k, v) = (s(&c["kind"]), s(&c["value"]));
        assert_eq!(lof::normalize(k, v).unwrap(), s(&c["normalized"]), "{k} {v}");
        assert_eq!(lof::tokenize(k, v).unwrap(), s(&c["token"]), "{k} {v}");
    }
}

#[test]
fn tokenize_invalid_vectors() {
    for c in arr(&vectors()["tokenize_invalid"]) {
        let (k, v) = (s(&c["kind"]), s(&c["value"]));
        assert!(lof::tokenize(k, v).is_err(), "{k} {v:?} should be invalid");
    }
}

#[test]
fn mask_vectors() {
    for c in arr(&vectors()["mask"]) {
        assert_eq!(lof::mask(s(&c["kind"]), s(&c["value"])).unwrap(), s(&c["masked"]));
    }
}

#[test]
fn money_vectors() {
    let v = vectors();
    for c in arr(&v["money_parse"]) {
        assert_eq!(money::parse(s(&c["input"])).unwrap(), i(&c["kobo"]), "{}", c["input"]);
    }
    for c in arr(&v["money_parse_invalid"]) {
        assert!(money::parse(s(c)).is_err(), "{c} should be invalid");
    }
    for c in arr(&v["money_format"]) {
        assert_eq!(money::format(i(&c["kobo"])), s(&c["text"]));
    }
    for c in arr(&v["allocate"]) {
        let ratios: Vec<i64> = arr(&c["ratios"]).iter().map(i).collect();
        let want: Vec<i64> = arr(&c["parts"]).iter().map(i).collect();
        assert_eq!(money::allocate(i(&c["total"]), &ratios).unwrap(), want);
    }
    for c in arr(&v["fee_bps"]) {
        assert_eq!(
            money::fee_bps(i(&c["amount_kobo"]), i(&c["bps"])).unwrap(),
            i(&c["fee_kobo"])
        );
    }
}

#[test]
fn nuban_vectors() {
    for c in arr(&vectors()["nuban"]) {
        let got = nuban::valid(s(&c["bank_code"]), s(&c["account"]));
        assert_eq!(got, c["valid"].as_bool().unwrap(), "{} {}", c["bank_code"], c["account"]);
    }
}

#[test]
fn webhook_vectors() {
    let v = vectors();
    let w = &v["webhook"];
    let (secret, body, header) = (s(&w["secret"]), s(&w["body"]), s(&w["header"]));
    let (now, tol) = (i(&w["now"]), i(&w["tolerance_s"]));
    assert!(crypto::verify_webhook(secret, body, header, now, tol));
    assert!(!crypto::verify_webhook(secret, s(&w["tampered_body"]), header, now, tol));
    assert!(!crypto::verify_webhook(secret, body, header, i(&w["expired_now"]), tol));
    assert!(!crypto::verify_webhook("other", body, header, now, tol));
    assert!(!crypto::verify_webhook(secret, body, header, i(&w["timestamp"]) - 301, tol));
    assert!(!crypto::verify_webhook(secret, body, "nonsense", now, tol));
    assert!(!crypto::verify_webhook(secret, body, "t=1766232000,v1=ab", now, tol));
    assert!(!crypto::verify_webhook(secret, body, "t=1766232000,v1=zz", now, tol));
    assert_eq!(crypto::sign_webhook(secret, body, i(&w["timestamp"])), header);
}

#[test]
fn ip_canonical_forms() {
    let n = |v: &str| lof::normalize("ip", v);
    assert_eq!(n("2001:0db8:0000:0000:0000:0000:0000:0001").unwrap(), "2001:db8::1");
    assert_eq!(n("::1").unwrap(), "::1");
    assert_eq!(n("0:0:0:0:0:0:0:0").unwrap(), "::");
    assert_eq!(n("1:0:2:3:4:5:6:7").unwrap(), "1:0:2:3:4:5:6:7");
    assert_eq!(n("1:0:0:2:0:0:3:0").unwrap(), "1::2:0:0:3:0");
    assert_eq!(n("::ffff:1.2.3.4").unwrap(), "::ffff:102:304");
    for bad in ["01.2.3.4", "1::2::3", ":::", "1:2:3:4:5:6:7:8:9", "fe80::1%eth0", ""] {
        assert!(n(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn identifier_edges() {
    let n = lof::normalize;
    assert_eq!(n("email", "A.B+x@Gmail.com").unwrap(), "ab@gmail.com");
    assert_eq!(n("email", "a.b+t@example.ng").unwrap(), "a.b@example.ng");
    for bad in ["a@b@c.com", "+x@c.com", "a@localhost", "@c.com"] {
        assert!(n("email", bad).is_err(), "{bad}");
    }
    assert_eq!(n("phone", "9031234567").unwrap(), "2349031234567");
    assert!(n("phone", "6031234567").is_err());
    assert_eq!(n("account", "058-0123456789").unwrap(), "000058:0123456789");
    assert!(n("account", "058:012:3456789").is_err());
    assert!(n("device", &"x".repeat(257)).is_err());
    assert_eq!(n("device", &"x".repeat(256)).unwrap().len(), 256);
    assert!(lof::tokenize("dob", "1990").is_err());
    assert_eq!(lof::mask("email", "\u{e9}a@example.ng").unwrap(), "\u{e9}***@example.ng");
    assert!(lof::mask("ip", "1.2.3.4").is_err());
}

#[test]
fn money_edges() {
    assert_eq!(money::add(i64::MAX, 1), Err(LofError::Overflow));
    assert_eq!(money::sub(i64::MIN, 1), Err(LofError::Overflow));
    assert_eq!(money::mul(i64::MAX, 2), Err(LofError::Overflow));
    assert_eq!(money::fee_bps(i64::MAX, 10_000), Err(LofError::Overflow));
    assert_eq!(money::add(2, 3), Ok(5));
    assert_eq!(money::format(i64::MIN), "-92233720368547758.08");
    assert_eq!(money::parse("-0"), Ok(0));
    assert_eq!(money::parse("-0.05"), Ok(-5));
    for bad in ["12345678901234567", "+1", "\u{661}", "-", ".5", "-.5"] {
        assert!(money::parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(money::allocate(10, &[1, 0, 1]).unwrap(), vec![5, 0, 5]);
    let big = money::allocate(i64::MAX, &[1, 1, 1]).unwrap();
    assert_eq!(big.iter().map(|x| i128::from(*x)).sum::<i128>(), i128::from(i64::MAX));
    assert!(money::allocate(5, &[0, 0]).is_err());
    assert!(money::allocate(-5, &[1]).is_err());
    assert!(money::allocate(5, &[]).is_err());
}

#[test]
fn nuban_edges() {
    assert_eq!(nuban::check_digit("058", "012345678"), Ok(5));
    assert!(nuban::check_digit("058", "12").is_err());
    assert!(!nuban::valid("058", "01234567a5"));
    assert!(!nuban::valid("058", "012345678"));
}

#[test]
fn pin_hashing() {
    let h = crypto::hash_pin("123456").unwrap();
    let p: Vec<&str> = h.split('$').collect();
    assert_eq!(&p[..4], &["scrypt", "32768", "8", "1"]);
    assert_eq!(p.len(), 6);
    assert!(crypto::verify_pin("123456", &h));
    assert!(!crypto::verify_pin("123457", &h));
    assert_ne!(h, crypto::hash_pin("123456").unwrap());
    assert!(!crypto::verify_pin("123456", "pbkdf2-sha256$600000$AAAA$BBBB"));
    assert!(!crypto::verify_pin("123456", "scrypt$32767$8$1$AAAA$BBBB"));
    // a hostile row asking for 2^30 memory is refused before any work is done
    assert!(!crypto::verify_pin("123456", "scrypt$1073741824$8$1$AAAA$BBBB"));
    assert!(!crypto::verify_pin("123456", "scrypt$x$8$1$AAAA$BBBB"));
    assert!(crypto::hash_pin("").is_err());
}

#[test]
fn pin_known_answer() {
    // RFC 7914 section 12 vector 3: scrypt("pleaseletmein", "SodiumChloride", N=16384, r=8, p=1, dkLen=64).
    use base64::{engine::general_purpose::STANDARD, Engine};
    let want = "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2\
                d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887";
    let bytes: Vec<u8> = (0..want.len() / 2)
        .map(|k| u8::from_str_radix(&want[k * 2..k * 2 + 2], 16).unwrap())
        .collect();
    let stored = format!(
        "scrypt$16384$8$1${}${}",
        STANDARD.encode("SodiumChloride"),
        STANDARD.encode(bytes)
    );
    assert!(crypto::verify_pin("pleaseletmein", &stored));
    assert!(!crypto::verify_pin("pleaseletmeout", &stored));
    // unpadded base64 is accepted too
    let trimmed: Vec<String> = stored.split('$').map(|x| x.trim_end_matches('=').to_string()).collect();
    assert!(crypto::verify_pin("pleaseletmein", &trimmed.join("$")));
}

#[test]
fn seal_and_open() {
    let key = [7u8; 32];
    let aad = b"user:42";
    let sealed = crypto::seal(&key, b"secret kobo", aad).unwrap();
    assert!(sealed.starts_with("lofe1.") && sealed.split('.').count() == 3);
    assert_eq!(crypto::open(&key, &sealed, aad).unwrap(), b"secret kobo");
    assert_ne!(sealed, crypto::seal(&key, b"secret kobo", aad).unwrap());
    assert_eq!(crypto::open(&key, &sealed, b"user:43"), Err(LofError::Decrypt));
    let mut other = key;
    other[0] ^= 1;
    assert_eq!(crypto::open(&other, &sealed, aad), Err(LofError::Decrypt));
    // flip a ciphertext bit
    let mut parts: Vec<String> = sealed.split('.').map(str::to_string).collect();
    let last = parts[2].pop().unwrap();
    parts[2].push(if last == 'A' { 'B' } else { 'A' });
    assert!(crypto::open(&key, &parts.join("."), aad).is_err());
    assert_eq!(crypto::open(&key, "nope", aad), Err(LofError::Decrypt));
    assert!(crypto::seal(&[0u8; 16], b"x", b"").is_err());
    let empty = crypto::seal(&key, b"", b"").unwrap();
    assert!(crypto::open(&key, &empty, b"").unwrap().is_empty());
}
