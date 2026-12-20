#![cfg(any(feature = "jwt-rs256", feature = "jwt-es256", feature = "jwt-eddsa"))]
//! Optional JWT algorithms and alg/key confusion.

use linearjeph_lof::jwt::{self, JwtError, Key, Options};
use serde_json::json;

const NOW: i64 = 1_766_200_000;
const HS: &[u8] = b"0123456789abcdef0123456789abcdef";

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn opts(algs: &[&str]) -> Options {
    let mut o = Options::new(algs).unwrap();
    o.now = Some(NOW);
    o
}

fn claims() -> serde_json::Value {
    json!({"sub": "u1", "exp": NOW + 600})
}

#[cfg(feature = "jwt-es256")]
mod es256 {
    use super::*;
    use p256::ecdsa::{SigningKey, VerifyingKey};

    fn keypair() -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let vk = *sk.verifying_key();
        (sk, vk)
    }

    #[test]
    fn es256_sign_and_verify() {
        let (sk, vk) = keypair();
        let t = jwt::sign_es256(&claims(), &sk, Some("e1")).unwrap();
        let keys = [Key::p256(Some("e1"), vk)];
        assert_eq!(
            jwt::verify(&t, &keys, &opts(&["ES256"])).unwrap()["sub"],
            "u1"
        );
        let (sk2, _) = (SigningKey::from_slice(&[8u8; 32]).unwrap(), 0);
        let forged = jwt::sign_es256(&claims(), &sk2, Some("e1")).unwrap();
        assert_eq!(
            jwt::verify(&forged, &keys, &opts(&["ES256"])),
            Err(JwtError::BadSignature)
        );
    }

    #[test]
    fn es256_rejects_wrong_signature_shape_and_disallowed_alg() {
        let (sk, vk) = keypair();
        let t = jwt::sign_es256(&claims(), &sk, None).unwrap();
        let keys = [Key::p256(None, vk)];
        let (head, _) = t.rsplit_once('.').unwrap();
        let short = format!("{head}.{}", b64(&[1u8; 10]));
        assert_eq!(
            jwt::verify(&short, &keys, &opts(&["ES256"])),
            Err(JwtError::BadSignature)
        );
        assert_eq!(
            jwt::verify(&t, &keys, &opts(&["HS256"])),
            Err(JwtError::AlgorithmNotAllowed)
        );
    }

    #[test]
    fn hmac_token_cannot_be_verified_with_an_ec_key() {
        // confused deputy: attacker signs HS256 using whatever bytes they know; an EC key never acts as an HMAC secret
        let (_, vk) = keypair();
        let t = jwt::sign_hs256(&claims(), HS, None).unwrap();
        let keys = [Key::p256(None, vk)];
        assert_eq!(
            jwt::verify(&t, &keys, &opts(&["HS256", "ES256"])),
            Err(JwtError::KeyMismatch)
        );
    }
}

#[cfg(feature = "jwt-eddsa")]
mod eddsa {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn eddsa_sign_and_verify_and_tamper() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let t = jwt::sign_eddsa(&claims(), &sk, Some("ed")).unwrap();
        let keys = [Key::ed25519(Some("ed"), sk.verifying_key())];
        assert!(jwt::verify(&t, &keys, &opts(&["EdDSA"])).is_ok());
        let tampered = t.replacen("eyJ", "eyK", 1);
        assert!(jwt::verify(&tampered, &keys, &opts(&["EdDSA"])).is_err());
        let other = [Key::ed25519(
            None,
            SigningKey::from_bytes(&[1u8; 32]).verifying_key(),
        )];
        assert_eq!(
            jwt::verify(&t, &other, &opts(&["EdDSA"])),
            Err(JwtError::BadSignature)
        );
        let other_nokid = jwt::sign_eddsa(&claims(), &sk, None).unwrap();
        assert_eq!(
            jwt::verify(&other_nokid, &other, &opts(&["EdDSA"])),
            Err(JwtError::BadSignature)
        );
    }
}

#[cfg(feature = "jwt-rs256")]
mod rs256 {
    use super::*;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use rsa::{RsaPrivateKey, RsaPublicKey};

    fn rsa_token(sk: &RsaPrivateKey, payload: &serde_json::Value, alg: &str) -> String {
        let input = format!(
            "{}.{}",
            b64(json!({"alg": alg, "typ": "JWT"}).to_string().as_bytes()),
            b64(payload.to_string().as_bytes())
        );
        let signer = SigningKey::<sha2::Sha256>::new(sk.clone());
        let sig = signer.sign(input.as_bytes());
        format!("{input}.{}", b64(&sig.to_bytes()))
    }

    #[test]
    fn rs256_verify_and_confusion() {
        let sk = RsaPrivateKey::new(&mut aes_gcm::aead::OsRng, 2048).unwrap();
        let pk = RsaPublicKey::from(&sk);
        let t = rsa_token(&sk, &claims(), "RS256");
        let keys = [Key::rsa(Some("r1"), pk.clone())];
        assert!(jwt::verify(&t, &keys, &opts(&["RS256"])).is_ok());

        // wrong key
        let other = RsaPrivateKey::new(&mut aes_gcm::aead::OsRng, 2048).unwrap();
        let bad = rsa_token(&other, &claims(), "RS256");
        assert_eq!(
            jwt::verify(&bad, &keys, &opts(&["RS256"])),
            Err(JwtError::BadSignature)
        );

        // classic confusion: HS256 token whose "secret" is public key material; the RSA key is not an HMAC key
        let fake_secret = b"-----BEGIN PUBLIC KEY-----padpadpadpadpadpadpadpad";
        let confused = jwt::sign_hs256(&claims(), fake_secret, None).unwrap();
        assert_eq!(
            jwt::verify(&confused, &keys, &opts(&["RS256", "HS256"])),
            Err(JwtError::KeyMismatch)
        );
        // RS256 not in allowlist
        assert_eq!(
            jwt::verify(&t, &keys, &opts(&["HS256"])),
            Err(JwtError::AlgorithmNotAllowed)
        );
    }
}
