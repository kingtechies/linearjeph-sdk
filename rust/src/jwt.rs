//! JWT verify and sign with a strict algorithm allowlist.
//!
//! * HS256 always (feature `json`). RS256 (verify only), ES256 and EdDSA behind `jwt-rs256`, `jwt-es256` and
//!   `jwt-eddsa`.
//! * The caller must pass an allowlist; `none` (any case) is refused when building [`Options`].
//! * A key can only verify the algorithm family it belongs to (an RSA public key is never used as an HMAC
//!   secret), so alg/key confusion fails closed.
//! * `crit` headers, oversized tokens, non-canonical base64, float timestamps and missing `exp` are rejected.
//! * `kid` selects a key; without `kid` every key of the right family is tried (rotation).

use crate::crypto::hmac_sha256;
use crate::{b64url, ct_eq, unb64url};
use serde_json::{json, Map, Value};
use std::fmt;

/// Maximum accepted token length in bytes.
pub const MAX_TOKEN_LEN: usize = 8192;
/// Maximum accepted leeway in seconds.
pub const MAX_LEEWAY_S: u64 = 60;

/// Supported signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Hs256,
    Rs256,
    Es256,
    EdDsa,
}

impl Alg {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Alg::Hs256 => "HS256",
            Alg::Rs256 => "RS256",
            Alg::Es256 => "ES256",
            Alg::EdDsa => "EdDSA",
        }
    }

    fn parse(s: &str) -> Option<Alg> {
        match s {
            "HS256" => Some(Alg::Hs256),
            "RS256" => Some(Alg::Rs256),
            "ES256" => Some(Alg::Es256),
            "EdDSA" => Some(Alg::EdDsa),
            _ => None,
        }
    }

    fn compiled(self) -> bool {
        match self {
            Alg::Hs256 => true,
            Alg::Rs256 => cfg!(feature = "jwt-rs256"),
            Alg::Es256 => cfg!(feature = "jwt-es256"),
            Alg::EdDsa => cfg!(feature = "jwt-eddsa"),
        }
    }
}

/// Why a token or option set was refused. Messages carry no token content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtError {
    /// Bad options (empty allowlist, `none`, unknown or not-compiled algorithm, leeway over 60 s).
    Config(String),
    Malformed,
    TooLarge,
    /// `alg` is not in the allowlist, is `none`, or no key of that family exists.
    AlgorithmNotAllowed,
    /// Header carries `crit`.
    CritNotSupported,
    /// The token's `kid` matches none of the keys of its algorithm family.
    KeyNotFound,
    /// No key of the token's algorithm family was supplied (for example an HS256 token with only an RSA key).
    KeyMismatch,
    BadSignature,
    Expired,
    NotYetValid,
    BadIssuer,
    BadAudience,
    TooOld,
    MissingClaim(&'static str),
}

impl JwtError {
    /// Stable cross-language code (`docs/lof/vectors-v2.json`).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            JwtError::Config(_) => "jwt_config",
            JwtError::Malformed => "jwt_malformed",
            JwtError::TooLarge => "jwt_too_large",
            JwtError::AlgorithmNotAllowed => "jwt_alg_not_allowed",
            JwtError::CritNotSupported => "jwt_crit",
            JwtError::KeyNotFound => "jwt_unknown_kid",
            JwtError::KeyMismatch => "jwt_key_mismatch",
            JwtError::BadSignature => "jwt_bad_signature",
            JwtError::Expired => "jwt_expired",
            JwtError::NotYetValid => "jwt_not_yet_valid",
            JwtError::TooOld => "jwt_max_age",
            JwtError::BadIssuer | JwtError::BadAudience | JwtError::MissingClaim(_) => "jwt_claim",
        }
    }
}

impl fmt::Display for JwtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JwtError::Config(m) => write!(f, "jwt config: {m}"),
            JwtError::MissingClaim(c) => write!(f, "jwt missing claim {c}"),
            other => write!(f, "jwt rejected: {other:?}"),
        }
    }
}

impl std::error::Error for JwtError {}

enum Material {
    Hmac(Vec<u8>),
    #[cfg(feature = "jwt-rs256")]
    Rsa(Box<rsa::RsaPublicKey>),
    #[cfg(feature = "jwt-es256")]
    Ec(p256::ecdsa::VerifyingKey),
    #[cfg(feature = "jwt-eddsa")]
    Ed(ed25519_dalek::VerifyingKey),
}

/// A verification key with an optional `kid`.
pub struct Key {
    kid: Option<String>,
    material: Material,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("kid", &self.kid)
            .field("alg", &self.alg().name())
            .finish_non_exhaustive()
    }
}

impl Key {
    /// HMAC secret, at least 32 bytes.
    pub fn hmac(kid: Option<&str>, secret: &[u8]) -> Result<Key, JwtError> {
        if secret.len() < 32 {
            return Err(JwtError::Config(
                "hmac secret must be at least 32 bytes".into(),
            ));
        }
        Ok(Key {
            kid: kid.map(str::to_string),
            material: Material::Hmac(secret.to_vec()),
        })
    }

    #[cfg(feature = "jwt-rs256")]
    pub fn rsa(kid: Option<&str>, key: rsa::RsaPublicKey) -> Key {
        Key {
            kid: kid.map(str::to_string),
            material: Material::Rsa(Box::new(key)),
        }
    }

    #[cfg(feature = "jwt-es256")]
    pub fn p256(kid: Option<&str>, key: p256::ecdsa::VerifyingKey) -> Key {
        Key {
            kid: kid.map(str::to_string),
            material: Material::Ec(key),
        }
    }

    #[cfg(feature = "jwt-eddsa")]
    pub fn ed25519(kid: Option<&str>, key: ed25519_dalek::VerifyingKey) -> Key {
        Key {
            kid: kid.map(str::to_string),
            material: Material::Ed(key),
        }
    }

    /// The only algorithm this key may verify.
    #[must_use]
    pub fn alg(&self) -> Alg {
        match &self.material {
            Material::Hmac(_) => Alg::Hs256,
            #[cfg(feature = "jwt-rs256")]
            Material::Rsa(_) => Alg::Rs256,
            #[cfg(feature = "jwt-es256")]
            Material::Ec(_) => Alg::Es256,
            #[cfg(feature = "jwt-eddsa")]
            Material::Ed(_) => Alg::EdDsa,
        }
    }
}

/// Verification options.
#[derive(Debug, Clone)]
pub struct Options {
    algorithms: Vec<Alg>,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    /// Maximum token age in seconds since `iat` (requires `iat`).
    pub max_age: Option<u64>,
    leeway: u64,
    /// Require `exp` (default true).
    pub require_exp: bool,
    /// Override "now" (unix seconds), for tests.
    pub now: Option<i64>,
}

impl Options {
    /// `algorithms` is required: names such as `"HS256"`. `none` and unknown names are refused.
    pub fn new(algorithms: &[&str]) -> Result<Options, JwtError> {
        if algorithms.is_empty() {
            return Err(JwtError::Config("algorithm allowlist is required".into()));
        }
        let mut algs = Vec::new();
        for a in algorithms {
            let Some(alg) = Alg::parse(a) else {
                return Err(JwtError::Config(format!(
                    "algorithm {a:?} is not supported"
                )));
            };
            if !alg.compiled() {
                return Err(JwtError::Config(format!(
                    "algorithm {a} needs its cargo feature"
                )));
            }
            algs.push(alg);
        }
        Ok(Options {
            algorithms: algs,
            issuer: None,
            audience: None,
            max_age: None,
            leeway: 0,
            require_exp: true,
            now: None,
        })
    }

    /// Clock-skew allowance, at most 60 seconds.
    pub fn leeway(mut self, seconds: u64) -> Result<Options, JwtError> {
        if seconds > MAX_LEEWAY_S {
            return Err(JwtError::Config("leeway above 60 s is refused".into()));
        }
        self.leeway = seconds;
        Ok(self)
    }

    #[must_use]
    pub fn issuer(mut self, iss: &str) -> Self {
        self.issuer = Some(iss.to_string());
        self
    }

    #[must_use]
    pub fn audience(mut self, aud: &str) -> Self {
        self.audience = Some(aud.to_string());
        self
    }

    #[must_use]
    pub fn max_age(mut self, seconds: u64) -> Self {
        self.max_age = Some(seconds);
        self
    }
}

fn int_claim(c: &Map<String, Value>, name: &'static str) -> Result<Option<i64>, JwtError> {
    match c.get(name) {
        None => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or(JwtError::Malformed),
    }
}

/// Verify `token` and return its claims.
pub fn verify(token: &str, keys: &[Key], opts: &Options) -> Result<Value, JwtError> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(JwtError::TooLarge);
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::Malformed);
    };
    let header: Value = serde_json::from_slice(&unb64url(h).ok_or(JwtError::Malformed)?)
        .map_err(|_| JwtError::Malformed)?;
    let header = header.as_object().ok_or(JwtError::Malformed)?;
    if header.contains_key("crit") {
        return Err(JwtError::CritNotSupported);
    }
    let alg_name = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(JwtError::Malformed)?;
    let alg = Alg::parse(alg_name).ok_or(JwtError::AlgorithmNotAllowed)?;
    if !opts.algorithms.contains(&alg) {
        return Err(JwtError::AlgorithmNotAllowed);
    }
    let kid = match header.get("kid") {
        None => None,
        Some(Value::String(k)) => Some(k.as_str()),
        Some(_) => return Err(JwtError::Malformed),
    };
    let candidates: Vec<&Key> = keys
        .iter()
        .filter(|k| k.alg() == alg)
        .filter(|k| match kid {
            // a key without a `kid` accepts any token kid; a key with one must match it
            Some(want) => k.kid.is_none() || k.kid.as_deref() == Some(want),
            None => true,
        })
        .collect();
    if candidates.is_empty() {
        return Err(if keys.iter().any(|k| k.alg() == alg) {
            JwtError::KeyNotFound
        } else {
            JwtError::KeyMismatch
        });
    }
    let sig = unb64url(s).ok_or(JwtError::Malformed)?;
    let signing_input = format!("{h}.{p}");
    if !candidates
        .iter()
        .any(|k| verify_sig(k, signing_input.as_bytes(), &sig))
    {
        return Err(JwtError::BadSignature);
    }
    let claims: Value = serde_json::from_slice(&unb64url(p).ok_or(JwtError::Malformed)?)
        .map_err(|_| JwtError::Malformed)?;
    let c = claims.as_object().ok_or(JwtError::Malformed)?;
    check_claims(c, opts)?;
    Ok(claims)
}

fn check_claims(c: &Map<String, Value>, opts: &Options) -> Result<(), JwtError> {
    let now = opts.now.unwrap_or_else(crate::now_unix);
    let leeway = i64::try_from(opts.leeway).unwrap_or(0);
    match int_claim(c, "exp")? {
        Some(exp) => {
            if now.saturating_sub(leeway) >= exp {
                return Err(JwtError::Expired);
            }
        }
        None if opts.require_exp => return Err(JwtError::MissingClaim("exp")),
        None => {}
    }
    if let Some(nbf) = int_claim(c, "nbf")? {
        if now.saturating_add(leeway) < nbf {
            return Err(JwtError::NotYetValid);
        }
    }
    let iat = int_claim(c, "iat")?;
    if let Some(iat) = iat {
        if iat > now.saturating_add(leeway) {
            return Err(JwtError::NotYetValid);
        }
    }
    if let Some(max) = opts.max_age {
        let iat = iat.ok_or(JwtError::MissingClaim("iat"))?;
        let age = now.saturating_sub(iat);
        if age
            > i64::try_from(max)
                .unwrap_or(i64::MAX)
                .saturating_add(leeway)
        {
            return Err(JwtError::TooOld);
        }
    }
    if let Some(want) = &opts.issuer {
        if c.get("iss").and_then(Value::as_str) != Some(want.as_str()) {
            return Err(JwtError::BadIssuer);
        }
    }
    if let Some(want) = &opts.audience {
        let ok = match c.get("aud") {
            Some(Value::String(a)) => a == want,
            Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(want.as_str())),
            _ => false,
        };
        if !ok {
            return Err(JwtError::BadAudience);
        }
    }
    Ok(())
}

fn verify_sig(key: &Key, input: &[u8], sig: &[u8]) -> bool {
    match &key.material {
        Material::Hmac(secret) => ct_eq(&hmac_sha256(secret, input), sig),
        #[cfg(feature = "jwt-rs256")]
        Material::Rsa(pk) => {
            use rsa::signature::Verifier;
            let vk = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new((**pk).clone());
            rsa::pkcs1v15::Signature::try_from(sig)
                .map(|s| vk.verify(input, &s).is_ok())
                .unwrap_or(false)
        }
        #[cfg(feature = "jwt-es256")]
        Material::Ec(vk) => {
            use p256::ecdsa::signature::Verifier;
            p256::ecdsa::Signature::from_slice(sig)
                .map(|s| vk.verify(input, &s).is_ok())
                .unwrap_or(false)
        }
        #[cfg(feature = "jwt-eddsa")]
        Material::Ed(vk) => sig
            .try_into()
            .map(|b: &[u8; 64]| {
                vk.verify_strict(input, &ed25519_dalek::Signature::from_bytes(b))
                    .is_ok()
            })
            .unwrap_or(false),
    }
}

fn assemble(alg: Alg, kid: Option<&str>, claims: &Value) -> Result<String, JwtError> {
    if !claims.is_object() {
        return Err(JwtError::Config("claims must be a JSON object".into()));
    }
    let mut header = json!({"alg": alg.name(), "typ": "JWT"});
    if let Some(k) = kid {
        header["kid"] = Value::String(k.to_string());
    }
    let input = format!(
        "{}.{}",
        b64url(header.to_string().as_bytes()),
        b64url(claims.to_string().as_bytes())
    );
    Ok(input)
}

/// Sign claims with HS256. The secret must be at least 32 bytes.
pub fn sign_hs256(claims: &Value, secret: &[u8], kid: Option<&str>) -> Result<String, JwtError> {
    if secret.len() < 32 {
        return Err(JwtError::Config(
            "hmac secret must be at least 32 bytes".into(),
        ));
    }
    let input = assemble(Alg::Hs256, kid, claims)?;
    Ok(format!(
        "{input}.{}",
        b64url(&hmac_sha256(secret, input.as_bytes()))
    ))
}

/// Sign claims with ES256 (fixed-size r||s signature).
#[cfg(feature = "jwt-es256")]
pub fn sign_es256(
    claims: &Value,
    key: &p256::ecdsa::SigningKey,
    kid: Option<&str>,
) -> Result<String, JwtError> {
    use p256::ecdsa::signature::Signer;
    let input = assemble(Alg::Es256, kid, claims)?;
    let sig: p256::ecdsa::Signature = key.sign(input.as_bytes());
    Ok(format!("{input}.{}", b64url(&sig.to_bytes())))
}

/// Sign claims with EdDSA (Ed25519).
#[cfg(feature = "jwt-eddsa")]
pub fn sign_eddsa(
    claims: &Value,
    key: &ed25519_dalek::SigningKey,
    kid: Option<&str>,
) -> Result<String, JwtError> {
    use ed25519_dalek::Signer;
    let input = assemble(Alg::EdDsa, kid, claims)?;
    Ok(format!(
        "{input}.{}",
        b64url(&key.sign(input.as_bytes()).to_bytes())
    ))
}
