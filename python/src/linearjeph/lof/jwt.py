"""JWT verify and sign (contract J). HS256/HS384/HS512 use only the standard library; RS256, ES256 and EdDSA need the
optional ``cryptography`` package and raise ImportError with an install hint without it.

    from linearjeph.lof import jwt
    tok = jwt.sign({"sub": "u1"}, secret, alg="HS256", kid="k1", ttl=900, issuer="api", audience="app")
    claims = jwt.verify(tok, {"k1": secret}, algorithms=["HS256"], issuer="api", audience="app")

Defences: the algorithm allowlist is required and ``none`` is never accepted; the algorithm must match the key type
(an RSA public key is never used as an HMAC secret); ``crit`` is rejected; tokens over ``max_size`` bytes are rejected
before any parsing; ``kid`` selects the key from a mapping or a JWKS; ``exp`` is required unless ``require_exp=False``;
leeway is capped at 60 seconds. Every failure raises ``JwtError`` with a short ``code`` and no token content.
"""
import hashlib
import hmac
import json
import time

from ._util import CRYPTO_HINT, b64u, to_bytes, unb64u

__all__ = ["sign", "verify", "decode_header", "JwtError", "ALGORITHMS", "MAX_TOKEN_BYTES", "MAX_LEEWAY_S"]

HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
ALGORITHMS = ("HS256", "HS384", "HS512", "RS256", "ES256", "EdDSA")
MAX_TOKEN_BYTES = 8192
MAX_LEEWAY_S = 60
_MIN_HMAC_KEY = 16
_KIND_FOR_ALG = {"RS256": "RSA", "ES256": "EC", "EdDSA": "OKP"}


class JwtError(ValueError):
    """The token or key was refused. ``code`` is one of: malformed, too_large, alg_not_allowed, alg_key_mismatch, crit,
    unknown_kid, bad_signature, expired, not_yet_valid, too_old, bad_issuer, bad_audience, missing_claim, bad_key."""

    def __init__(self, code, message=None):
        ValueError.__init__(self, message or code)
        self.code = code

    @property
    def wire_code(self):
        """The cross-language code of vectors-v2 (``jwt_expired``, ``jwt_claim``, ...)."""
        return _WIRE.get(self.code, "jwt_" + self.code)


_WIRE = {"bad_issuer": "jwt_claim", "bad_audience": "jwt_claim", "missing_claim": "jwt_claim", "too_old": "jwt_max_age",
         "alg_key_mismatch": "jwt_key_mismatch"}


def _crypto():
    try:
        import cryptography  # noqa: F401
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
        return {"hashes": hashes, "serialization": serialization, "ec": ec, "ed25519": ed25519, "padding": padding,
                "rsa": rsa, "utils": utils}
    except ImportError:
        raise ImportError(CRYPTO_HINT)


# ------------------------------------------------------------------------------------------------ keys
def _jwk_int(v):
    return int.from_bytes(unb64u(v), "big")


def _is_pem(raw):
    return b"-----BEGIN" in raw[:64]


def _classify_key(key):
    """Return ``(kind, material)`` with kind in oct, RSA, EC, OKP. Raises JwtError('bad_key')."""
    if isinstance(key, dict):  # a JWK
        kty = key.get("kty")
        try:
            if kty == "oct":
                return "oct", unb64u(key["k"])
            c = _crypto()
            if kty == "RSA":
                return "RSA", c["rsa"].RSAPublicNumbers(_jwk_int(key["e"]), _jwk_int(key["n"])).public_key()
            if kty == "EC":
                if key.get("crv") != "P-256":
                    raise JwtError("bad_key", "only P-256 EC keys are supported")
                nums = c["ec"].EllipticCurvePublicNumbers(_jwk_int(key["x"]), _jwk_int(key["y"]), c["ec"].SECP256R1())
                return "EC", nums.public_key()
            if kty == "OKP":
                if key.get("crv") != "Ed25519":
                    raise JwtError("bad_key", "only Ed25519 OKP keys are supported")
                return "OKP", c["ed25519"].Ed25519PublicKey.from_public_bytes(unb64u(key["x"]))
        except (JwtError, ImportError):
            raise
        except Exception:
            raise JwtError("bad_key", "unreadable JWK")
        raise JwtError("bad_key", "unsupported JWK type")
    if isinstance(key, (str, bytes, bytearray)):
        raw = to_bytes(key)
        if _is_pem(raw):
            c = _crypto()
            try:
                if b"PRIVATE" in raw[:64]:
                    obj = c["serialization"].load_pem_private_key(raw, password=None)
                else:
                    obj = c["serialization"].load_pem_public_key(raw)
            except Exception:
                raise JwtError("bad_key", "unreadable PEM key")
            return _kind_of(obj, c)
        return "oct", raw
    if (type(key).__module__ or "").startswith("cryptography"):
        return _kind_of(key, _crypto())
    raise JwtError("bad_key", "unsupported key object")


def _kind_of(obj, c):
    if isinstance(obj, (c["rsa"].RSAPublicKey, c["rsa"].RSAPrivateKey)):
        return "RSA", obj
    if isinstance(obj, (c["ec"].EllipticCurvePublicKey, c["ec"].EllipticCurvePrivateKey)):
        if obj.curve.name != "secp256r1":
            raise JwtError("bad_key", "only P-256 EC keys are supported")
        return "EC", obj
    if isinstance(obj, (c["ed25519"].Ed25519PublicKey, c["ed25519"].Ed25519PrivateKey)):
        return "OKP", obj
    raise JwtError("bad_key", "unsupported key type")


def _hmac_candidate(entry):
    """An HMAC secret is a plain str/bytes or an ``oct`` JWK; a PEM or key object is the classic confusion attack."""
    if isinstance(entry, (str, bytes, bytearray)):
        return not _is_pem(to_bytes(entry))
    return isinstance(entry, dict) and entry.get("kty") == "oct"


def _resolve_key(keys, header, alg):
    """Pick the key by ``kid`` from a mapping / JWKS, or use the single key. Returns ``(kind, material)``."""
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise JwtError("malformed", "kid must be a string")
    if isinstance(keys, dict) and isinstance(keys.get("keys"), list):  # JWKS
        cands = [k for k in keys["keys"] if isinstance(k, dict)]
        if kid is not None:
            cands = [k for k in cands if k.get("kid") == kid]
        elif len(cands) != 1:
            raise JwtError("unknown_kid")
        if len(cands) != 1:
            raise JwtError("unknown_kid")
        entry = cands[0]
        if entry.get("alg") not in (None, alg) or entry.get("use") not in (None, "sig"):
            raise JwtError("alg_key_mismatch")
    elif isinstance(keys, dict) and "kty" not in keys:  # {kid: key}
        if kid is None:
            if len(keys) != 1:
                raise JwtError("unknown_kid")
            entry = next(iter(keys.values()))
        elif kid in keys:
            entry = keys[kid]
        else:
            raise JwtError("unknown_kid")
    else:
        entry = keys
    if entry is None or (isinstance(entry, (str, bytes)) and not entry):
        raise JwtError("bad_key")
    if alg in HMAC_ALGS and not _hmac_candidate(entry):
        raise JwtError("alg_key_mismatch")
    kind, material = _classify_key(entry)
    if kind != ("oct" if alg in HMAC_ALGS else _KIND_FOR_ALG.get(alg)):
        raise JwtError("alg_key_mismatch")
    if kind == "oct" and len(material) < _MIN_HMAC_KEY:
        raise JwtError("bad_key", "HMAC key shorter than %d bytes" % _MIN_HMAC_KEY)
    return kind, material


# ------------------------------------------------------------------------------------------------ sign
def _sign_bytes(alg, key, data):
    if alg in HMAC_ALGS:
        if not _hmac_candidate(key):
            raise JwtError("alg_key_mismatch")
        kind, secret = _classify_key(key)
        if len(secret) < _MIN_HMAC_KEY:
            raise JwtError("bad_key", "HMAC key shorter than %d bytes" % _MIN_HMAC_KEY)
        return hmac.new(secret, data, HMAC_ALGS[alg]).digest()
    c = _crypto()
    kind, material = _classify_key(key)
    if kind != _KIND_FOR_ALG.get(alg) or not hasattr(material, "sign"):
        raise JwtError("alg_key_mismatch", "a private key of the matching type is required to sign")
    if alg == "RS256":
        if material.key_size < 2048:
            raise JwtError("bad_key", "RSA keys under 2048 bits are refused")
        return material.sign(data, c["padding"].PKCS1v15(), c["hashes"].SHA256())
    if alg == "ES256":
        der = material.sign(data, c["ec"].ECDSA(c["hashes"].SHA256()))
        r, s = c["utils"].decode_dss_signature(der)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return material.sign(data)


def sign(claims, key, alg="HS256", kid=None, ttl=3600, issuer=None, audience=None, now=None, headers=None):
    """Sign ``claims`` (a dict) and return the compact token. ``iat`` is added; ``exp`` is added as ``iat + ttl`` when
    the claims have none (pass ``ttl=None`` for no expiry, which ``verify`` refuses by default). HS256/384/512 are
    stdlib; ES256, RS256 and EdDSA need ``cryptography`` and a private key."""
    if alg not in ALGORITHMS:
        raise JwtError("alg_not_allowed", "unsupported algorithm")
    if not isinstance(claims, dict):
        raise TypeError("claims must be a dict")
    t = int(time.time() if now is None else now)
    body = dict(claims)
    body.setdefault("iat", t)
    if issuer is not None:
        body.setdefault("iss", issuer)
    if audience is not None:
        body.setdefault("aud", audience)
    if ttl is not None and "exp" not in body:
        body["exp"] = t + int(ttl)
    head = {"alg": alg, "typ": "JWT"}
    if kid is not None:
        head["kid"] = str(kid)
    for k, v in (headers or {}).items():
        if k in ("alg", "crit", "b64"):
            raise ValueError("header %r cannot be set" % k)
        head[k] = v
    signing_input = (b64u(json.dumps(head, separators=(",", ":"), sort_keys=True).encode("utf-8")) + "." +
                     b64u(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")))
    return signing_input + "." + b64u(_sign_bytes(alg, key, signing_input.encode("ascii")))


# ------------------------------------------------------------------------------------------------ verify
def _parse(token, max_size):
    if isinstance(token, bytes):
        try:
            token = token.decode("ascii")
        except UnicodeDecodeError:
            raise JwtError("malformed")
    if not isinstance(token, str):
        raise JwtError("malformed")
    if len(token) > max_size:
        raise JwtError("too_large")
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        raise JwtError("malformed")
    try:
        header = json.loads(unb64u(parts[0]).decode("utf-8"))
        payload = json.loads(unb64u(parts[1]).decode("utf-8"))
        sig = unb64u(parts[2]) if parts[2] else b""
    except (ValueError, UnicodeDecodeError):
        raise JwtError("malformed")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JwtError("malformed")
    return header, payload, sig, (parts[0] + "." + parts[1]).encode("ascii")


def decode_header(token, max_size=MAX_TOKEN_BYTES):
    """The unverified header (to read ``kid``). Never trust anything in it before ``verify``."""
    return _parse(token, max_size)[0]


def _verify_sig(alg, material, sig, data):
    if alg in HMAC_ALGS:
        return hmac.compare_digest(hmac.new(material, data, HMAC_ALGS[alg]).digest(), sig)
    c = _crypto()
    pub = material.public_key() if hasattr(material, "public_key") else material
    try:
        if alg == "RS256":
            if pub.key_size < 2048:
                return False
            pub.verify(sig, data, c["padding"].PKCS1v15(), c["hashes"].SHA256())
        elif alg == "ES256":
            if len(sig) != 64:
                return False
            der = c["utils"].encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            pub.verify(der, data, c["ec"].ECDSA(c["hashes"].SHA256()))
        else:
            pub.verify(sig, data)
        return True
    except Exception:  # InvalidSignature and any malformed-signature error: one answer
        return False


def _num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def verify(token, keys, algorithms, issuer=None, audience=None, max_age=None, leeway=0, now=None,
           require_exp=True, max_size=MAX_TOKEN_BYTES, required_claims=()):
    """Verify ``token`` and return its claims, or raise ``JwtError``.

    ``keys``: one key (secret str/bytes, PEM, JWK dict, cryptography key), a ``{kid: key}`` mapping, or a JWKS
    ``{"keys": [...]}``. ``algorithms`` is the required allowlist, for example ``["HS256"]``. ``issuer`` and
    ``audience`` are checked when given (``audience`` may be a list: any match). ``max_age`` seconds bounds ``now - iat``.
    ``leeway`` (0..60 s) applies to exp, nbf and iat."""
    if isinstance(algorithms, str) or not algorithms:
        raise ValueError("algorithms must be a non-empty list, for example ['HS256']")
    for a in algorithms:
        if not isinstance(a, str) or a not in ALGORITHMS:
            raise ValueError("algorithm %r is not supported (allowed: %s)" % (a, ", ".join(ALGORITHMS)))
    if not _num(leeway) or leeway < 0 or leeway > MAX_LEEWAY_S:
        raise ValueError("leeway must be between 0 and %d seconds" % MAX_LEEWAY_S)
    header, payload, sig, signing_input = _parse(token, max_size)
    if "crit" in header or header.get("b64") is False:
        raise JwtError("crit", "critical header extensions are not supported")
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in algorithms:
        raise JwtError("alg_not_allowed")
    kind, material = _resolve_key(keys, header, alg)
    if not sig or not _verify_sig(alg, material, sig, signing_input):
        raise JwtError("bad_signature")
    t = time.time() if now is None else now
    exp = payload.get("exp")
    if exp is None:
        if require_exp:
            raise JwtError("missing_claim", "exp is required")
    elif not _num(exp):
        raise JwtError("malformed", "exp must be a number")
    elif t >= exp + leeway:
        raise JwtError("expired")
    nbf = payload.get("nbf")
    if nbf is not None:
        if not _num(nbf):
            raise JwtError("malformed", "nbf must be a number")
        if t + leeway < nbf:
            raise JwtError("not_yet_valid")
    iat = payload.get("iat")
    if iat is not None:
        if not _num(iat):
            raise JwtError("malformed", "iat must be a number")
        if iat - leeway > t:
            raise JwtError("not_yet_valid", "iat is in the future")
    if max_age is not None:
        if iat is None:
            raise JwtError("missing_claim", "iat is required with max_age")
        if t - iat > max_age + leeway:
            raise JwtError("too_old")
    if issuer is not None and payload.get("iss") != issuer:
        raise JwtError("bad_issuer")
    if audience is not None:
        aud = payload.get("aud")
        have = aud if isinstance(aud, list) else [aud]
        want = audience if isinstance(audience, (list, tuple)) else [audience]
        if not any(isinstance(a, str) and a in want for a in have):
            raise JwtError("bad_audience")
    for name in required_claims:
        if name not in payload:
            raise JwtError("missing_claim", "%s is required" % name)
    return payload
