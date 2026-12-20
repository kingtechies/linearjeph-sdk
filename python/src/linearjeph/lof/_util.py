"""Small shared helpers for the LOF v2 modules (standard library only)."""
import base64
import hmac
import json
import os

CRYPTO_HINT = ("this algorithm needs the optional 'cryptography' package: pip install cryptography "
               "(HS256 and every other LOF helper use only the standard library)")

_B64U = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64u(text):
    if isinstance(text, bytes):
        text = text.decode("ascii")
    if not isinstance(text, str) or not text or any(c not in _B64U for c in text):
        raise ValueError("bad base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def to_bytes(v):
    if isinstance(v, str):
        return v.encode("utf-8")
    if isinstance(v, (bytes, bytearray, memoryview)):
        return bytes(v)
    raise TypeError("expected str or bytes, got %s" % type(v).__name__)


def eq(a, b):
    """Constant time equality for str or bytes."""
    return hmac.compare_digest(to_bytes(a), to_bytes(b))


def rand_token(n=16):
    return b64u(os.urandom(n))


def canonical(obj):
    """Canonical JSON used by the policy bundle (contract R) and the audit chain (contract D): keys sorted recursively,
    separators ``,`` and ``:`` with no spaces, UTF-8, no escaping of non-ASCII. Floats are refused (cross-language
    stability): money is integer kobo and every number in a bundle is an integer."""
    _check(obj, 0)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _check(obj, depth):
    if depth > 64:
        raise ValueError("document nested too deeply")
    if isinstance(obj, float):
        raise ValueError("floats are not allowed in canonical documents (use integers)")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ValueError("object keys must be strings")
            _check(v, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check(v, depth + 1)
    elif obj is not None and not isinstance(obj, (str, int, bool)):
        raise ValueError("unsupported type in canonical document: %s" % type(obj).__name__)
