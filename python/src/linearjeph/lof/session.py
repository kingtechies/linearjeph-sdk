"""Signed sessions and cookie options (contract J). Standard library only.

    from linearjeph.lof import session
    token = session.sign({"uid": 42}, secret, ttl=3600)          # "lofs1.<payload>.<mac>"
    value = session.verify(token, secret)                         # the value, or SessionError
    session.verify(token, [new_secret, old_secret])               # rotation: the first secret signs, all verify
    header = session.cookie_header("__Host-sid", token, max_age=3600)

Token format: ``lofs1.`` + base64url(canonical JSON ``{"exp": <int>, "iat": <int>, "v": <value>}``) + ``.`` + base64url(HMAC-SHA256(secret,
"lofs1." + payload_b64)). The value is signed, not encrypted: never put secrets in it.
"""
import hashlib
import hmac
import json
import time

from ._util import b64u, canonical, to_bytes, unb64u

__all__ = ["sign", "verify", "SessionError", "cookie_options", "cookie_header", "PREFIX", "MAX_TOKEN_BYTES"]

PREFIX = "lofs1"
MAX_TOKEN_BYTES = 4096
_MIN_SECRET = 16


class SessionError(ValueError):
    """Invalid session token. ``code``: malformed, bad_signature or expired."""

    def __init__(self, code):
        ValueError.__init__(self, code)
        self.code = code


def _secrets(secret):
    items = list(secret) if isinstance(secret, (list, tuple)) else [secret]
    out = [to_bytes(s) for s in items if s]
    if not out or any(len(s) < _MIN_SECRET for s in out):
        raise ValueError("session secret must be at least %d bytes" % _MIN_SECRET)
    return out


def _mac(secret, payload_b64):
    return hmac.new(secret, (PREFIX + "." + payload_b64).encode("ascii"), hashlib.sha256).digest()


def sign(value, secret, ttl=3600, now=None):
    """Sign a JSON value (no floats) that expires ``ttl`` seconds from ``now``. ``secret`` may be a list (first signs)."""
    key = _secrets(secret)[0]
    if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
        raise ValueError("ttl must be a positive number of seconds")
    t = int(time.time() if now is None else now)
    payload = b64u(canonical({"exp": t + ttl, "iat": t, "v": value}).encode("utf-8"))
    return "%s.%s.%s" % (PREFIX, payload, b64u(_mac(key, payload)))


def verify(token, secret, now=None):
    """Return the signed value, or raise ``SessionError``. ``secret`` may be a list (rotation: any verifies)."""
    keys = _secrets(secret)
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES:
        raise SessionError("malformed")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        raise SessionError("malformed")
    try:
        got = unb64u(parts[2])
    except ValueError:
        raise SessionError("malformed")
    ok = False
    for k in keys:  # compare against every secret in constant time
        ok |= hmac.compare_digest(_mac(k, parts[1]), got)
    if not ok:
        raise SessionError("bad_signature")
    try:
        doc = json.loads(unb64u(parts[1]).decode("utf-8"))
        exp = doc["exp"]
        value = doc["v"]
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        raise SessionError("malformed")
    t = time.time() if now is None else now
    if not isinstance(exp, int) or isinstance(exp, bool) or t >= exp:
        raise SessionError("expired")
    return value


# ------------------------------------------------------------------------------------------------ cookies
_SAMESITE = {"lax": "Lax", "strict": "Strict"}
_BAD = frozenset(";, \t\r\n\\\"")


def cookie_options(name=None, secure=True, http_only=True, same_site="Lax", max_age=None, path="/", domain=None,
                   host_prefix=False):
    """Build safe cookie attributes. ``same_site`` is Lax or Strict (``None`` is refused). ``host_prefix=True`` (or a
    name that already starts with ``__Host-``) forces Secure, Path=/ and no Domain, as the prefix requires.
    ``__Secure-`` needs Secure. Returns a dict with name, secure, httponly, samesite, path, domain, max_age."""
    ss = _SAMESITE.get(str(same_site).lower())
    if ss is None:
        raise ValueError("same_site must be 'Lax' or 'Strict'")
    if name is not None:
        if not isinstance(name, str) or not name or any(c in _BAD or ord(c) < 33 or ord(c) > 126 or c == "=" for c in name):
            raise ValueError("invalid cookie name")
        if host_prefix and not name.startswith("__Host-"):
            name = "__Host-" + name
    host = bool(name and name.startswith("__Host-"))
    if host:
        if not secure:
            raise ValueError("a __Host- cookie must be Secure")
        if domain:
            raise ValueError("a __Host- cookie cannot set Domain")
        if path != "/":
            raise ValueError("a __Host- cookie must use Path=/")
    if name and name.startswith("__Secure-") and not secure:
        raise ValueError("a __Secure- cookie must be Secure")
    if max_age is not None and (not isinstance(max_age, int) or isinstance(max_age, bool) or max_age < 0):
        raise ValueError("max_age must be a non-negative integer")
    if not isinstance(path, str) or not path.startswith("/") or any(c in _BAD or ord(c) < 32 for c in path.replace(" ", "")):
        raise ValueError("invalid cookie path")
    if domain is not None and (not isinstance(domain, str) or any(c in _BAD or ord(c) < 33 for c in domain)):
        raise ValueError("invalid cookie domain")
    return {"name": name, "secure": bool(secure), "httponly": bool(http_only), "samesite": ss, "path": path,
            "domain": domain, "max_age": max_age}


def cookie_header(name, value, **options):
    """A ``Set-Cookie`` header value. Refuses values containing characters that could split or smuggle attributes."""
    opts = cookie_options(name, **options)
    value = str(value)
    if any(c in _BAD or ord(c) < 33 or ord(c) > 126 for c in value):
        raise ValueError("cookie value contains characters that are not safe in a header")
    parts = ["%s=%s" % (opts["name"], value), "Path=" + opts["path"]]
    if opts["domain"]:
        parts.append("Domain=" + opts["domain"])
    if opts["max_age"] is not None:
        parts.append("Max-Age=%d" % opts["max_age"])
    if opts["secure"]:
        parts.append("Secure")
    if opts["httponly"]:
        parts.append("HttpOnly")
    parts.append("SameSite=" + opts["samesite"])
    return "; ".join(parts)
