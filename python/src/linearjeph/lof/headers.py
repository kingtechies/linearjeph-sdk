"""Security response headers (contract J). Standard library only.

    from linearjeph.lof import headers
    h = headers.secure()                 # dict subclass; h.nonce is the CSP nonce to put on your inline <script nonce=...>
    h = headers.secure({"api": True})    # for JSON APIs: default-src 'none', no-store
"""
import os

from ._util import b64u

__all__ = ["secure", "new_nonce", "SecureHeaders"]


class SecureHeaders(dict):
    """A plain dict of header name to value, with the CSP ``nonce`` used attached."""
    nonce = None


def new_nonce():
    return b64u(os.urandom(16))


def _safe(v, what):
    v = str(v)
    if any(c in v for c in "\r\n\0"):
        raise ValueError("%s contains a control character" % what)
    return v


def _csp(opts, nonce):
    if opts.get("api"):
        directives = [("default-src", "'none'"), ("frame-ancestors", "'none'"), ("base-uri", "'none'"),
                      ("form-action", "'none'")]
    else:
        n = "'nonce-%s'" % nonce
        directives = [("default-src", "'self'"), ("script-src", "'self' " + n), ("style-src", "'self' " + n),
                      ("img-src", "'self' data:"), ("font-src", "'self'"), ("connect-src", "'self'"),
                      ("object-src", "'none'"), ("base-uri", "'none'"), ("form-action", "'self'"),
                      ("frame-ancestors", "'none'")]
    merged = dict(directives)
    for k, v in (opts.get("csp") or {}).items():
        k = _safe(k, "CSP directive")
        v = _safe(v, "CSP value")
        if ";" in k or ";" in v or " " in k:
            raise ValueError("CSP directives cannot contain ';'")
        merged[k] = v
    out = "; ".join("%s %s" % (k, v) for k, v in merged.items())
    if opts.get("upgrade_insecure_requests", not opts.get("api")):
        out += "; upgrade-insecure-requests"
    return out


def secure(options=None, nonce=None):
    """Return the recommended headers. Options: ``api`` (bool), ``csp`` (dict of directive overrides),
    ``hsts_max_age`` (default 31536000; 0 disables), ``include_subdomains`` (True), ``preload`` (False), ``frame``
    ("DENY" or "SAMEORIGIN"), ``referrer``, ``permissions``, ``cache_control``, ``upgrade_insecure_requests``."""
    o = dict(options or {})
    nonce = nonce or new_nonce()
    if any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/=" for c in nonce) or len(nonce) < 16:
        raise ValueError("nonce must be at least 16 base64 characters")
    h = SecureHeaders()
    h.nonce = nonce
    h["Content-Security-Policy"] = _csp(o, nonce)
    max_age = int(o.get("hsts_max_age", 31536000))
    if max_age > 0:
        v = "max-age=%d" % max_age
        if o.get("include_subdomains", True):
            v += "; includeSubDomains"
        if o.get("preload", False):
            if max_age < 31536000 or not o.get("include_subdomains", True):
                raise ValueError("HSTS preload needs max-age >= 31536000 and includeSubDomains")
            v += "; preload"
        h["Strict-Transport-Security"] = v
    h["X-Content-Type-Options"] = "nosniff"
    frame = str(o.get("frame", "DENY")).upper()
    if frame not in ("DENY", "SAMEORIGIN"):
        raise ValueError("frame must be DENY or SAMEORIGIN")
    h["X-Frame-Options"] = frame
    h["Referrer-Policy"] = _safe(o.get("referrer", "strict-origin-when-cross-origin"), "referrer")
    h["Permissions-Policy"] = _safe(o.get("permissions", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
                                    "permissions")
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    cc = o.get("cache_control", "no-store" if o.get("api") else None)
    if cc:
        h["Cache-Control"] = _safe(cc, "cache_control")
    return h
