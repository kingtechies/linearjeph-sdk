"""CSRF double-submit tokens bound to the session by HMAC (contract J). Standard library only.

    from linearjeph.lof import csrf
    token = csrf.issue(session_id, secret)                 # set it as a cookie AND expose it to your page
    csrf.verify(token, session_id, secret, submitted=request.headers["X-CSRF-Token"])

Token (vectors-v2): ``<nonce>.<mac>`` with nonce = 24 base64url characters (18 random bytes) and mac =
base64url(HMAC-SHA256(secret, "lofcsrf1|<session_id>|<nonce>")). A token issued for one session never verifies for
another, so a subdomain that can plant a cookie cannot forge one. The token carries no timestamp: it lives as long as
its session (rotate it by issuing a new one).
"""
import hashlib
import hmac
import os

from ._util import b64u, to_bytes, unb64u

__all__ = ["issue", "verify", "is_valid", "CsrfError", "PREFIX", "SAFE_METHODS"]

PREFIX = "lofcsrf1"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")
DEFAULT_MAX_AGE_S = None  # kept for call compatibility: tokens do not expire on their own


class CsrfError(ValueError):
    """``code``: malformed, mismatch or bad_signature."""

    def __init__(self, code):
        ValueError.__init__(self, code)
        self.code = code


def _mac(secret, session_id, nonce):
    msg = "%s|%s|%s" % (PREFIX, session_id, nonce)
    return hmac.new(to_bytes(secret), msg.encode("utf-8"), hashlib.sha256).digest()


def _check_inputs(session_id, secret):
    if not isinstance(session_id, str) or not session_id:
        raise ValueError("session_id must be a non-empty string")
    if not secret or len(to_bytes(secret)) < 16:
        raise ValueError("csrf secret must be at least 16 bytes")


def issue(session_id, secret, now=None, nonce=None):
    """A new token for ``session_id``. ``nonce`` is for tests; it is random otherwise."""
    _check_inputs(session_id, secret)
    nonce = nonce or b64u(os.urandom(18))
    return "%s.%s" % (nonce, b64u(_mac(secret, session_id, nonce)))


def verify(token, session_id, secret, submitted=None, now=None, max_age=None):
    """Return True or raise ``CsrfError``. ``token`` is the cookie value and ``submitted`` the header/form value (the
    double submit): when given they must be identical. ``now`` and ``max_age`` are accepted and ignored."""
    _check_inputs(session_id, secret)
    if not isinstance(token, str) or len(token) > 512:
        raise CsrfError("malformed")
    if submitted is not None and not (isinstance(submitted, str) and hmac.compare_digest(to_bytes(submitted), to_bytes(token))):
        raise CsrfError("mismatch")
    parts = token.split(".")
    if len(parts) != 2 or not parts[0]:
        raise CsrfError("malformed")
    try:
        got = unb64u(parts[1])
    except ValueError:
        raise CsrfError("malformed")
    if not hmac.compare_digest(_mac(secret, session_id, parts[0]), got):
        raise CsrfError("bad_signature")
    return True


def is_valid(token, session_id, secret, submitted=None, now=None, max_age=None):
    """Boolean form of ``verify``."""
    try:
        return verify(token, session_id, secret, submitted, now, max_age)
    except CsrfError:
        return False
