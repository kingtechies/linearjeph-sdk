"""Refresh-token rotation with reuse detection (contract J). Standard library only.

    from linearjeph.lof import refresh
    store = refresh.MemoryStore()                 # tests; implement the 4-method interface for Redis or SQL
    first = refresh.issue(None, store)            # {"token", "family", "expires_at"}
    second = refresh.rotate(first["token"], store)
    refresh.rotate(first["token"], store)         # reuse: the whole family is revoked, RefreshReuse is raised

A token is ``lofr1.<family>.<secret>``. Only ``sha256(token)`` is stored. The store interface (all four methods must be
atomic across processes in production):

* ``save(token_hash, family, expires_at)``
* ``consume(token_hash, now) -> (status, family)`` with status ``ok`` (and the token is now spent), ``reused``,
  ``expired``, ``revoked`` or ``unknown``
* ``revoke_family(family)``
* ``is_revoked(family) -> bool``
"""
import hashlib
import os
import threading
import time

from ._util import b64u

__all__ = ["issue", "rotate", "revoke", "MemoryStore", "RefreshError", "RefreshReuse", "PREFIX"]

PREFIX = "lofr1"
DEFAULT_TTL_S = 30 * 24 * 3600


class RefreshError(ValueError):
    """The refresh token is not usable. ``code``: malformed, unknown, expired or revoked."""

    def __init__(self, code):
        ValueError.__init__(self, code)
        self.code = code


class RefreshReuse(RefreshError):
    """An already-spent token was presented: the whole family has been revoked. Sign the user out everywhere."""

    def __init__(self, family):
        RefreshError.__init__(self, "reused")
        self.family = family


def _hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class MemoryStore(object):
    """Process-local store for tests and single-process apps."""

    def __init__(self):
        self._lock = threading.Lock()
        self._tokens = {}
        self._revoked = set()

    def save(self, token_hash, family, expires_at):
        with self._lock:
            self._tokens[token_hash] = {"family": family, "exp": expires_at, "used": False}

    def consume(self, token_hash, now):
        with self._lock:
            rec = self._tokens.get(token_hash)
            if rec is None:
                return "unknown", None
            fam = rec["family"]
            if fam in self._revoked:
                return "revoked", fam
            if rec["used"]:
                self._revoked.add(fam)
                return "reused", fam
            if now >= rec["exp"]:
                return "expired", fam
            rec["used"] = True
            return "ok", fam

    def revoke_family(self, family):
        with self._lock:
            self._revoked.add(family)

    def is_revoked(self, family):
        with self._lock:
            return family in self._revoked


def issue(family, store, ttl=DEFAULT_TTL_S, now=None):
    """Mint a token in ``family`` (a new random family when ``None``, for example at login)."""
    fam = family or b64u(os.urandom(12))
    if not isinstance(fam, str) or "." in fam or not fam:
        raise ValueError("family must be a string without dots")
    if store.is_revoked(fam):
        raise RefreshError("revoked")
    t = int(time.time() if now is None else now)
    token = "%s.%s.%s" % (PREFIX, fam, b64u(os.urandom(32)))
    exp = t + int(ttl)
    store.save(_hash(token), fam, exp)
    return {"token": token, "family": fam, "expires_at": exp}


def rotate(token, store, ttl=DEFAULT_TTL_S, now=None):
    """Spend ``token`` and return the next one in the same family. A spent token presented again (a stolen copy)
    revokes the family and raises ``RefreshReuse``."""
    if not isinstance(token, str) or len(token) > 256:
        raise RefreshError("malformed")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != PREFIX or not parts[1] or not parts[2]:
        raise RefreshError("malformed")
    t = time.time() if now is None else now
    status, fam = store.consume(_hash(token), t)
    if status == "ok":
        return issue(fam, store, ttl=ttl, now=t)
    if status == "reused":
        store.revoke_family(fam)
        raise RefreshReuse(fam)
    raise RefreshError(status if status in ("unknown", "expired", "revoked") else "unknown")


def revoke(family, store):
    """Sign a family out (logout, password change)."""
    store.revoke_family(family)
