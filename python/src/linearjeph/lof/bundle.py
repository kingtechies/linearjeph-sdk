"""Signed policy bundle: verification and a caching client (contract O and R). Standard library only.

    signature = hex(HMAC-SHA256(bundle_key_bytes, canonical(bundle without "signature")))

``canonical`` is JSON with keys sorted recursively, separators ``,`` and ``:``, UTF-8 without escaping non-ASCII, and
integers only. ``bundle_key`` is ``lofbk_`` + 43 base64url characters; the HMAC key is the UTF-8 bytes of the whole string.

    from linearjeph.lof import bundle
    bc = bundle.BundleClient(lj, key)          # lj = linearjeph.Client(); fetches GET lof/net/policy-bundle with ETag, 60 s cache
    compiled = bc.get()                        # CompiledBundle (see policy.py) or None when failing open with nothing cached
"""
import hashlib
import hmac
import logging
import re
import threading
import time

from ._util import canonical
from .policy import CompiledBundle

__all__ = ["canonical_bundle", "sign_bundle", "verify_bundle", "BundleClient", "BundleError", "check_key"]

log = logging.getLogger("linearjeph.lof")
_KEY_RE = re.compile(r"^lofbk_[A-Za-z0-9_-]{43}$")


class BundleError(Exception):
    """The bundle could not be fetched or its signature did not verify (and nothing safe is cached)."""


def check_key(key):
    if not isinstance(key, str) or not _KEY_RE.match(key):
        raise ValueError("bundle key must look like lofbk_ followed by 43 base64url characters")
    return key


def canonical_bundle(bundle):
    """The exact string that is signed: the bundle minus its ``signature``."""
    return canonical({k: v for k, v in bundle.items() if k != "signature"})


def sign_bundle(bundle, key):
    """Hex signature of ``bundle`` under ``key`` (used by tests and the server; clients only verify)."""
    check_key(key)
    return hmac.new(key.encode("utf-8"), canonical_bundle(bundle).encode("utf-8"), hashlib.sha256).hexdigest()


def verify_bundle(bundle, key):
    """True when ``bundle["signature"]`` matches. Never raises for a bad bundle (an unusable bundle is just not verified)."""
    try:
        sig = bundle.get("signature")
        if not isinstance(sig, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", sig):
            return False
        return hmac.compare_digest(sig.lower(), sign_bundle(bundle, key))
    except (ValueError, AttributeError, TypeError):
        return False


def _client_fetch(client):
    """Adapt a ``linearjeph.Client`` into ``fetch(etag) -> (status, bundle|None, etag|None)``."""
    import json

    def fetch(etag):
        from ..products import ApiError
        try:
            status, headers, raw = client._send("GET", "lof/net/policy-bundle", None, None,
                                                {"If-None-Match": etag} if etag else None)
        except ApiError as exc:
            if exc.status == 304:
                return 304, None, etag
            raise
        if status == 304:
            return 304, None, etag
        return status, json.loads(raw.decode("utf-8")), headers.get("ETag")
    return fetch


class BundleClient(object):
    """Fetches, verifies and caches the bundle. A bundle whose signature does not verify is never used, and a bundle with
    a lower ``version`` than the cached one is refused (rollback protection)."""

    def __init__(self, source, key, ttl=60, fail_open=True, clock=time.time, limiter=None):
        self.key = check_key(key)
        self._fetch = source if callable(source) else _client_fetch(source)
        self.ttl = ttl
        self.fail_open = fail_open
        self._clock = clock
        self._limiter = limiter
        self._lock = threading.Lock()
        self._compiled = None
        self._etag = None
        self._fetched_at = 0.0
        self.last_error = None

    def _accept(self, bundle, etag):
        if not isinstance(bundle, dict) or not verify_bundle(bundle, self.key):
            raise BundleError("bundle signature did not verify")
        cur = self._compiled.version if self._compiled is not None else None
        new = bundle.get("version")
        if isinstance(cur, int) and isinstance(new, int) and new < cur:
            raise BundleError("bundle version went backwards")
        self._compiled = CompiledBundle(bundle, limiter=self._limiter)
        self._etag = etag

    def refresh(self):
        """Fetch now. Returns the compiled bundle (possibly the cached one when the server says not modified)."""
        try:
            status, bundle, etag = self._fetch(self._etag)
            if status != 304:
                self._accept(bundle, etag)
            self._fetched_at = self._clock()
            self.last_error = None
        except Exception as exc:
            self.last_error = exc
            self._fetched_at = self._clock() - self.ttl + min(10, self.ttl)  # retry soon, not on every request
            log.warning("LOF policy bundle refresh failed (%s); %s", exc.__class__.__name__,
                        "using the last good bundle" if self._compiled is not None else
                        ("failing open" if self.fail_open else "failing closed"))
            if self._compiled is None and not self.fail_open:
                raise BundleError("no policy bundle available")
        return self._compiled

    def get(self):
        """The current compiled bundle, refreshed when older than ``ttl`` seconds. ``None`` only when failing open before
        any bundle was ever verified; raises ``BundleError`` when failing closed in that state."""
        if self._compiled is not None and self._clock() - self._fetched_at < self.ttl:
            return self._compiled
        with self._lock:
            if self._compiled is not None and self._clock() - self._fetched_at < self.ttl:
                return self._compiled
            if self._compiled is None and self._fetched_at and self._clock() - self._fetched_at < self.ttl:
                if not self.fail_open:
                    raise BundleError("no policy bundle available")
                return None
            return self.refresh()
