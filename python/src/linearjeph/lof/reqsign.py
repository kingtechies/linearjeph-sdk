"""Service-to-service request signing (contract J). Standard library only.

    from linearjeph.lof import reqsign
    headers = reqsign.sign_request("POST", "/internal/payout?x=1", body, secret)
    reqsign.verify_request("POST", "/internal/payout?x=1", body, headers, secret, nonce_store=store)

Canonical string (joined with newlines, vectors-v2): ``lofreq1``, METHOD (upper case), path with query as sent,
``<unix timestamp>``, hex SHA-256 of the body; a nonce, when used, is appended as a sixth line. Header ``LOF-Request-Signature:
t=<ts>,v1=<hex hmac>`` plus ``LOF-Content-SHA256`` and optional ``LOF-Nonce``. A nonce store makes each signature
single use inside the timestamp window.
"""
import hashlib
import hmac
import re
import time

from ._util import to_bytes
from . import nonce as _nonce

__all__ = ["sign_request", "verify_request", "SIG_HEADER", "BODY_HEADER", "NONCE_HEADER"]

SIG_HEADER = "LOF-Request-Signature"
BODY_HEADER = "LOF-Content-SHA256"
NONCE_HEADER = "LOF-Nonce"
_TAG = "lofreq1"


def _body_hash(body):
    return hashlib.sha256(to_bytes(body) if body is not None else b"").hexdigest()


def _string_to_sign(method, path, ts, body_hash, nonce):
    if "\n" in path or "\n" in (nonce or ""):
        raise ValueError("path and nonce cannot contain newlines")
    parts = [_TAG, str(method).upper(), path, str(ts), body_hash]
    if nonce:  # extension: a nonce is only signed when used, so the nonce-free form matches vectors-v2 byte for byte
        parts.append(nonce)
    return "\n".join(parts)


def _mac(secret, s):
    if not secret or len(to_bytes(secret)) < 16:
        raise ValueError("signing secret must be at least 16 bytes")
    return hmac.new(to_bytes(secret), s.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_request(method, path, body, secret, timestamp=None, nonce=None):
    """Return the headers to send."""
    ts = int(time.time() if timestamp is None else timestamp)
    bh = _body_hash(body)
    out = {SIG_HEADER: "t=%d,v1=%s" % (ts, _mac(secret, _string_to_sign(method, path, ts, bh, nonce))), BODY_HEADER: bh}
    if nonce:
        out[NONCE_HEADER] = nonce
    return out


def _get(headers, name):
    low = name.lower()
    for k, v in headers.items():
        if k.lower() == low:
            return v
    return None


def verify_request(method, path, body, headers, secret, now=None, tolerance_s=300, nonce_store=None, require_nonce=False):
    """True when the signature matches the method, path, body and timestamp, the timestamp is within ``tolerance_s``,
    and (with a ``nonce_store``) the nonce has not been seen before."""
    header = _get(headers, SIG_HEADER)
    if not isinstance(header, str):
        return False
    ts, sigs = None, []
    for part in header.split(","):
        k, _, v = part.strip().partition("=")
        if k == "t" and re.fullmatch(r"\d{1,12}", v):
            ts = int(v)
        elif k == "v1" and re.fullmatch(r"[0-9a-f]{64}", v):
            sigs.append(v)
    if ts is None or not sigs:
        return False
    current = time.time() if now is None else now
    if abs(current - ts) > tolerance_s:
        return False
    nonce = _get(headers, NONCE_HEADER)
    if nonce is not None and not isinstance(nonce, str):
        return False
    if (require_nonce or nonce_store is not None) and not nonce:
        return False
    try:
        want = _mac(secret, _string_to_sign(method, path, ts, _body_hash(body), nonce))
    except ValueError:
        return False
    ok = False
    for s in sigs:
        ok |= hmac.compare_digest(s, want)
    if not ok:
        return False
    if nonce_store is not None:  # only a correctly signed request may burn a nonce
        return _nonce.check(nonce_store, nonce, ttl=int(tolerance_s) * 2)
    return True
