"""LOF crypto helpers (contract section 6): PIN hashing, webhook verification, AES-256-GCM sealing.

Only standard, reviewed primitives: argon2id (when ``argon2-cffi`` is installed) or scrypt (stdlib), HMAC-SHA256 and
AES-256-GCM. Hashing and webhooks need nothing beyond the standard library. ``seal`` and ``open_sealed`` need the optional
``cryptography`` package (``pip install cryptography``); without it they raise ImportError with that hint.
"""
import base64
import binascii
import hashlib
import hmac
import os
import re
import time

__all__ = ["hash_pin", "verify_pin", "verify_webhook", "seal", "open_sealed", "open", "SEAL_PREFIX", "SCRYPT_N", "SCRYPT_R",
           "SCRYPT_P"]

SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
_SCRYPT_MAX_N = 2 ** 20  # refuse stored parameters that would let a bad record exhaust memory
SEAL_PREFIX = "lofe1"
_HINT = ("AES-256-GCM sealing needs the optional 'cryptography' package: pip install cryptography "
         "(LOF's other helpers use only the standard library)")


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _unb64(text):
    s = text.replace("-", "+").replace("_", "/")  # also accept the URL safe alphabet and missing padding
    return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)


def _argon2():
    try:
        import argon2  # noqa: F401
        return argon2
    except ImportError:
        return None


def _pin(pin):
    if not isinstance(pin, str):
        raise TypeError("pin must be a string (an int would lose leading zeros)")
    return pin.encode("utf-8")


def _scrypt(pin, salt, n, r, p):
    return hashlib.scrypt(pin, salt=salt, n=n, r=r, p=p, dklen=32, maxmem=128 * n * r * p + 16 * 1024 * 1024)


def hash_pin(pin):
    """Hash a PIN or password for storage. argon2id (PHC string) when ``argon2-cffi`` is installed, otherwise
    ``scrypt$N$r$p$salt_b64$hash_b64`` with N=2**15, r=8, p=1 and a random 16 byte salt."""
    raw = _pin(pin)
    a2 = _argon2()
    if a2 is not None:
        return a2.PasswordHasher().hash(pin)
    salt = os.urandom(16)
    digest = _scrypt(raw, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return "scrypt$%d$%d$%d$%s$%s" % (SCRYPT_N, SCRYPT_R, SCRYPT_P, _b64(salt), _b64(digest))


def verify_pin(pin, stored):
    """Constant time check of ``pin`` against a ``hash_pin`` result. False for a wrong PIN or a malformed record.
    A stored argon2 hash needs ``argon2-cffi`` installed (ImportError otherwise, never a silent False)."""
    raw = _pin(pin)
    if not isinstance(stored, str):
        return False
    if stored.startswith("$argon2"):
        a2 = _argon2()
        if a2 is None:
            raise ImportError("this PIN was hashed with argon2id: pip install argon2-cffi to verify it")
        try:
            return bool(a2.PasswordHasher().verify(stored, pin))
        except (a2.exceptions.VerifyMismatchError, a2.exceptions.VerificationError, a2.exceptions.InvalidHashError):
            return False
    parts = stored.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt, want = _unb64(parts[4]), _unb64(parts[5])
    except (ValueError, binascii.Error):
        return False
    if not (2 <= n <= _SCRYPT_MAX_N and n & (n - 1) == 0 and 1 <= r <= 32 and 1 <= p <= 16 and salt and want):
        return False
    got = hashlib.scrypt(raw, salt=salt, n=n, r=r, p=p, dklen=len(want), maxmem=128 * n * r * p + 16 * 1024 * 1024)
    return hmac.compare_digest(got, want)


def verify_webhook(secret, body, header, now=None, tolerance_s=300):
    """Verify ``t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>``. ``body`` is the exact raw request body (str or
    bytes). False when the signature is wrong, the header is malformed, or the timestamp is more than ``tolerance_s``
    seconds from ``now`` (default: the current time)."""
    if not isinstance(header, str) or not secret:
        return False
    secret_b = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    body_b = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    t, sigs = None, []
    for part in header.split(","):
        k, _, v = part.strip().partition("=")
        if k == "t" and re.fullmatch(r"\d{1,12}", v):
            t = int(v)
        elif k == "v1" and re.fullmatch(r"[0-9a-fA-F]{64}", v):
            sigs.append(v.lower())
    if t is None or not sigs:
        return False
    current = time.time() if now is None else now
    if abs(current - t) > tolerance_s:
        return False
    want = hmac.new(secret_b, str(t).encode("ascii") + b"." + body_b, hashlib.sha256).hexdigest()
    ok = False
    for s in sigs:  # compare every candidate in constant time
        ok |= hmac.compare_digest(s, want)
    return ok


def _aesgcm(key):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise ImportError(_HINT)
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("key must be exactly 32 bytes")
    return AESGCM(bytes(key))


def _bytes(v):
    return v.encode("utf-8") if isinstance(v, str) else bytes(v)


def seal(key32, plaintext, aad=b""):
    """AES-256-GCM encrypt. Output ``lofe1.<nonce_b64>.<ct_b64>`` (12 byte random nonce, tag appended to the
    ciphertext). ``aad`` is authenticated but not stored: pass the same value to ``open_sealed`` (for example the row id)."""
    aes = _aesgcm(key32)
    nonce = os.urandom(12)
    ct = aes.encrypt(nonce, _bytes(plaintext), _bytes(aad or b""))
    return "%s.%s.%s" % (SEAL_PREFIX, _b64(nonce), _b64(ct))


def open_sealed(key32, sealed, aad=b""):
    """Decrypt a ``seal`` result and return bytes. Raises ValueError for a wrong key, wrong aad or tampered data."""
    aes = _aesgcm(key32)
    parts = sealed.split(".") if isinstance(sealed, str) else []
    if len(parts) != 3 or parts[0] != SEAL_PREFIX:
        raise ValueError("not a lofe1 sealed value")
    try:
        nonce, ct = _unb64(parts[1]), _unb64(parts[2])
        if len(nonce) != 12:
            raise ValueError("bad nonce")
        return aes.decrypt(nonce, ct, _bytes(aad or b""))
    except Exception:  # InvalidTag, bad base64, bad nonce: one message, no detail to an attacker
        raise ValueError("could not open the sealed value (wrong key, wrong aad or tampered data)")


open = open_sealed  # noqa: A001 - the contract name; this module never uses the builtin open()
