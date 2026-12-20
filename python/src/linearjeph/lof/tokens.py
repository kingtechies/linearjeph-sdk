"""LOF identifier tokens (contract section 2): normalize, tokenize, mask. Standard library only.

A token is ``"lofh1_" + hex(SHA256("lof:v1:" + kind + ":" + normalized))``. Raw BVN, NIN, phone, email and account
numbers never leave your system: send tokens. An 11 digit BVN token can be brute forced offline by whoever holds it, so
tokens are only sent over TLS to LOF and are never shown back.
"""
import hashlib
import ipaddress
import re

__all__ = ["KINDS", "TOKEN_PREFIX", "LofError", "normalize", "tokenize", "mask"]

TOKEN_PREFIX = "lofh1_"
KINDS = ("bvn", "nin", "phone", "email", "account", "device", "ip")
_ACCOUNT = re.compile(r"^(\d{3}|\d{6})[:/-](\d{10})$")


class LofError(ValueError):
    """A value that is not a valid identifier of the requested kind (the message never contains the value)."""


def _text(kind, value):
    if not isinstance(value, str):
        raise TypeError("%s must be a string (an int would lose leading zeros), got %s" % (kind, type(value).__name__))
    return value


def _digits(value):
    return re.sub(r"\D", "", value)


def normalize(kind, value):
    """Canonical form of an identifier. Raises LofError when it is not valid for ``kind``."""
    if kind not in KINDS:
        raise LofError("unknown kind %r (use one of %s)" % (kind, ", ".join(KINDS)))
    value = _text(kind, value)
    if kind in ("bvn", "nin"):
        d = _digits(value)
        if len(d) != 11:
            raise LofError("%s must be exactly 11 digits" % kind)
        return d
    if kind == "phone":
        d = _digits(value)
        if len(d) == 11 and d[0] == "0":
            d = "234" + d[1:]
        elif len(d) == 10 and d[0] in "789":
            d = "234" + d
        if len(d) != 13 or not d.startswith("234"):
            raise LofError("phone must be a Nigerian number (234 followed by 10 digits)")
        return d
    if kind == "email":
        v = value.strip().lower()
        if v.count("@") != 1:
            raise LofError("email must contain exactly one @")
        local, domain = v.split("@")
        local = local.split("+", 1)[0]
        if domain == "googlemail.com":
            domain = "gmail.com"
        if domain == "gmail.com":
            local = local.replace(".", "")
        if not local or "." not in domain or domain.startswith(".") or domain.endswith(".") or re.search(r"\s", v):
            raise LofError("email is not valid")
        return local + "@" + domain
    if kind == "account":
        m = _ACCOUNT.match(re.sub(r"\s+", "", value))
        if not m:
            raise LofError("account must be bank_code:nuban (3 or 6 digit bank code, 10 digit account)")
        return m.group(1).rjust(6, "0") + ":" + m.group(2)
    if kind == "device":
        v = value.strip()
        if not 1 <= len(v) <= 256:
            raise LofError("device id must be 1 to 256 characters")
        return v
    try:  # ip
        return ipaddress.ip_address(value.strip()).compressed.lower()
    except ValueError:
        raise LofError("not an IP address")


def tokenize(kind, value):
    """``lofh1_`` + 64 hex characters for an identifier. Raises LofError on an invalid value."""
    n = normalize(kind, value)
    return TOKEN_PREFIX + hashlib.sha256(("lof:v1:" + kind + ":" + n).encode("utf-8")).hexdigest()


def mask(kind, value):
    """A display form that is safe to show: bvn/nin ``222*****678``, phone ``+234803****567``, email ``a***@example.ng``,
    account ``012****789`` (device and ip are shortened too)."""
    n = normalize(kind, value)
    if kind in ("bvn", "nin"):
        return n[:3] + "*" * 5 + n[-3:]
    if kind == "phone":
        return "+" + n[:6] + "****" + n[-3:]
    if kind == "email":
        local, domain = n.split("@")
        return local[0] + "***@" + domain
    if kind == "account":
        acct = n.split(":")[1]
        return acct[:3] + "****" + acct[-3:]
    if kind == "device":
        return n[:3] + "***" if len(n) > 6 else "***"
    if ":" in n:
        return n.split(":")[0] + ":****"
    return ".".join(n.split(".")[:2]) + ".*.*"
