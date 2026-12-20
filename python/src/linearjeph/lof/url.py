"""Outbound-request and redirect guards (contract J). Standard library only.

* ``safe_outbound(url)`` refuses SSRF targets: wrong scheme, credentials in the URL, numeric host tricks, and any name
  that resolves to a private, loopback, link-local, CGNAT, multicast, reserved or cloud-metadata address (every resolved
  address must be public). It returns the resolved addresses so you can connect to one of them (pin it) and close the
  DNS-rebinding gap between check and use.
* ``safe_redirect(target, allowed_hosts)`` returns ``target`` only when it is a same-site path or an https URL on an
  allowed host; otherwise the ``default``.
"""
import ipaddress
import re
import socket
from urllib.parse import urlsplit

__all__ = ["safe_outbound", "safe_redirect", "UnsafeUrl", "is_public_ip"]


class UnsafeUrl(ValueError):
    """The URL is refused. ``code`` is short and never echoes the URL."""

    def __init__(self, code):
        ValueError.__init__(self, code)
        self.code = code


_BAD_NAMES = ("localhost", "metadata.google.internal", "metadata", "instance-data")
_BAD_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".lan", ".home.arpa", ".corp", ".intranet")
_NUMERIC_HOST = re.compile(r"^[0-9a-fA-FxX.]+$")


def _unwrap(ip):
    """Embedded IPv4 in IPv4-mapped, 6to4 and NAT64 addresses is judged as the IPv4 it carries."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip.sixtofour is not None:
            return ip.sixtofour
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def is_public_ip(value):
    try:
        ip = _unwrap(ipaddress.ip_address(str(value).split("%")[0]))
    except ValueError:
        return False
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_private:
        return False
    return bool(ip.is_global)


def _resolve(host, port):
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    return sorted({i[4][0] for i in infos})


def safe_outbound(url, allow_schemes=("https",), allow_hosts=None, allow_ports=None, resolver=None):
    """Validate an outbound URL. ``resolver(host) -> [ip, ...]`` is for tests. ``allow_hosts`` (exact names, or
    ``.example.com`` for a domain and its subdomains) narrows further. Returns ``{"url", "scheme", "host", "port", "ips"}``
    or raises ``UnsafeUrl``."""
    if not isinstance(url, str) or not url or len(url) > 2048 or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise UnsafeUrl("invalid_url")
    try:
        parts = urlsplit(url)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise UnsafeUrl("invalid_url")
    scheme = (parts.scheme or "").lower()
    if scheme not in allow_schemes:
        raise UnsafeUrl("scheme_not_allowed")
    if parts.username is not None or parts.password is not None or "@" in (parts.netloc or ""):
        raise UnsafeUrl("credentials_in_url")
    if not host:
        raise UnsafeUrl("invalid_url")
    host = host.rstrip(".").lower()
    if port is None:
        port = 443 if scheme == "https" else 80
    if allow_ports is not None and port not in allow_ports:
        raise UnsafeUrl("port_not_allowed")
    if not 1 <= port <= 65535:
        raise UnsafeUrl("port_not_allowed")
    if allow_hosts is not None:
        ok = any(host == h.lower() or (h.startswith(".") and (host == h[1:].lower() or host.endswith(h.lower())))
                 for h in allow_hosts)
        if not ok:
            raise UnsafeUrl("host_not_allowed")
    literal = None
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        pass
    if literal is None and _NUMERIC_HOST.match(host) and not re.fullmatch(r"[a-f]+", host):
        raise UnsafeUrl("ambiguous_ip_notation")  # 2130706433, 0x7f.1, 017700000001 ...
    if literal is None and (host in _BAD_NAMES or host.endswith(_BAD_SUFFIXES) or "." not in host):
        raise UnsafeUrl("internal_host")
    try:
        ips = [str(literal)] if literal is not None else list(resolver(host) if resolver else _resolve(host, port))
    except (socket.gaierror, OSError):
        raise UnsafeUrl("unresolvable_host")
    if not ips:
        raise UnsafeUrl("unresolvable_host")
    for ip in ips:
        if not is_public_ip(ip):
            raise UnsafeUrl("private_address")
    return {"url": url, "scheme": scheme, "host": host, "port": port, "ips": sorted(ips)}


def safe_redirect(target, allowed_hosts=(), default="/"):
    """Return ``target`` when it cannot send the user off-site, else ``default``. Accepts a path starting with a single
    ``/``, or an ``https`` URL whose host is in ``allowed_hosts`` (exact, or ``.example.com`` for subdomains)."""
    if not isinstance(target, str) or not target or len(target) > 2048:
        return default
    if any(ord(c) < 32 or ord(c) == 127 for c in target) or "\\" in target:
        return default
    if target.startswith("/"):
        if target.startswith("//"):
            return default
        return target if not urlsplit(target).netloc and not urlsplit(target).scheme else default
    try:
        p = urlsplit(target)
        host = p.hostname
    except ValueError:
        return default
    if p.scheme.lower() != "https" or not host or p.username is not None or p.password is not None:
        return default
    host = host.rstrip(".").lower()
    for h in allowed_hosts or ():
        h = h.lower()
        if host == h or (h.startswith(".") and (host == h[1:] or host.endswith(h))):
            return target
    return default
