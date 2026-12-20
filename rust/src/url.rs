//! SSRF guard ([`safe_outbound`]) and open-redirect guard ([`safe_redirect`]).

use crate::error::{LofError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

/// `true` for addresses an outbound request must never reach: loopback, private, link-local (including the
/// cloud metadata address 169.254.169.254), site-local, carrier-grade NAT, multicast, reserved, unspecified,
/// documentation ranges, and IPv6 forms that embed such IPv4 addresses (mapped, 6to4, NAT64).
#[must_use]
pub fn is_blocked_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => blocked_v4(*v),
        IpAddr::V6(v) => blocked_v6(*v),
    }
}

fn blocked_v4(v: Ipv4Addr) -> bool {
    let o = v.octets();
    v.is_unspecified()
        || v.is_loopback()
        || v.is_private()
        || v.is_link_local()
        || v.is_broadcast()
        || v.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18.0.0/15
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 240
}

fn blocked_v6(v: Ipv6Addr) -> bool {
    if let Some(m) = v.to_ipv4_mapped() {
        return blocked_v4(m);
    }
    let s = v.segments();
    if v.is_unspecified() || v.is_loopback() || v.is_multicast() {
        return true;
    }
    if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 {
        return true; // unique local, link-local, site-local
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return true; // documentation
    }
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return true; // discard prefix
    }
    if s[0] == 0x2002 {
        // 6to4 embeds an IPv4 address in the next 32 bits
        let e = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        return blocked_v4(e);
    }
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0) {
        // NAT64 64:ff9b::/96
        let e = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return blocked_v4(e);
    }
    // ::a.b.c.d (IPv4-compatible, deprecated)
    if s[..6].iter().all(|x| *x == 0) {
        return true;
    }
    false
}

/// Options for [`safe_outbound_with`].
#[derive(Debug, Clone, Default)]
pub struct OutboundOptions {
    /// Permit `http://` in addition to `https://` (default false).
    pub allow_http: bool,
    /// Restrict ports (default: 80/443 for the scheme only when `None` means any port).
    pub allowed_ports: Option<Vec<u16>>,
}

/// A vetted destination: connect to one of `addrs` directly (not by re-resolving the name) to defeat DNS rebinding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub addrs: Vec<IpAddr>,
}

fn ctl(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
}

/// Parse, resolve with the system resolver and refuse unsafe destinations. https only.
pub fn safe_outbound(url: &str) -> Result<Target> {
    safe_outbound_with(url, &OutboundOptions::default(), &|h, p| {
        (h, p)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip()).collect())
    })
}

/// Like [`safe_outbound`] with options and an injectable resolver (used by tests and custom DNS).
pub fn safe_outbound_with(
    url: &str,
    opts: &OutboundOptions,
    resolver: &dyn Fn(&str, u16) -> std::io::Result<Vec<IpAddr>>,
) -> Result<Target> {
    let bad = |m: &str| Err(LofError::invalid(m.to_string()));
    if url.len() > 2048 || ctl(url) {
        return bad("url is too long or contains forbidden characters");
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return bad("url must be absolute");
    };
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => 443,
        "http" if opts.allow_http => 80,
        _ => return bad("scheme not allowed"),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return bad("credentials in url are not allowed");
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let Some((h, tail)) = r.split_once(']') else {
            return bad("bad ipv6 literal");
        };
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok(),
            None if tail.is_empty() => Some(default_port),
            None => None,
        };
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()),
            None => (authority.to_string(), Some(default_port)),
        }
    };
    let Some(port) = port.filter(|p| *p != 0) else {
        return bad("bad port");
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return bad("missing host");
    }
    if let Some(allowed) = &opts.allowed_ports {
        if !allowed.contains(&port) {
            return bad("port not allowed");
        }
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "metadata"
    {
        return bad("host is not routable from the public internet");
    }
    let addrs: Vec<IpAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![ip]
    } else {
        resolver(&host, port).map_err(|_| LofError::invalid("host did not resolve"))?
    };
    if addrs.is_empty() {
        return bad("host did not resolve");
    }
    // Every answer must be public: a single private record is enough for rebinding tricks.
    if addrs.iter().any(is_blocked_ip) {
        return bad("destination address is not allowed");
    }
    Ok(Target {
        scheme,
        host,
        port,
        addrs,
    })
}

/// `true` when `target` is safe to redirect to: a same-site relative path (`/x`, never `//x` or `/\x`) or an
/// absolute `https` URL whose host is exactly one of `allowed_hosts` (case-insensitive, no user info).
#[must_use]
pub fn safe_redirect(target: &str, allowed_hosts: &[&str]) -> bool {
    if target.is_empty() || target.len() > 2048 || ctl(target) {
        return false;
    }
    if target.starts_with('/') {
        return !target.starts_with("//") && !target.starts_with("/\\");
    }
    let Some((scheme, rest)) = target.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return false;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return false,
        None => authority,
    };
    let host = host.trim_end_matches('.');
    !host.is_empty() && allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(host))
}
