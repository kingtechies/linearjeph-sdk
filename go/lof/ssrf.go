package lof

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrSSRF is wrapped by every refusal of the outbound guard.
var ErrSSRF = errors.New("lof: outbound request refused")

func ssrf(why string) error { return errors.New(ErrSSRF.Error() + ": " + why) }

// IsSSRFError reports whether err came from the outbound guard (also when wrapped by net/http).
func IsSSRFError(err error) bool {
	return err != nil && strings.Contains(err.Error(), ErrSSRF.Error())
}

var nonPublic = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
	"192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:2::/48", "2001:db8::/32", "2001:10::/28",
	"fc00::/7", "fe80::/10", "ff00::/8", "fec0::/10",
)

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// IsPublicIP is true only for globally routable unicast addresses. It refuses loopback, private (RFC 1918, ULA),
// link-local (including the 169.254.169.254 cloud metadata address), CGNAT (100.64/10, which holds some providers'
// metadata addresses), multicast, reserved and documentation ranges, and unwraps IPv4-mapped, NAT64 (64:ff9b::/96) and
// 6to4 (2002::/16) addresses so a private IPv4 cannot hide inside an IPv6 literal.
func IsPublicIP(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.WithZone("")
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.Is6() {
		b := a.As16()
		// NAT64 well-known prefix 64:ff9b::/96 and 6to4 2002::/16 embed an IPv4 address.
		if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b && allZero(b[4:12]) {
			return IsPublicIP(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
		}
		if b[0] == 0x20 && b[1] == 0x02 {
			return IsPublicIP(netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}))
		}
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || !a.IsGlobalUnicast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// OutboundOptions configures the SSRF guard. The zero value allows https on port 443 only, to public IPs only, with no
// redirects.
type OutboundOptions struct {
	AllowHTTP    bool          // also allow plain http (port 80)
	AllowedPorts []int         // default 443 (and 80 with AllowHTTP)
	AllowedHosts []string      // when set, the host must equal one or be a subdomain of one
	MaxRedirects int           // default 0: a 3xx is returned, never followed
	Timeout      time.Duration // default 10s
	Resolver     *net.Resolver // default net.DefaultResolver
	// IPAllowed replaces IsPublicIP. Only tests that talk to a local server should set it.
	IPAllowed func(netip.Addr) bool
}

func (o OutboundOptions) ipOK(a netip.Addr) bool {
	if o.IPAllowed != nil {
		return o.IPAllowed(a)
	}
	return IsPublicIP(a)
}

func (o OutboundOptions) ports() []int {
	if len(o.AllowedPorts) > 0 {
		return o.AllowedPorts
	}
	if o.AllowHTTP {
		return []int{443, 80}
	}
	return []int{443}
}

// CheckOutboundURL validates a URL before you call it: scheme allowlist, no userinfo, host present and not a
// "localhost"/".internal"/".local" name, port allowlist, odd numeric hosts (decimal, octal, hex) refused, and every
// address the name resolves to must be public. The check is advisory for DNS names (the answer can change before
// the connection); SafeOutbound's dialer repeats it on the real connection.
func CheckOutboundURL(ctx context.Context, raw string, o OutboundOptions) (*url.URL, error) {
	if len(raw) > 4096 || strings.ContainsAny(raw, "\r\n\t \\") {
		return nil, ssrf("bad url")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, ssrf("bad url")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !o.AllowHTTP {
			return nil, ssrf("plain http not allowed")
		}
	default:
		return nil, ssrf("scheme not allowed")
	}
	if u.User != nil {
		return nil, ssrf("credentials in url")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return nil, ssrf("no host")
	}
	port := 443
	if strings.EqualFold(u.Scheme, "http") {
		port = 80
	}
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil {
			return nil, ssrf("bad port")
		}
	}
	portOK := false
	for _, p := range o.ports() {
		if p == port {
			portOK = true
		}
	}
	if !portOK {
		return nil, ssrf("port not allowed")
	}
	if len(o.AllowedHosts) > 0 && !hostAllowed(host, o.AllowedHosts) {
		return nil, ssrf("host not allowed")
	}
	if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if !o.ipOK(a) {
			return nil, ssrf("address not public")
		}
		return u, nil
	}
	if looksNumericHost(host) {
		return nil, ssrf("numeric host form not allowed")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".localdomain") || !strings.Contains(host, ".") {
		return nil, ssrf("internal name")
	}
	r := o.Resolver
	if r == nil {
		r = net.DefaultResolver
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := r.LookupNetIP(rctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil, ssrf("host does not resolve")
	}
	for _, a := range addrs {
		if !o.ipOK(a) {
			return nil, ssrf("host resolves to a non-public address")
		}
	}
	return u, nil
}

func hostAllowed(host string, allowed []string) bool {
	for _, a := range allowed {
		a = strings.TrimPrefix(strings.ToLower(a), ".")
		if host == a || strings.HasSuffix(host, "."+a) {
			return true
		}
	}
	return false
}

// looksNumericHost catches 2130706433, 0x7f.1, 0177.0.0.1 and similar spellings some resolvers turn into an address.
func looksNumericHost(h string) bool {
	if h == "" {
		return false
	}
	for _, r := range h {
		if !(r >= '0' && r <= '9' || r == '.' || r == 'x' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return h[0] >= '0' && h[0] <= '9'
}

// safeControl refuses the connection when the address the OS is about to connect to is not allowed. It runs for every
// connect, after DNS, so a name that resolved to a public address earlier and to 127.0.0.1 now (DNS rebinding) is
// refused here.
func safeControl(o OutboundOptions) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return ssrf("cannot parse connect address")
		}
		if !o.ipOK(ap.Addr()) {
			return ssrf("connect address not public")
		}
		return nil
	}
}

// SafeOutbound returns an http.Client for calling URLs that come from users (webhook targets, link previews, avatar
// URLs): the dialer's Control hook refuses private, loopback, link-local and metadata addresses at connect time, no
// environment proxy is used, redirects are not followed unless MaxRedirects > 0 (and then every hop is re-checked with
// CheckOutboundURL), and the total time is bounded. Call CheckOutboundURL first for a friendly error; the dialer is
// the guarantee.
func SafeOutbound(o OutboundOptions) *http.Client {
	to := o.Timeout
	if to <= 0 {
		to = 10 * time.Second
	}
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, Control: safeControl(o), Resolver: o.Resolver}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            d.DialContext,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           20,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  to,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{Transport: tr, Timeout: to, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if o.MaxRedirects <= 0 {
			return http.ErrUseLastResponse
		}
		if len(via) > o.MaxRedirects {
			return ssrf("too many redirects")
		}
		_, err := CheckOutboundURL(req.Context(), req.URL.String(), o)
		return err
	}}
}

// SafeRedirect decides whether target may be used as a post-login redirect. It returns the target and true when it is
// either a same-site path ("/account", not "//evil.com", not "/\evil.com", no control characters) or an absolute
// http(s) URL whose host is exactly one of allowedHosts (case-insensitive, no userinfo). Otherwise it returns "" and
// false: send the user to a fixed default instead.
func SafeRedirect(target string, allowedHosts []string) (string, bool) {
	if target == "" || len(target) > 2048 {
		return "", false
	}
	for _, r := range target {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return "", false
		}
	}
	if strings.HasPrefix(target, "/") {
		if strings.HasPrefix(target, "//") {
			return "", false
		}
		u, err := url.Parse(target)
		if err != nil || u.Host != "" || u.Scheme != "" {
			return "", false
		}
		if dec, err := url.PathUnescape(target); err != nil || strings.HasPrefix(dec, "//") || strings.Contains(dec, "\\") {
			return "", false
		}
		return target, true
	}
	u, err := url.Parse(target)
	if err != nil || u.User != nil || u.Host == "" {
		return "", false
	}
	if s := strings.ToLower(u.Scheme); s != "https" && s != "http" {
		return "", false
	}
	for _, a := range allowedHosts {
		if strings.EqualFold(a, u.Host) {
			return target, true
		}
	}
	return "", false
}
