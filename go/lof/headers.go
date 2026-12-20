package lof

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// HeaderOptions configures SecureHeaders. The zero value gives a strict page policy.
type HeaderOptions struct {
	// API true answers JSON: default-src 'none', no nonce, Cache-Control: no-store.
	API bool
	// Nonce is the CSP nonce for inline scripts. Empty generates a fresh one (page mode only).
	Nonce string
	// Extra sources, each a host, scheme or keyword token such as https://cdn.example.com or 'self'.
	ScriptSrc, StyleSrc, ImgSrc, ConnectSrc, FontSrc, FrameSrc []string
	FrameAncestors                                             []string // default 'none'
	ReportURI                                                  string
	HSTSMaxAge                                                 int  // seconds; default 63072000 (two years); negative omits HSTS
	HSTSPreload                                                bool // adds includeSubDomains; preload
	NoUpgradeInsecure                                          bool
}

// SecureHeaders returns the response headers a hardened app sends and the CSP nonce used (empty in API mode):
// Content-Security-Policy (nonce based, strict-dynamic, no inline script without the nonce), Strict-Transport-Security,
// X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener/Resource-Policy, X-Frame-Options
// and X-Permitted-Cross-Domain-Policies. Source lists are checked: a token with a space, semicolon, comma or control
// character returns an error, so a header value can never be injected.
func SecureHeaders(o HeaderOptions) (http.Header, string, error) {
	for _, list := range [][]string{o.ScriptSrc, o.StyleSrc, o.ImgSrc, o.ConnectSrc, o.FontSrc, o.FrameSrc, o.FrameAncestors} {
		for _, s := range list {
			if !validCSPSource(s) {
				return nil, "", errors.New("lof: invalid CSP source")
			}
		}
	}
	if o.ReportURI != "" && !validCSPSource(o.ReportURI) {
		return nil, "", errors.New("lof: invalid CSP report uri")
	}
	if o.Nonce != "" && !validNonce(o.Nonce) {
		return nil, "", errors.New("lof: invalid CSP nonce")
	}
	h := http.Header{}
	var nonce string
	var csp []string
	anc := o.FrameAncestors
	if len(anc) == 0 {
		anc = []string{"'none'"}
	}
	if o.API {
		csp = []string{"default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"}
		h.Set("Cache-Control", "no-store")
	} else {
		nonce = o.Nonce
		if nonce == "" {
			nonce = randToken(18)
		}
		script := append([]string{"'self'", "'nonce-" + nonce + "'", "'strict-dynamic'"}, o.ScriptSrc...)
		csp = []string{
			"default-src 'self'",
			"script-src " + strings.Join(script, " "),
			"style-src " + strings.Join(append([]string{"'self'"}, o.StyleSrc...), " "),
			"img-src " + strings.Join(append([]string{"'self'", "data:"}, o.ImgSrc...), " "),
			"connect-src " + strings.Join(append([]string{"'self'"}, o.ConnectSrc...), " "),
			"font-src " + strings.Join(append([]string{"'self'"}, o.FontSrc...), " "),
			"frame-src " + strings.Join(append([]string{"'none'"}, o.FrameSrc...), " "),
			"object-src 'none'", "base-uri 'none'", "form-action 'self'",
			"frame-ancestors " + strings.Join(anc, " "),
		}
		if len(o.FrameSrc) > 0 {
			csp[6] = "frame-src " + strings.Join(o.FrameSrc, " ")
		}
		if !o.NoUpgradeInsecure {
			csp = append(csp, "upgrade-insecure-requests")
		}
	}
	if o.ReportURI != "" {
		csp = append(csp, "report-uri "+o.ReportURI)
	}
	h.Set("Content-Security-Policy", strings.Join(csp, "; "))
	if o.HSTSMaxAge >= 0 {
		age := o.HSTSMaxAge
		if age == 0 {
			age = 63072000
		}
		v := "max-age=" + strconv.Itoa(age) + "; includeSubDomains"
		if o.HSTSPreload {
			v += "; preload"
		}
		h.Set("Strict-Transport-Security", v)
	}
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-Permitted-Cross-Domain-Policies", "none")
	return h, nonce, nil
}

func validCSPSource(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == ';' || r == ',' || r == 0x7f {
			return false
		}
	}
	return true
}

func validNonce(s string) bool {
	if len(s) < 16 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '+' || r == '/' || r == '=') {
			return false
		}
	}
	return true
}

// ApplyHeaders copies h into the response header, replacing existing values.
func ApplyHeaders(dst, h http.Header) {
	for k, v := range h {
		dst[k] = append([]string(nil), v...)
	}
}
