// Package lof is the LOF (Layers of Fintech) toolkit: identifier tokens, masking, integer-kobo money, NUBAN check
// digits and standard-crypto helpers (PIN hashing, webhook verification, AES-256-GCM sealing). Standard library only.
// Raw BVN, NIN, phone, email and account numbers never need to leave your system: send tokens instead.
package lof

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

// ErrInvalid is wrapped by every identifier that fails normalisation.
var ErrInvalid = errors.New("lof: invalid identifier")

var (
	accountRe = regexp.MustCompile(`^(\d{3}|\d{6})[:/-](\d{10})$`)
	nonDigit  = regexp.MustCompile(`\D+`)
)

func invalid(kind, why string) error {
	return fmt.Errorf("%w: %s: %s", ErrInvalid, kind, why)
}

func digits(s string) string { return nonDigit.ReplaceAllString(s, "") }

// Normalize returns the canonical form of value for kind (bvn, nin, phone, email, account, device, ip).
func Normalize(kind, value string) (string, error) {
	switch kind {
	case "bvn", "nin":
		d := digits(value)
		if len(d) != 11 {
			return "", invalid(kind, "must be 11 digits")
		}
		return d, nil
	case "phone":
		d := digits(value)
		switch {
		case len(d) == 11 && d[0] == '0':
			d = "234" + d[1:]
		case len(d) == 10 && (d[0] == '7' || d[0] == '8' || d[0] == '9'):
			d = "234" + d
		}
		if len(d) != 13 || !strings.HasPrefix(d, "234") {
			return "", invalid(kind, "not a Nigerian phone number")
		}
		return d, nil
	case "email":
		s := strings.ToLower(strings.TrimSpace(value))
		if strings.Count(s, "@") != 1 {
			return "", invalid(kind, "needs exactly one @")
		}
		at := strings.IndexByte(s, '@')
		local, domain := s[:at], s[at+1:]
		if i := strings.IndexByte(local, '+'); i >= 0 {
			local = local[:i]
		}
		if domain == "googlemail.com" {
			domain = "gmail.com"
		}
		if domain == "gmail.com" {
			local = strings.ReplaceAll(local, ".", "")
		}
		if local == "" || !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
			return "", invalid(kind, "not an email address")
		}
		return local + "@" + domain, nil
	case "account":
		m := accountRe.FindStringSubmatch(strings.TrimSpace(value))
		if m == nil {
			return "", invalid(kind, "expected bank:nuban with a 3 or 6 digit bank code and 10 digit account")
		}
		return strings.Repeat("0", 6-len(m[1])) + m[1] + ":" + m[2], nil
	case "device":
		s := strings.TrimSpace(value)
		if n := utf8.RuneCountInString(s); n < 1 || n > 256 {
			return "", invalid(kind, "must be 1 to 256 characters")
		}
		return s, nil
	case "ip":
		a, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || a.Zone() != "" {
			return "", invalid(kind, "not an IP address")
		}
		return a.String(), nil
	}
	return "", invalid(kind, "unknown kind")
}

// Tokenize returns "lofh1_" + hex(SHA-256("lof:v1:" + kind + ":" + normalized)).
func Tokenize(kind, value string) (string, error) {
	n, err := Normalize(kind, value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte("lof:v1:" + kind + ":" + n))
	return "lofh1_" + hex.EncodeToString(sum[:]), nil
}

// Mask hides most of an identifier for display: bvn/nin 222*****678, phone +234803****567, email a***@example.ng,
// account 012****789. Only these kinds can be masked.
func Mask(kind, value string) (string, error) {
	switch kind {
	case "bvn", "nin":
		n, err := Normalize(kind, value)
		if err != nil {
			return "", err
		}
		return n[:3] + "*****" + n[8:], nil
	case "phone":
		n, err := Normalize(kind, value)
		if err != nil {
			return "", err
		}
		return "+" + n[:6] + "****" + n[10:], nil
	case "email":
		if _, err := Normalize(kind, value); err != nil {
			return "", err
		}
		s := strings.ToLower(strings.TrimSpace(value))
		at := strings.IndexByte(s, '@')
		r, _ := utf8.DecodeRuneInString(s)
		return string(r) + "***" + s[at:], nil
	case "account":
		n, err := Normalize(kind, value)
		if err != nil {
			return "", err
		}
		a := n[7:]
		return a[:3] + "****" + a[7:], nil
	}
	return "", invalid(kind, "cannot be masked")
}
