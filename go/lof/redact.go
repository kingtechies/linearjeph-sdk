package lof

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
)

// RedactedValue replaces anything the redacting handler removes.
const RedactedValue = "[REDACTED]"

// Long names match as substrings ("user_password", "x-authorization"); short ones only as whole words, so "pin" does
// not hit "mapping" and "nin" does not hit "dinner".
var sensitiveSubstrings = []string{
	"password", "passwd", "secret", "token", "authorization", "cookie", "api_key", "apikey", "bvn", "msisdn", "phone",
	"email", "account_number", "account_no", "accountnumber", "nuban", "cvv", "cvc", "date_of_birth", "otp", "passcode",
	"private_key", "signature", "address",
}

var sensitiveWords = map[string]bool{"pin": true, "pan": true, "card": true, "nin": true, "ljk": true, "dob": true}

var (
	reLJKey   = regexp.MustCompile(`\blj[kp]_[A-Za-z0-9_\-]{8,}`)
	reBearer  = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}`)
	reJWT     = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*`)
	reEmail   = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	reDigits  = regexp.MustCompile(`\b\d[\d \-]{9,22}\d\b`)
	rePhoneNG = regexp.MustCompile(`(?:\+?234|\b0)[789][01]\d{8}\b`)
	reWhsec   = regexp.MustCompile(`\bwhsec_[A-Za-z0-9]{8,}|\blofbk_[A-Za-z0-9_\-]{20,}`)
)

// RedactString removes what must never reach a log from free text: ljk_/ljp_ API keys, webhook and bundle secrets,
// Bearer/Basic credentials, JWTs, emails, Nigerian phone numbers, runs of 10 to 19 digits (BVN and NIN are 11, NUBAN
// is 10, card numbers are 13 to 19; the digits are removed whether or not they pass a check, because logs are the
// wrong place for any of them). lofh1_ identifier tokens are kept: they are one-way and meant to be loggable.
func RedactString(s string) string {
	if s == "" {
		return s
	}
	s = reLJKey.ReplaceAllString(s, RedactedValue)
	s = reWhsec.ReplaceAllString(s, RedactedValue)
	s = reJWT.ReplaceAllString(s, RedactedValue)
	s = reBearer.ReplaceAllString(s, "$1 "+RedactedValue)
	s = reEmail.ReplaceAllString(s, RedactedValue)
	s = rePhoneNG.ReplaceAllString(s, RedactedValue)
	s = reDigits.ReplaceAllStringFunc(s, func(m string) string {
		n := 0
		for _, r := range m {
			if r >= '0' && r <= '9' {
				n++
			}
		}
		if n >= 10 && n <= 19 {
			return RedactedValue
		}
		return m
	})
	return s
}

func sensitiveKey(k string) bool {
	k = strings.ToLower(k)
	for _, s := range sensitiveSubstrings {
		if strings.Contains(k, s) {
			return true
		}
	}
	for _, w := range strings.FieldsFunc(k, func(r rune) bool { return r == '_' || r == '-' || r == '.' || r == ' ' }) {
		if sensitiveWords[w] {
			return true
		}
	}
	return false
}

// RedactHandler wraps another slog.Handler and removes PII and secrets before anything is written: values whose key
// looks sensitive (password, pin, token, bvn, nin, phone, email, account_number, card, authorization ...) are replaced
// whole, and every other string (messages, attributes, errors) goes through RedactString. Groups are walked.
type RedactHandler struct {
	next slog.Handler
}

// NewRedactHandler wraps next.
func NewRedactHandler(next slog.Handler) *RedactHandler { return &RedactHandler{next: next} }

// Enabled implements slog.Handler.
func (h *RedactHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

// Handle implements slog.Handler.
func (h *RedactHandler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, RedactString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(redactAttr(a))
		return true
	})
	return h.next.Handle(ctx, nr)
}

// WithAttrs implements slog.Handler.
func (h *RedactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = redactAttr(a)
	}
	return &RedactHandler{next: h.next.WithAttrs(out)}
}

// WithGroup implements slog.Handler.
func (h *RedactHandler) WithGroup(name string) slog.Handler {
	return &RedactHandler{next: h.next.WithGroup(name)}
}

func redactAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if sensitiveKey(a.Key) && a.Value.Kind() != slog.KindGroup {
		return slog.String(a.Key, RedactedValue)
	}
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, RedactString(a.Value.String()))
	case slog.KindGroup:
		g := a.Value.Group()
		out := make([]any, len(g))
		for i, x := range g {
			out[i] = redactAttr(x)
		}
		return slog.Group(a.Key, out...)
	case slog.KindAny:
		switch v := a.Value.Any().(type) {
		case error:
			return slog.String(a.Key, RedactString(v.Error()))
		case interface{ String() string }:
			return slog.String(a.Key, RedactString(v.String()))
		case []byte:
			return slog.String(a.Key, RedactedValue)
		default:
			return slog.String(a.Key, RedactString(slogFmt(v)))
		}
	}
	return a
}

func slogFmt(v any) string {
	return slog.AnyValue(v).String()
}
