package lof

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// ---- PIN helpers ---------------------------------------------------------------------------------------------------

func TestVerifyPINOrDummy(t *testing.T) {
	h, _ := HashPIN("482913")
	if !VerifyPINOrDummy("482913", h) || VerifyPINOrDummy("482914", h) {
		t.Fatal("verify")
	}
	if VerifyPINOrDummy("482913", "") {
		t.Fatal("empty stored hash must never verify")
	}
}

func TestVerifyPINOrDummyCostsTheSameForUnknownAccounts(t *testing.T) {
	h, _ := HashPIN("482913")
	t0 := time.Now()
	VerifyPIN("000000", h)
	known := time.Since(t0)
	t0 = time.Now()
	VerifyPINOrDummy("000000", "")
	unknown := time.Since(t0)
	// Both run one scrypt; allow a wide band for CI noise but refuse "instant" for the unknown path.
	if unknown < known/4 {
		t.Fatalf("unknown-account path too cheap: %v vs %v", unknown, known)
	}
}

func TestCheckPINStrength(t *testing.T) {
	weak := []string{"", "123", "1234", "4321", "0000", "7777", "1212", "123123", "2580", "1999", "2024", "12a456", "123456789012345",
		"9876", "5555555", "456456", "246810x"}
	for _, p := range weak {
		if CheckPINStrength(p) == nil {
			t.Errorf("%q accepted", p)
		}
	}
	for _, p := range []string{"4829", "739105", "81520463", "3917"} {
		if err := CheckPINStrength(p); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
	if CheckPINStrength("4829", "tel 0803124829") == nil {
		t.Error("PIN equal to the phone suffix accepted")
	}
	if !errors.Is(CheckPINStrength("1234"), ErrWeakPIN) {
		t.Error("error type")
	}
}

func TestPINLockoutEscalates(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := &PINLockout{Free: 2, Base: time.Minute, Max: 10 * time.Minute, now: func() time.Time { return now }}
	if l.Fail("u") != 0 || l.Fail("u") != 0 {
		t.Fatal("free attempts delayed")
	}
	if d := l.Fail("u"); d != time.Minute {
		t.Fatal(d)
	}
	if d := l.Fail("u"); d != 2*time.Minute {
		t.Fatal(d)
	}
	for i := 0; i < 10; i++ {
		l.Fail("u")
	}
	if d := l.Fail("u"); d != 10*time.Minute {
		t.Fatal("cap not applied", d)
	}
	if l.Blocked("u") != 10*time.Minute || l.Blocked("other") != 0 {
		t.Fatal("blocked")
	}
	now = now.Add(11 * time.Minute)
	if l.Blocked("u") != 0 {
		t.Fatal("lock did not expire")
	}
	l.Reset("u")
	if l.Fail("u") != 0 {
		t.Fatal("reset")
	}
}

func TestPINLockoutCheckAndVerify(t *testing.T) {
	h, _ := HashPIN("482913")
	l := &PINLockout{Free: 1, Base: time.Minute}
	if ok, w := l.CheckAndVerify("u", "000000", h); ok || w != 0 {
		t.Fatal(ok, w)
	}
	if ok, w := l.CheckAndVerify("u", "000001", h); ok || w != time.Minute {
		t.Fatal(ok, w)
	}
	// Locked: even the correct PIN is refused without being checked.
	if ok, w := l.CheckAndVerify("u", "482913", h); ok || w <= 0 {
		t.Fatal("correct PIN accepted during lockout", ok, w)
	}
	l.Reset("u")
	if ok, _ := l.CheckAndVerify("u", "482913", h); !ok {
		t.Fatal("correct PIN refused")
	}
}

func TestPINLockoutBounded(t *testing.T) {
	l := &PINLockout{MaxKeys: 20}
	for i := 0; i < 200; i++ {
		l.Fail(strings.Repeat("k", i%9) + string(rune('A'+i%26)) + string(rune('a'+i/26)))
	}
	if len(l.m) > 20 {
		t.Fatal(len(l.m))
	}
}

// ---- slog redaction ------------------------------------------------------------------------------------------------

func logTo(f func(l *slog.Logger)) string {
	var b bytes.Buffer
	l := slog.New(NewRedactHandler(slog.NewJSONHandler(&b, &slog.HandlerOptions{})))
	f(l)
	return b.String()
}

func TestRedactByKey(t *testing.T) {
	out := logTo(func(l *slog.Logger) {
		l.Info("login", "user_password", "hunter2", "bvn", "22212345678", "Authorization", "Bearer abcdefghijkl", "pin", "4829",
			"account_number", "0123456789", "phone", "08031234567", "email", "a@b.ng", "request_id", "req-1", "amount_kobo", 500)
	})
	for _, leak := range []string{"hunter2", "22212345678", "abcdefghijkl", "4829", "0123456789", "08031234567", "a@b.ng"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, "req-1") || !strings.Contains(out, `"amount_kobo":500`) {
		t.Fatal("non-sensitive fields were damaged:", out)
	}
}

func TestRedactByValueInMessagesAndErrors(t *testing.T) {
	out := logTo(func(l *slog.Logger) {
		l.Error("call failed for jane@example.com with key ljk_abcdef1234567890 and bvn 22212345678",
			"err", errors.New("dial 08031234567 refused"), "note", "card 4111 1111 1111 1111 declined")
	})
	for _, leak := range []string{"jane@example.com", "ljk_abcdef1234567890", "22212345678", "08031234567", "4111 1111 1111 1111"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q: %s", leak, out)
		}
	}
	if !strings.Contains(out, RedactedValue) {
		t.Fatal(out)
	}
}

func TestRedactGroupsWithAttrsAndKeepsTokens(t *testing.T) {
	var b bytes.Buffer
	l := slog.New(NewRedactHandler(slog.NewJSONHandler(&b, nil))).With("api_token", "xyz").WithGroup("req")
	tok, _ := Tokenize("bvn", "22212345678")
	l.Info("x", slog.Group("user", slog.String("email", "a@b.ng"), slog.String("ref", "u_9")), "ident", tok)
	out := b.String()
	if strings.Contains(out, "a@b.ng") || strings.Contains(out, "xyz") {
		t.Fatal(out)
	}
	if !strings.Contains(out, tok) || !strings.Contains(out, "u_9") {
		t.Fatal("one-way tokens and plain refs must stay loggable:", out)
	}
}

func TestRedactStringPatterns(t *testing.T) {
	cases := map[string]string{
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF": RedactedValue,
		"whsec_abcdef123456":                          RedactedValue,
		"call +2348031234567 now":                     "call " + RedactedValue + " now",
		"bearer abcdefgh12345678":                     "bearer " + RedactedValue,
		"order 12345 total 99":                        "order 12345 total 99",
		"version 1.5.0 at 2026-12-20":                 "version 1.5.0 at 2026-12-20",
	}
	for in, want := range cases {
		if got := RedactString(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestSensitiveKeyWholeWords(t *testing.T) {
	for _, k := range []string{"pin", "user_pin", "card-number", "NIN", "ip_address", "X-Authorization"} {
		if !sensitiveKey(k) {
			t.Errorf("%s not sensitive", k)
		}
	}
	for _, k := range []string{"mapping", "dinner", "spinner", "scanner", "duration_ms", "count"} {
		if sensitiveKey(k) {
			t.Errorf("%s wrongly sensitive", k)
		}
	}
}

// ---- SQL money scanner -----------------------------------------------------------------------------------------------

func TestKoboScanIntegers(t *testing.T) {
	cases := []struct {
		in   any
		want Kobo
	}{{int64(1250), 1250}, {int(7), 7}, {int32(-3), -3}, {[]byte("98765"), 98765}, {"-42", -42}, {"+5", 5}, {"9223372036854775807", 9223372036854775807}}
	for _, c := range cases {
		var k Kobo
		if err := k.Scan(c.in); err != nil || k != c.want {
			t.Errorf("%v: %v %v", c.in, k, err)
		}
	}
}

func TestKoboRefusesFloatsAndJunk(t *testing.T) {
	for _, in := range []any{float64(12.5), float64(12), float32(1), "12.50", []byte("1e3"), "1E3", "12.0"} {
		var k Kobo
		if err := k.Scan(in); !errors.Is(err, ErrMoneyFloat) {
			t.Errorf("%v (%T): %v", in, in, err)
		}
	}
	for _, in := range []any{"", "abc", "12 ", "9223372036854775808", nil, true, time.Now()} {
		var k Kobo
		if err := k.Scan(in); err == nil {
			t.Errorf("%v accepted", in)
		}
	}
}

func TestKoboValueAndString(t *testing.T) {
	v, err := Kobo(1230).Value()
	if err != nil || v != int64(1230) {
		t.Fatal(v, err)
	}
	if Kobo(1230).String() != "12.30" || Kobo(1230).Int64() != 1230 {
		t.Fatal(Kobo(1230).String())
	}
}

func TestNullKobo(t *testing.T) {
	var n NullKobo
	if err := n.Scan(nil); err != nil || n.Valid {
		t.Fatal(err)
	}
	if err := n.Scan(int64(5)); err != nil || !n.Valid || n.Kobo != 5 {
		t.Fatal(err)
	}
	if err := n.Scan(1.5); !errors.Is(err, ErrMoneyFloat) {
		t.Fatal(err)
	}
	if v, _ := (NullKobo{}).Value(); v != nil {
		t.Fatal("invalid must write NULL")
	}
	if v, _ := (NullKobo{Kobo: 9, Valid: true}).Value(); v != int64(9) {
		t.Fatal(v)
	}
}
