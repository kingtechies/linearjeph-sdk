package lof

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
)

type vectors struct {
	Version  string `json:"version"`
	Tokenize []struct {
		Kind, Value, Normalized, Token string
	} `json:"tokenize"`
	TokenizeInvalid []struct{ Kind, Value string } `json:"tokenize_invalid"`
	MoneyParse      []struct {
		Input string
		Kobo  int64
	} `json:"money_parse"`
	MoneyParseInvalid []string `json:"money_parse_invalid"`
	MoneyFormat       []struct {
		Kobo int64
		Text string
	} `json:"money_format"`
	Allocate []struct {
		Total  int64
		Ratios []int64
		Parts  []int64
	} `json:"allocate"`
	FeeBps []struct {
		AmountKobo int64 `json:"amount_kobo"`
		Bps        int64
		FeeKobo    int64 `json:"fee_kobo"`
	} `json:"fee_bps"`
	Nuban []struct {
		BankCode string `json:"bank_code"`
		Account  string
		Valid    bool
	} `json:"nuban"`
	Webhook struct {
		Secret       string
		Body         string
		Timestamp    int64
		Header       string
		Now          int64
		ToleranceS   int64  `json:"tolerance_s"`
		Valid        bool   `json:"valid"`
		TamperedBody string `json:"tampered_body"`
		ExpiredNow   int64  `json:"expired_now"`
	} `json:"webhook"`
	Mask []struct{ Kind, Value, Masked string } `json:"mask"`
}

func load(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.Version != "lof-vectors/1" {
		t.Fatal("vectors version", v.Version)
	}
	return v
}

func TestVectorsTokenize(t *testing.T) {
	v := load(t)
	for _, c := range v.Tokenize {
		n, err := Normalize(c.Kind, c.Value)
		if err != nil || n != c.Normalized {
			t.Fatalf("%s %q: %q %v", c.Kind, c.Value, n, err)
		}
		tok, err := Tokenize(c.Kind, c.Value)
		if err != nil || tok != c.Token {
			t.Fatalf("%s %q: %q %v", c.Kind, c.Value, tok, err)
		}
	}
	for _, c := range v.TokenizeInvalid {
		if _, err := Tokenize(c.Kind, c.Value); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s %q accepted: %v", c.Kind, c.Value, err)
		}
	}
	if _, err := Tokenize("passport", "x"); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if _, err := Tokenize("device", strings.Repeat("a", 257)); err == nil {
		t.Fatal("long device accepted")
	}
	if _, err := Tokenize("email", "a@b@c.ng"); err == nil {
		t.Fatal("two @ accepted")
	}
	if _, err := Tokenize("email", "+x@example.ng"); err == nil {
		t.Fatal("empty local accepted")
	}
}

func TestVectorsMask(t *testing.T) {
	for _, c := range load(t).Mask {
		got, err := Mask(c.Kind, c.Value)
		if err != nil || got != c.Masked {
			t.Fatalf("%s: %q %v", c.Kind, got, err)
		}
	}
	if _, err := Mask("ip", "1.2.3.4"); err == nil {
		t.Fatal("ip masked")
	}
	if _, err := Mask("bvn", "12"); err == nil {
		t.Fatal("bad bvn masked")
	}
}

func TestVectorsMoney(t *testing.T) {
	v := load(t)
	for _, c := range v.MoneyParse {
		got, err := ParseMoney(c.Input)
		if err != nil || got != c.Kobo {
			t.Fatalf("%q: %d %v", c.Input, got, err)
		}
	}
	for _, in := range v.MoneyParseInvalid {
		if _, err := ParseMoney(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
	for _, c := range v.MoneyFormat {
		if got := FormatMoney(c.Kobo); got != c.Text {
			t.Fatalf("%d: %q", c.Kobo, got)
		}
	}
	for _, c := range v.Allocate {
		got, err := Allocate(c.Total, c.Ratios)
		if err != nil || len(got) != len(c.Parts) {
			t.Fatal(c, got, err)
		}
		for i := range got {
			if got[i] != c.Parts[i] {
				t.Fatalf("%v: %v", c, got)
			}
		}
	}
	for _, c := range v.FeeBps {
		got, err := FeeBps(c.AmountKobo, c.Bps)
		if err != nil || got != c.FeeKobo {
			t.Fatalf("%v: %d %v", c, got, err)
		}
	}
}

func TestMoneyChecked(t *testing.T) {
	if _, err := AddMoney(math.MaxInt64, 1); !errors.Is(err, ErrOverflow) {
		t.Fatal("add overflow", err)
	}
	if _, err := AddMoney(math.MinInt64, -1); !errors.Is(err, ErrOverflow) {
		t.Fatal("add underflow", err)
	}
	if _, err := SubMoney(math.MinInt64, 1); !errors.Is(err, ErrOverflow) {
		t.Fatal("sub underflow", err)
	}
	if _, err := SubMoney(math.MaxInt64, -1); !errors.Is(err, ErrOverflow) {
		t.Fatal("sub overflow", err)
	}
	if s, err := AddMoney(5, -7); err != nil || s != -2 {
		t.Fatal(s, err)
	}
	if s, err := SubMoney(5, 7); err != nil || s != -2 {
		t.Fatal(s, err)
	}
	if _, err := FeeBps(math.MaxInt64, 10000); err != nil {
		t.Fatal(err)
	}
	if _, err := FeeBps(math.MaxInt64, 20000); !errors.Is(err, ErrOverflow) {
		t.Fatal("fee overflow", err)
	}
	if _, err := FeeBps(-1, 10); err == nil {
		t.Fatal("negative amount")
	}
	if got := FormatMoney(math.MinInt64); got != "-92233720368547758.08" {
		t.Fatal(got)
	}
	if p, err := Allocate(-100, []int64{1, 1, 1}); err != nil || p[0] != -34 || p[1] != -33 {
		t.Fatal(p, err)
	}
	for _, bad := range [][]int64{{}, {0, 0}, {-1, 2}} {
		if _, err := Allocate(10, bad); err == nil {
			t.Fatal("bad ratios accepted", bad)
		}
	}
	if _, err := ParseMoney("99999999999999999999"); err == nil {
		t.Fatal("too long accepted")
	}
	if p, err := Allocate(math.MaxInt64, []int64{math.MaxInt64, math.MaxInt64}); err != nil || p[0]+p[1] != math.MaxInt64 {
		t.Fatal(p, err)
	}
}

func TestVectorsNuban(t *testing.T) {
	for _, c := range load(t).Nuban {
		if got := NubanValid(c.BankCode, c.Account); got != c.Valid {
			t.Fatalf("%v: %v", c, got)
		}
	}
	if d, err := NubanCheckDigit("058", "012345678"); err != nil || d != 5 {
		t.Fatal(d, err)
	}
	if _, err := NubanCheckDigit("58", "012345678"); err == nil {
		t.Fatal("2 digit bank accepted")
	}
	if _, err := NubanCheckDigit("058", "1234"); err == nil {
		t.Fatal("short serial accepted")
	}
}

func TestVectorsWebhook(t *testing.T) {
	w := load(t).Webhook
	body := []byte(w.Body)
	if VerifyWebhook(w.Secret, body, w.Header, w.Now, w.ToleranceS) != w.Valid {
		t.Fatal("valid case")
	}
	if VerifyWebhook(w.Secret, []byte(w.TamperedBody), w.Header, w.Now, w.ToleranceS) {
		t.Fatal("tampered body accepted")
	}
	if VerifyWebhook(w.Secret, body, w.Header, w.ExpiredNow, w.ToleranceS) {
		t.Fatal("expired accepted")
	}
	if !VerifyWebhook(w.Secret, body, w.Header, w.Now, 0) {
		t.Fatal("default tolerance")
	}
	if VerifyWebhook("other", body, w.Header, w.Now, w.ToleranceS) {
		t.Fatal("wrong secret accepted")
	}
	for _, h := range []string{"", "t=1", "v1=abcd", "t=x,v1=00", "garbage"} {
		if VerifyWebhook(w.Secret, body, h, w.Now, w.ToleranceS) {
			t.Fatalf("bad header %q accepted", h)
		}
	}
}

func TestHashPIN(t *testing.T) {
	h, err := HashPIN("482913")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(h, "$")
	if len(parts) != 6 || parts[0] != "scrypt" || parts[1] != "32768" || parts[2] != "8" || parts[3] != "1" {
		t.Fatal(h)
	}
	if !VerifyPIN("482913", h) || VerifyPIN("482914", h) {
		t.Fatal("verify")
	}
	h2, _ := HashPIN("482913")
	if h == h2 {
		t.Fatal("salt reused")
	}
	for _, bad := range []string{"", "scrypt$1$2", "bcrypt$32768$8$1$AA==$AA==", "scrypt$x$8$1$AA==$AA==", "scrypt$32768$8$1$!!$AA=="} {
		if VerifyPIN("482913", bad) {
			t.Fatalf("%q accepted", bad)
		}
	}
	// a hash produced by Ruby OpenSSL::KDF.scrypt / Python hashlib.scrypt for the same parameters verifies here
	const foreign = "scrypt$32768$8$1$AAECAwQFBgcICQoLDA0ODw==$nVLvyZ/xcAN+KOEMCAg5u24AE/jSn9gzcXDiYRs0mi8="
	if !VerifyPIN("482913", foreign) {
		t.Fatal("cross-language hash rejected")
	}
}

func TestSealOpen(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	s, err := Seal(key, []byte("bvn:22212345678"), []byte("user-1"))
	if err != nil || !strings.HasPrefix(s, "lofe1.") || strings.Count(s, ".") != 2 {
		t.Fatal(s, err)
	}
	pt, err := Open(key, s, []byte("user-1"))
	if err != nil || string(pt) != "bvn:22212345678" {
		t.Fatal(pt, err)
	}
	if _, err := Open(key, s, []byte("user-2")); err == nil {
		t.Fatal("wrong aad accepted")
	}
	if _, err := Open(bytes.Repeat([]byte{8}, 32), s, []byte("user-1")); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := Open(key, s[:len(s)-4], nil); err == nil {
		t.Fatal("truncated accepted")
	}
	if _, err := Open(key, "nope", nil); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := Seal(key[:16], []byte("x"), nil); err == nil {
		t.Fatal("short key accepted")
	}
	s2, _ := Seal(key, []byte("x"), nil)
	s3, _ := Seal(key, []byte("x"), nil)
	if s2 == s3 {
		t.Fatal("nonce reused")
	}
}
