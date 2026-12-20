package lof

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var (
	hsSecret = []byte("0123456789abcdef0123456789abcdef")
	rsaKey   *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
	edPub    ed25519.PublicKey
	edPriv   ed25519.PrivateKey
)

func init() {
	rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, edPriv, _ = ed25519.GenerateKey(rand.Reader)
}

func claims(ttl time.Duration) map[string]any {
	return JWTClaims("https://iss", "user-1", "api", ttl, map[string]any{"role": "admin"})
}

func hsKey() JWTKey         { return JWTKey{KID: "k1", Secret: hsSecret} }
func rsKey() JWTKey         { return JWTKey{KID: "r1", Private: rsaKey} }
func esKey() JWTKey         { return JWTKey{KID: "e1", Private: ecKey} }
func edKey() JWTKey         { return JWTKey{KID: "d1", Private: edPriv} }
func pubOf(k JWTKey) JWTKey { return JWTKey{KID: k.KID, Public: k.Private.Public()} }

func TestJWTRoundTripAllAlgorithms(t *testing.T) {
	cases := []struct {
		alg      string
		sign, vf JWTKey
	}{
		{HS256, hsKey(), hsKey()},
		{RS256, rsKey(), pubOf(rsKey())},
		{ES256, esKey(), pubOf(esKey())},
		{EdDSA, edKey(), JWTKey{KID: "d1", Public: edPub}},
	}
	for _, c := range cases {
		tok, err := SignJWT(claims(time.Minute), c.sign, c.alg)
		if err != nil {
			t.Fatal(c.alg, err)
		}
		got, h, err := VerifyJWTHeader(tok, []JWTKey{c.vf}, JWTOptions{Algorithms: []string{c.alg}, Issuer: "https://iss", Audience: "api"})
		if err != nil || got["sub"] != "user-1" || got["role"] != "admin" || h.Alg != c.alg || h.Kid != c.sign.KID {
			t.Fatalf("%s: %v %v %+v", c.alg, got, err, h)
		}
	}
}

func TestJWTRejectsNoneInAnyCase(t *testing.T) {
	for _, alg := range []string{"none", "None", "NONE", "nOnE"} {
		h := b64.EncodeToString([]byte(`{"alg":"` + alg + `"}`))
		p := b64.EncodeToString([]byte(`{"exp":9999999999}`))
		for _, tok := range []string{h + "." + p + ".", h + "." + p + ".AAAA"} {
			if _, err := VerifyJWT(tok, []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}}); err == nil {
				t.Fatalf("alg %s accepted", alg)
			}
		}
	}
	if _, err := VerifyJWT("a.b.c", nil, JWTOptions{Algorithms: []string{"none"}}); err == nil {
		t.Fatal("none in the allowlist accepted")
	}
	if _, err := VerifyJWT("a.b.c", nil, JWTOptions{}); err == nil {
		t.Fatal("empty allowlist accepted")
	}
}

func TestJWTAlgNotInAllowlist(t *testing.T) {
	tok, _ := SignJWT(claims(time.Minute), hsKey(), HS256)
	_, err := VerifyJWT(tok, []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{RS256}})
	if !errors.Is(err, ErrJWTAlg) {
		t.Fatal(err)
	}
}

func TestJWTRSAPublicKeyAsHMACSecretConfusion(t *testing.T) {
	// The classic attack: sign HS256 with the RSA public key bytes as the secret and hope the verifier uses the
	// public key for HMAC. Our key types make that impossible, and an allowlist of RS256 refuses HS256 anyway.
	pub := pubOf(rsKey())
	forged, _ := SignJWT(claims(time.Minute), JWTKey{Secret: []byte(strings.Repeat("A", 64))}, HS256)
	if _, err := VerifyJWT(forged, []JWTKey{pub}, JWTOptions{Algorithms: []string{RS256}}); err == nil {
		t.Fatal("forged HS256 accepted for RS256 key")
	}
	if _, err := VerifyJWT(forged, []JWTKey{pub}, JWTOptions{Algorithms: []string{HS256, RS256}}); err == nil {
		t.Fatal("HS256 verified with a public key")
	}
}

func TestJWTKeyTypeMustMatchAlgorithm(t *testing.T) {
	tok, _ := SignJWT(claims(time.Minute), esKey(), ES256)
	if _, err := VerifyJWT(tok, []JWTKey{pubOf(rsKey())}, JWTOptions{Algorithms: []string{ES256}}); !errors.Is(err, ErrJWTKey) {
		t.Fatal("RSA key used for ES256:", err)
	}
	if _, err := VerifyJWT(tok, []JWTKey{{Secret: hsSecret}}, JWTOptions{Algorithms: []string{ES256}}); !errors.Is(err, ErrJWTKey) {
		t.Fatal("secret used for ES256:", err)
	}
	// An ambiguous key (secret and public together) is never used.
	amb := JWTKey{Secret: hsSecret, Public: &rsaKey.PublicKey}
	tok2, _ := SignJWT(claims(time.Minute), hsKey(), HS256)
	if _, err := VerifyJWT(tok2, []JWTKey{amb}, JWTOptions{Algorithms: []string{HS256}}); err == nil {
		t.Fatal("ambiguous key accepted")
	}
}

func TestJWTRejectsCrit(t *testing.T) {
	h := b64.EncodeToString([]byte(`{"alg":"HS256","crit":["exp"],"exp":1}`))
	p := b64.EncodeToString([]byte(`{"exp":9999999999}`))
	m := mac(hsSecret, "x")
	tok := h + "." + p + "." + b64.EncodeToString(m)
	if _, err := VerifyJWT(tok, []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}}); !errors.Is(err, ErrJWTCrit) {
		t.Fatal(err)
	}
}

func TestJWTOversizedAndMalformed(t *testing.T) {
	big := strings.Repeat("a", DefaultMaxTokenBytes+1)
	if _, err := VerifyJWT(big+".b.c", []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}}); !errors.Is(err, ErrJWTTooLarge) {
		t.Fatal(err)
	}
	for _, tok := range []string{"", "a", "a.b", "a.b.c.d", "..", "e30.e30.", "!!.e30.AA", "e30=.e30.AA"} {
		if _, err := VerifyJWT(tok, []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}}); err == nil {
			t.Fatalf("%q accepted", tok)
		}
	}
}

func TestJWTTamperedPayloadAndSignature(t *testing.T) {
	tok, _ := SignJWT(claims(time.Minute), hsKey(), HS256)
	p := strings.Split(tok, ".")
	evil := b64.EncodeToString([]byte(`{"sub":"admin","exp":9999999999}`))
	if _, err := VerifyJWT(p[0]+"."+evil+"."+p[2], []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}}); !errors.Is(err, ErrJWTSignature) {
		t.Fatal(err)
	}
	if _, err := VerifyJWT(p[0]+"."+p[1]+".AAAA", []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}}); !errors.Is(err, ErrJWTSignature) {
		t.Fatal(err)
	}
}

func TestJWTExpiryNbfIatLeeway(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	o := JWTOptions{Algorithms: []string{HS256}, Now: func() time.Time { return now }}
	mk := func(c map[string]any) string { tok, _ := SignJWT(c, hsKey(), HS256); return tok }
	if _, err := VerifyJWT(mk(map[string]any{"exp": now.Unix() - 1}), []JWTKey{hsKey()}, o); !errors.Is(err, ErrJWTExpired) {
		t.Fatal("expired accepted", err)
	}
	if _, err := VerifyJWT(mk(map[string]any{"exp": now.Unix() + 60, "nbf": now.Unix() + 30}), []JWTKey{hsKey()}, o); err == nil {
		t.Fatal("nbf in the future accepted")
	}
	o.Leeway = 45 * time.Second
	if _, err := VerifyJWT(mk(map[string]any{"exp": now.Unix() + 60, "nbf": now.Unix() + 30}), []JWTKey{hsKey()}, o); err != nil {
		t.Fatal("leeway not applied", err)
	}
	o.Leeway = time.Hour // capped at 60 s
	if _, err := VerifyJWT(mk(map[string]any{"exp": now.Unix() - 120}), []JWTKey{hsKey()}, o); err == nil {
		t.Fatal("leeway above 60 s honoured")
	}
	if _, err := VerifyJWT(mk(map[string]any{"sub": "x"}), []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}}); err == nil {
		t.Fatal("token without exp accepted")
	}
	if _, err := VerifyJWT(mk(map[string]any{"sub": "x"}), []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}, AllowNoExp: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyJWT(mk(map[string]any{"exp": "soon"}), []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}}); err == nil {
		t.Fatal("string exp accepted")
	}
}

func TestJWTMaxAge(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	o := JWTOptions{Algorithms: []string{HS256}, MaxAge: 10 * time.Minute, Now: func() time.Time { return now }}
	old, _ := SignJWT(map[string]any{"exp": now.Unix() + 3600, "iat": now.Unix() - 3600}, hsKey(), HS256)
	if _, err := VerifyJWT(old, []JWTKey{hsKey()}, o); err == nil {
		t.Fatal("old iat accepted")
	}
	noIat, _ := SignJWT(map[string]any{"exp": now.Unix() + 3600}, hsKey(), HS256)
	if _, err := VerifyJWT(noIat, []JWTKey{hsKey()}, o); err == nil {
		t.Fatal("missing iat accepted with MaxAge")
	}
	fut, _ := SignJWT(map[string]any{"exp": now.Unix() + 3600, "iat": now.Unix() + 3000}, hsKey(), HS256)
	if _, err := VerifyJWT(fut, []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}, Now: o.Now}); err == nil {
		t.Fatal("future iat accepted")
	}
}

func TestJWTIssuerAudience(t *testing.T) {
	tok, _ := SignJWT(map[string]any{"exp": time.Now().Unix() + 60, "iss": "a", "aud": []string{"x", "y"}}, hsKey(), HS256)
	ok := JWTOptions{Algorithms: []string{HS256}, Issuer: "a", Audience: "y"}
	if _, err := VerifyJWT(tok, []JWTKey{hsKey()}, ok); err != nil {
		t.Fatal(err)
	}
	for _, o := range []JWTOptions{{Algorithms: []string{HS256}, Issuer: "b"}, {Algorithms: []string{HS256}, Audience: "z"}} {
		if _, err := VerifyJWT(tok, []JWTKey{hsKey()}, o); err == nil {
			t.Fatalf("%+v accepted", o)
		}
	}
}

func TestJWTKidRotation(t *testing.T) {
	old := JWTKey{KID: "2026-11", Secret: []byte(strings.Repeat("o", 32))}
	cur := JWTKey{KID: "2026-12", Secret: []byte(strings.Repeat("n", 32))}
	keys := []JWTKey{cur, old}
	o := JWTOptions{Algorithms: []string{HS256}}
	t1, _ := SignJWT(claims(time.Minute), old, HS256)
	t2, _ := SignJWT(claims(time.Minute), cur, HS256)
	for _, tok := range []string{t1, t2} {
		if _, err := VerifyJWT(tok, keys, o); err != nil {
			t.Fatal(err)
		}
	}
	// Retire the old key: its tokens stop verifying.
	if _, err := VerifyJWT(t1, []JWTKey{cur}, o); err == nil {
		t.Fatal("retired key still accepted")
	}
	// A kid that names no key never falls back to another key.
	other := JWTKey{KID: "unknown", Secret: []byte(strings.Repeat("o", 32))}
	t3, _ := SignJWT(claims(time.Minute), other, HS256)
	if _, err := VerifyJWT(t3, keys, o); !errors.Is(err, ErrJWTKey) {
		t.Fatal(err)
	}
}

func TestJWTKeyPinnedAlgorithm(t *testing.T) {
	k := JWTKey{KID: "p", Alg: HS256, Secret: hsSecret}
	if _, err := SignJWT(claims(time.Minute), k, RS256); err == nil {
		t.Fatal("pinned key signed with another alg")
	}
	tok, _ := SignJWT(claims(time.Minute), k, HS256)
	if _, err := VerifyJWT(tok, []JWTKey{k}, JWTOptions{Algorithms: []string{HS256}}); err != nil {
		t.Fatal(err)
	}
}

func TestJWTWeakKeysRefused(t *testing.T) {
	if _, err := SignJWT(claims(time.Minute), JWTKey{Secret: []byte("short")}, HS256); err == nil {
		t.Fatal("short HMAC secret signed")
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := SignJWT(claims(time.Minute), JWTKey{Private: small}, RS256); err == nil {
		t.Fatal("1024-bit RSA signed")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := SignJWT(claims(time.Minute), JWTKey{Private: p384}, ES256); err == nil {
		t.Fatal("P-384 used for ES256")
	}
}

func TestJWTIgnoresKeyPointingHeaders(t *testing.T) {
	// jku/jwk/x5u must never be followed; a token whose header carries an embedded jwk is verified with our keys only.
	h := b64.EncodeToString([]byte(`{"alg":"HS256","jwk":{"kty":"oct","k":"AAAA"},"jku":"https://evil/keys"}`))
	p := b64.EncodeToString([]byte(`{"exp":9999999999}`))
	sig := b64.EncodeToString(mac([]byte("AAAA"), h+"."+p))
	if _, err := VerifyJWT(h+"."+p+"."+sig, []JWTKey{hsKey()}, JWTOptions{Algorithms: []string{HS256}}); err == nil {
		t.Fatal("embedded jwk honoured")
	}
}

func TestJWTES256SignatureShape(t *testing.T) {
	tok, _ := SignJWT(claims(time.Minute), esKey(), ES256)
	sig, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[2])
	if len(sig) != 64 {
		t.Fatal("ES256 signature must be 64 bytes r||s, got", len(sig))
	}
}

func TestJWTClaimsHelper(t *testing.T) {
	c := JWTClaims("i", "s", "", time.Hour, map[string]any{"sub": "evil", "k": 1})
	if c["sub"] != "s" || c["k"] != 1 || c["jti"] == "" {
		t.Fatal(c)
	}
	if _, has := c["aud"]; has {
		t.Fatal("empty aud written")
	}
	b, _ := json.Marshal(c)
	if !strings.Contains(string(b), `"exp"`) {
		t.Fatal(string(b))
	}
}
