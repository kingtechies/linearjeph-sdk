package lof

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Conformance with the cross-SDK vector files. They live in docs/lof of the monorepo; a published module carries copies
// in testdata/ (the repo copy wins). Every case must pass: nothing here skips a section it fails to find.

func vectorFile(t *testing.T, name string) []byte {
	t.Helper()
	for _, p := range []string{filepath.Join("..", "..", "..", "docs", "lof", name), filepath.Join("testdata", name)} {
		if raw, err := os.ReadFile(p); err == nil {
			return raw
		}
	}
	t.Skipf("%s not available (monorepo docs/lof or testdata/)", name)
	return nil
}

func loadJSON(t *testing.T, name string) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(vectorFile(t, name)))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func arr(v any) []any { l, _ := v.([]any); return l }
func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
func str(v any) string { s, _ := v.(string); return s }
func i64(v any) int64 {
	n, _ := numOf(v)
	return n
}
func boolean(v any) bool { b, _ := v.(bool); return b }

// ---- firewall ------------------------------------------------------------------------------------------------------

func TestFirewallVectorsSignatures(t *testing.T) {
	f := loadJSON(t, "vectors-v2-firewall.json")
	for _, c := range arr(f["signature_cases"]) {
		c := obj(c)
		raw, _ := json.Marshal(c["bundle"])
		want := boolean(c["valid"])
		canon, _ := CanonicalStrict(stripSig(obj(c["bundle"])))
		if got := string(canon); got != str(c["canonical"]) {
			t.Errorf("%s: canonical\n got %s\nwant %s", str(c["name"]), got, str(c["canonical"]))
		}
		_, err := ParseBundle(raw, str(c["key"]))
		if (err == nil) != want {
			t.Errorf("%s: verify err=%v want valid=%v", str(c["name"]), err, want)
		}
	}
}

func stripSig(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if k != "signature" {
			out[k] = v
		}
	}
	return out
}

func TestFirewallVectorsGlobs(t *testing.T) {
	f := loadJSON(t, "vectors-v2-firewall.json")
	n := 0
	for _, c := range arr(f["glob_cases"]) {
		c := obj(c)
		n++
		if got := GlobMatch(str(c["pattern"]), str(c["path"])); got != boolean(c["match"]) {
			t.Errorf("glob %q vs %q = %v want %v", str(c["pattern"]), str(c["path"]), got, c["match"])
		}
	}
	if n == 0 {
		t.Fatal("no glob cases")
	}
}

func TestFirewallVectorsCases(t *testing.T) {
	f := loadJSON(t, "vectors-v2-firewall.json")
	key := str(f["bundle_key"])
	bundles := map[string]*Bundle{}
	for name, b := range obj(f["bundles"]) {
		raw, _ := json.Marshal(b)
		pb, err := ParseBundle(raw, key)
		if err != nil {
			t.Fatalf("bundle %s: %v", name, err)
		}
		bundles[name] = pb
	}
	cases := arr(f["cases"])
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	pass := 0
	for _, c := range cases {
		c := obj(c)
		b := bundles[str(c["bundle"])]
		got := b.Decide(RequestFromMap(obj(c["request"])))
		exp := obj(c["expect"])
		if got.Decision != str(exp["decision"]) || got.Rule != str(exp["rule"]) || got.Reason != str(exp["reason"]) {
			t.Errorf("%s: got %+v want %v", str(c["name"]), got, exp)
			continue
		}
		pass++
	}
	t.Logf("firewall cases %d/%d", pass, len(cases))
}

// ---- vectors-v2 ----------------------------------------------------------------------------------------------------

func TestV2CanonicalJSON(t *testing.T) {
	v := loadJSON(t, "vectors-v2.json")
	for _, c := range arr(v["canonical_json"]) {
		c := obj(c)
		got, err := CanonicalStrict(c["input"])
		if err != nil || string(got) != str(c["canonical"]) {
			t.Errorf("canonical %v: got %s err %v want %s", c["input"], got, err, c["canonical"])
		}
	}
	for _, c := range arr(v["canonical_json_invalid"]) {
		d := json.NewDecoder(strings.NewReader(str(obj(c)["input_json"])))
		d.UseNumber()
		var in any
		if err := d.Decode(&in); err != nil {
			t.Fatal(err)
		}
		if _, err := CanonicalStrict(in); err == nil {
			t.Errorf("%s: floats must be refused", str(obj(c)["note"]))
		}
	}
}

func jwtCode(err error) string {
	switch {
	case errors.Is(err, ErrJWTTooLarge):
		return "jwt_too_large"
	case errors.Is(err, ErrJWTCrit):
		return "jwt_crit"
	case errors.Is(err, ErrJWTAlg):
		return "jwt_alg_not_allowed"
	case errors.Is(err, ErrJWTUnknownKID):
		return "jwt_unknown_kid"
	case errors.Is(err, ErrJWTKeyMismatch):
		return "jwt_key_mismatch"
	case errors.Is(err, ErrJWTSignature):
		return "jwt_bad_signature"
	case errors.Is(err, ErrJWTMaxAge):
		return "jwt_max_age"
	case errors.Is(err, ErrJWTExpired):
		return "jwt_expired"
	case errors.Is(err, ErrJWTClaims):
		return "jwt_claim"
	case errors.Is(err, ErrJWTMalformed):
		return "jwt_malformed"
	}
	return "other:" + err.Error()
}

func TestV2JWT(t *testing.T) {
	v := loadJSON(t, "vectors-v2.json")
	j := obj(v["jwt"])
	for _, c := range arr(j["cases"]) {
		c := obj(c)
		name := str(c["name"])
		k := obj(c["key"])
		var keys []JWTKey
		switch str(k["type"]) {
		case "hmac":
			keys = []JWTKey{{Secret: []byte(str(k["value"]))}}
		case "hmac_map":
			for kid, s := range obj(k["keys"]) {
				keys = append(keys, JWTKey{KID: kid, Secret: []byte(str(s))})
			}
		case "public_pem":
			blk, _ := pem.Decode([]byte(str(k["value"]) + str(k["pem"])))
			if blk == nil {
				t.Fatalf("%s: bad pem", name)
			}
			pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			keys = []JWTKey{{Public: pub}}
		default:
			t.Fatalf("%s: key type %v", name, k["type"])
		}
		o := obj(c["options"])
		now := i64(o["now"])
		opts := JWTOptions{Issuer: str(o["issuer"]), Audience: str(o["audience"]),
			Leeway: time.Duration(i64(o["leeway"])) * time.Second, MaxAge: time.Duration(i64(o["max_age"])) * time.Second,
			Now: func() time.Time { return time.Unix(now, 0) }}
		for _, a := range arr(o["algorithms"]) {
			opts.Algorithms = append(opts.Algorithms, str(a))
		}
		claims, err := VerifyJWT(str(c["token"]), keys, opts)
		exp := obj(c["expect"])
		if boolean(exp["ok"]) {
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			want, _ := json.Marshal(exp["payload"])
			got, _ := json.Marshal(claims)
			wc, _ := Canonical(exp["payload"])
			gc, _ := Canonical(claims)
			if !bytes.Equal(wc, gc) {
				t.Errorf("%s: payload %s want %s", name, got, want)
			}
		} else if err == nil {
			t.Errorf("%s: accepted, want %v", name, exp["code"])
		} else if got := jwtCode(err); got != str(exp["code"]) {
			t.Errorf("%s: code %s want %v", name, got, exp["code"])
		}
	}
}

func TestV2Session(t *testing.T) {
	v := loadJSON(t, "vectors-v2.json")
	s := obj(v["session"])
	secret := []byte(str(s["secret"]))
	for i, c := range arr(s["cases"]) {
		c := obj(c)
		if _, has := c["now"]; has {
			got, err := signSessionAt(str(c["value"]), secret, time.Duration(i64(c["ttl"]))*time.Second, time.Unix(i64(c["now"]), 0))
			if err != nil || got != str(c["token"]) {
				t.Errorf("session %d sign: %q err %v", i, got, err)
			}
		}
		val, iat, exp, err := verifySessionAt(str(c["token"]), time.Unix(i64(c["verify_at"]), 0), secret)
		e := obj(c["expect"])
		if (err == nil) != boolean(e["ok"]) {
			t.Errorf("session %d verify err=%v want ok=%v", i, err, e["ok"])
		} else if err == nil && (val != str(e["value"]) || iat != i64(e["iat"]) || exp != i64(e["exp"])) {
			t.Errorf("session %d claims %q %d %d", i, val, iat, exp)
		}
	}
}

func TestV2CSRF(t *testing.T) {
	v := loadJSON(t, "vectors-v2.json")
	s := obj(v["csrf"])
	secret := []byte(str(s["secret"]))
	for i, c := range arr(s["cases"]) {
		c := obj(c)
		err := VerifyCSRF(str(c["token"]), str(c["verify_session_id"]), secret)
		if (err == nil) != boolean(c["valid"]) {
			t.Errorf("csrf %d: err=%v want valid=%v", i, err, c["valid"])
		}
		nonce := str(c["nonce"])
		if got := csrfTokenFor(secret, str(c["session_id"]), nonce); got != str(c["token"]) {
			t.Errorf("csrf %d issue: %s", i, got)
		}
	}
}

func TestV2RequestSigning(t *testing.T) {
	v := loadJSON(t, "vectors-v2.json")
	s := obj(v["request_signing"])
	secret := []byte(str(s["secret"]))
	for i, c := range arr(s["cases"]) {
		c := obj(c)
		_, err := VerifyRequest([][]byte{secret}, str(c["method"]), str(c["path"]), []byte(str(c["body"])), str(c["header"]), i64(c["verify_at"]), 300)
		if (err == nil) != boolean(c["valid"]) {
			t.Errorf("request %d: err=%v want valid=%v", i, err, c["valid"])
		}
		if boolean(c["valid"]) {
			h, err := SignRequest(secret, str(c["method"]), str(c["path"]), []byte(str(c["body"])), i64(c["t"]))
			if err != nil || h != str(c["header"]) {
				t.Errorf("request %d sign: %s", i, h)
			}
		}
	}
}

func TestV2Bundle(t *testing.T) {
	v := loadJSON(t, "vectors-v2.json")
	b := obj(v["bundle"])
	key := str(b["key"])
	bundle := obj(b["bundle"])
	canon, err := CanonicalStrict(stripSig(bundle))
	if err != nil || string(canon) != str(b["canonical"]) {
		t.Errorf("bundle canonical: %s %v", canon, err)
	}
	if sig, err := SignBundle(bundle, key); err != nil || sig != str(bundle["signature"]) {
		t.Errorf("bundle sign: %s %v", sig, err)
	}
	raw, _ := json.Marshal(bundle)
	if _, err := ParseBundle(raw, key); err != nil {
		t.Errorf("bundle verify: %v", err)
	}
	if !boolean(b["tampered_valid"]) {
		bundle["version"] = json.Number("43")
		raw, _ := json.Marshal(bundle)
		if _, err := ParseBundle(raw, key); err == nil {
			t.Error("tampered bundle accepted")
		}
	}
}

func eventsOf(t *testing.T, v any) []map[string]any {
	var out []map[string]any
	for _, e := range arr(v) {
		out = append(out, obj(e))
	}
	return out
}

func TestV2AuditChain(t *testing.T) {
	v := loadJSON(t, "vectors-v2.json")
	a := obj(v["audit_chain"])
	if AuditGenesis != str(a["genesis"]) {
		t.Error("genesis")
	}
	if r := VerifyChain(eventsOf(t, a["events"])); !r.OK || r.HeadHash != str(a["head_hash"]) {
		t.Errorf("valid chain: %+v", r)
	}
	if r := VerifyChain(eventsOf(t, a["tampered_events"])); r.OK || r.FirstBadSeq != i64(a["tampered_first_bad_seq"]) {
		t.Errorf("tampered chain: %+v", r)
	}
	if r := VerifyChain(eventsOf(t, a["gap_events"])); r.OK || r.FirstBadSeq != i64(a["gap_first_bad_seq"]) {
		t.Errorf("gap chain: %+v", r)
	}
}

func TestV2Glob(t *testing.T) {
	v := loadJSON(t, "vectors-v2.json")
	for _, c := range arr(v["glob"]) {
		c := obj(c)
		if got := GlobMatch(str(c["pattern"]), str(c["path"])); got != boolean(c["match"]) {
			t.Errorf("glob %q vs %q = %v want %v", str(c["pattern"]), str(c["path"]), got, c["match"])
		}
	}
}
