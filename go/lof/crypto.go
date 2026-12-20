package lof

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// PIN hashing parameters: scrypt N=2^15 r=8 p=1, 16 byte salt, 32 byte hash. Stored as
// scrypt$N$r$p$salt_b64$hash_b64 (standard base64 with padding). The Go standard library has no argon2id, and this
// SDK takes no dependencies, so Go always uses scrypt.
const (
	pinN       = 1 << 15
	pinR       = 8
	pinP       = 1
	pinSaltLen = 16
	pinHashLen = 32
)

// HashPIN hashes a PIN or password with scrypt and a fresh random salt.
func HashPIN(pin string) (string, error) {
	salt := make([]byte, pinSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h, err := scryptKey([]byte(pin), salt, pinN, pinR, pinP, pinHashLen)
	if err != nil {
		return "", err
	}
	return "scrypt$" + strconv.Itoa(pinN) + "$" + strconv.Itoa(pinR) + "$" + strconv.Itoa(pinP) + "$" +
		base64.StdEncoding.EncodeToString(salt) + "$" + base64.StdEncoding.EncodeToString(h), nil
}

// VerifyPIN checks a PIN against a stored hash in constant time. A malformed stored value is simply false.
func VerifyPIN(pin, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false
	}
	n, e1 := strconv.Atoi(parts[1])
	r, e2 := strconv.Atoi(parts[2])
	p, e3 := strconv.Atoi(parts[3])
	salt, e4 := base64.StdEncoding.DecodeString(parts[4])
	want, e5 := base64.StdEncoding.DecodeString(parts[5])
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || len(want) == 0 || n > pinN*4 || r > 16 || p > 4 {
		return false
	}
	got, err := scryptKey([]byte(pin), salt, n, r, p, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// VerifyWebhook checks a header of the form t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>. now is the current
// unix time in seconds (pass time.Now().Unix()); toleranceS defaults to 300 when zero or negative. It is true only for
// a matching signature inside the tolerance window.
func VerifyWebhook(secret string, body []byte, header string, now int64, toleranceS int64) bool {
	if toleranceS <= 0 {
		toleranceS = 300
	}
	var t int64
	var sigs []string
	haveT := false
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			x, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return false
			}
			t, haveT = x, true
		case "v1":
			sigs = append(sigs, v)
		}
	}
	if !haveT || len(sigs) == 0 {
		return false
	}
	d := now - t
	if d < 0 {
		d = -d
	}
	if d > toleranceS {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(t, 10) + "."))
	mac.Write(body)
	want := mac.Sum(nil)
	ok := false
	for _, s := range sigs {
		if got, err := hex.DecodeString(s); err == nil && hmac.Equal(got, want) {
			ok = true
		}
	}
	return ok
}

// Seal encrypts plaintext with AES-256-GCM under a 32 byte key and a fresh random 12 byte nonce. aad is bound to the
// ciphertext (may be nil). Output: lofe1.<nonce_b64>.<ciphertext+tag_b64>.
func Seal(key, plaintext, aad []byte) (string, error) {
	g, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := g.Seal(nil, nonce, plaintext, aad)
	return "lofe1." + base64.StdEncoding.EncodeToString(nonce) + "." + base64.StdEncoding.EncodeToString(ct), nil
}

// Open reverses Seal. It fails when the key, the aad or the data is wrong.
func Open(key []byte, sealed string, aad []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(sealed, ".")
	if len(parts) != 3 || parts[0] != "lofe1" {
		return nil, errors.New("lof: not a lofe1 value")
	}
	nonce, e1 := base64.StdEncoding.DecodeString(parts[1])
	ct, e2 := base64.StdEncoding.DecodeString(parts[2])
	if e1 != nil || e2 != nil || len(nonce) != g.NonceSize() {
		return nil, errors.New("lof: malformed sealed value")
	}
	pt, err := g.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("lof: cannot open sealed value")
	}
	return pt, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("lof: key must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
