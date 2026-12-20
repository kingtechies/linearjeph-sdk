package lof

import (
	"errors"
	"strings"
	"sync"
	"time"
)

// dummyPINHash is a valid hash of a throwaway PIN, computed once. VerifyPINOrDummy burns the same scrypt work against
// it when an account does not exist, so response time does not reveal which accounts exist.
var (
	dummyOnce sync.Once
	dummyHash string
)

func dummy() string {
	dummyOnce.Do(func() { dummyHash, _ = HashPIN(randToken(12)) })
	return dummyHash
}

// VerifyPINOrDummy checks pin against stored in constant time. When stored is empty (no such account, or no PIN set)
// it still runs a full scrypt against a dummy hash and returns false, so "unknown account" and "wrong PIN" cost the same.
func VerifyPINOrDummy(pin, stored string) bool {
	if stored == "" {
		VerifyPIN(pin, dummy())
		return false
	}
	return VerifyPIN(pin, stored)
}

// ErrWeakPIN is returned by CheckPINStrength.
var ErrWeakPIN = errors.New("lof: PIN is too easy to guess")

var commonPINs = map[string]bool{
	"0000": true, "1111": true, "2222": true, "3333": true, "4444": true, "5555": true, "6666": true, "7777": true,
	"8888": true, "9999": true, "1234": true, "4321": true, "1212": true, "2580": true, "1004": true, "2000": true,
	"1122": true, "6969": true, "4200": true, "7777777": true, "123456": true, "654321": true, "000000": true,
	"111111": true, "121212": true, "112233": true, "159753": true, "696969": true, "123123": true, "123321": true,
	"654123": true, "789456": true, "147258": true, "258369": true, "102030": true, "112211": true,
}

// CheckPINStrength refuses 4 to 12 digit PINs that attackers try first: not all digits, a single repeated digit, a
// straight run up or down (1234, 8765), a repeated pair (1212, 123123), a short list of the most common PINs, and a
// date-looking 4 digit year (19xx or 20xx). hints (a birth year, the last 4 digits of the phone number) are refused too.
func CheckPINStrength(pin string, hints ...string) error {
	if len(pin) < 4 || len(pin) > 12 {
		return ErrWeakPIN
	}
	for _, r := range pin {
		if r < '0' || r > '9' {
			return ErrWeakPIN
		}
	}
	if commonPINs[pin] {
		return ErrWeakPIN
	}
	same, up, down := true, true, true
	for i := 1; i < len(pin); i++ {
		if pin[i] != pin[0] {
			same = false
		}
		if pin[i] != pin[i-1]+1 {
			up = false
		}
		if pin[i] != pin[i-1]-1 {
			down = false
		}
	}
	if same || up || down {
		return ErrWeakPIN
	}
	if len(pin)%2 == 0 {
		half := len(pin) / 2
		if pin[:half] == pin[half:] {
			return ErrWeakPIN
		}
	}
	if len(pin) == 4 && (strings.HasPrefix(pin, "19") || strings.HasPrefix(pin, "20")) {
		return ErrWeakPIN
	}
	for _, h := range hints {
		if h != "" && len(h) >= 4 && strings.Contains(h, pin) {
			return ErrWeakPIN
		}
	}
	return nil
}

// PINLockout counts failed PIN attempts per key (account or device) and answers how long the key must wait, doubling
// from Base up to Max after Free failures. A success resets it. It is in-memory and bounded; keep a persistent copy of
// the same rule in your database for multi-instance services.
type PINLockout struct {
	Free int           // failures allowed without delay (default 3)
	Base time.Duration // first delay (default 30 s)
	Max  time.Duration // cap (default 24 h)
	// MaxKeys bounds memory (default 50000).
	MaxKeys int

	mu  sync.Mutex
	m   map[string]*lockEntry
	now func() time.Time
}

type lockEntry struct {
	fails int
	until time.Time
	last  time.Time
}

func (l *PINLockout) cfg() (int, time.Duration, time.Duration) {
	free, base, max := l.Free, l.Base, l.Max
	if free <= 0 {
		free = 3
	}
	if base <= 0 {
		base = 30 * time.Second
	}
	if max <= 0 {
		max = 24 * time.Hour
	}
	return free, base, max
}

func (l *PINLockout) nowT() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// Blocked returns how long key must still wait (0 when it may try now).
func (l *PINLockout) Blocked(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.m[key]
	if e == nil {
		return 0
	}
	if d := e.until.Sub(l.nowT()); d > 0 {
		return d
	}
	return 0
}

// Fail records a failed attempt and returns the wait now imposed.
func (l *PINLockout) Fail(key string) time.Duration {
	free, base, max := l.cfg()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]*lockEntry{}
	}
	now := l.nowT()
	e := l.m[key]
	if e == nil {
		mk := l.MaxKeys
		if mk <= 0 {
			mk = 50000
		}
		if len(l.m) >= mk {
			for k, v := range l.m {
				if now.After(v.until) && now.Sub(v.last) > time.Hour {
					delete(l.m, k)
				}
			}
			for k := range l.m {
				if len(l.m) < mk {
					break
				}
				delete(l.m, k)
			}
		}
		e = &lockEntry{}
		l.m[key] = e
	}
	e.fails++
	e.last = now
	if e.fails <= free {
		return 0
	}
	d := base
	for i := free + 1; i < e.fails && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	e.until = now.Add(d)
	return d
}

// Reset clears key after a successful sign-in.
func (l *PINLockout) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, key)
}

// CheckAndVerify is the whole flow: refuse while locked (without doing any scrypt work), verify in constant time with
// the dummy-hash defence, and record the outcome. wait is non-zero when the key is locked or has just been locked.
func (l *PINLockout) CheckAndVerify(key, pin, stored string) (ok bool, wait time.Duration) {
	if d := l.Blocked(key); d > 0 {
		return false, d
	}
	if VerifyPINOrDummy(pin, stored) {
		l.Reset(key)
		return true, 0
	}
	return false, l.Fail(key)
}
