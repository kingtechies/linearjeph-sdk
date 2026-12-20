package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

// StoredResponse is what the idempotency middleware keeps to replay.
type StoredResponse struct {
	Status      int
	ContentType string
	Location    string
	Body        []byte
	Truncated   bool // the body was larger than the store limit and is not kept
}

// IdempotencyState is the answer of IdempotencyStore.Begin.
type IdempotencyState int

const (
	IdemNew      IdempotencyState = iota // first request with this key: run the handler
	IdemInFlight                         // the same key is still being processed
	IdemDone                             // finished: replay Stored
	IdemMismatch                         // the key was used with a different request
)

// IdempotencyStore is pluggable (Redis, SQL). Begin must be atomic.
type IdempotencyStore interface {
	Begin(key, fingerprint string, ttl time.Duration) (IdempotencyState, StoredResponse, error)
	Complete(key string, resp StoredResponse, ttl time.Duration) error
	Abort(key string) error
}

// MemoryIdempotencyStore is a bounded in-memory store for single-process services and tests.
type MemoryIdempotencyStore struct {
	mu  sync.Mutex
	m   map[string]*idemEntry
	max int
	now func() time.Time
}

type idemEntry struct {
	fp   string
	done bool
	resp StoredResponse
	exp  time.Time
}

// NewMemoryIdempotencyStore holds at most max keys (default 50000); when full it refuses new keys rather than evict a
// live one (evicting would let a payment run twice).
func NewMemoryIdempotencyStore(max int) *MemoryIdempotencyStore {
	if max <= 0 {
		max = 50000
	}
	return &MemoryIdempotencyStore{m: map[string]*idemEntry{}, max: max, now: time.Now}
}

// ErrIdempotencyStoreFull is returned by Begin when no key can be added.
var ErrIdempotencyStoreFull = errors.New("guard: idempotency store full")

// Begin implements IdempotencyStore.
func (s *MemoryIdempotencyStore) Begin(key, fp string, ttl time.Duration) (IdempotencyState, StoredResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if e, ok := s.m[key]; ok {
		if now.Before(e.exp) {
			switch {
			case e.fp != fp:
				return IdemMismatch, StoredResponse{}, nil
			case e.done:
				return IdemDone, e.resp, nil
			default:
				return IdemInFlight, StoredResponse{}, nil
			}
		}
		delete(s.m, key)
	}
	if len(s.m) >= s.max {
		for k, e := range s.m {
			if !now.Before(e.exp) {
				delete(s.m, k)
			}
		}
		if len(s.m) >= s.max {
			return IdemNew, StoredResponse{}, ErrIdempotencyStoreFull
		}
	}
	s.m[key] = &idemEntry{fp: fp, exp: now.Add(ttl)}
	return IdemNew, StoredResponse{}, nil
}

// Complete implements IdempotencyStore.
func (s *MemoryIdempotencyStore) Complete(key string, resp StoredResponse, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.m[key]; ok {
		e.done, e.resp, e.exp = true, resp, s.now().Add(ttl)
	}
	return nil
}

// Abort implements IdempotencyStore.
func (s *MemoryIdempotencyStore) Abort(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, key)
	return nil
}

// IdempotencyConfig configures Idempotency.
type IdempotencyConfig struct {
	Store      IdempotencyStore // default: bounded in-memory
	TTL        time.Duration    // default 24 h
	RequireKey bool             // 400 when an unsafe request has no Idempotency-Key
	MaxBody    int64            // request body hashed, default 1 MiB
	MaxStore   int              // response bytes kept for replay, default 1 MiB
	// Scope separates keys between callers (for example the account id), so two customers can use the same key text.
	Scope func(r *http.Request) string
}

func validIdemKey(k string) bool {
	if len(k) < 8 || len(k) > 128 {
		return false
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == ':') {
			return false
		}
	}
	return true
}

type captureWriter struct {
	http.ResponseWriter
	status    int
	buf       bytes.Buffer
	max       int
	truncated bool
	wrote     bool
}

func (c *captureWriter) WriteHeader(code int) {
	if !c.wrote {
		c.status, c.wrote = code, true
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *captureWriter) Write(b []byte) (int, error) {
	if !c.wrote {
		c.status, c.wrote = 200, true
	}
	if room := c.max - c.buf.Len(); room > 0 {
		if len(b) > room {
			c.buf.Write(b[:room])
			c.truncated = true
		} else {
			c.buf.Write(b)
		}
	} else if len(b) > 0 {
		c.truncated = true
	}
	return c.ResponseWriter.Write(b)
}

func (c *captureWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// Idempotency makes unsafe requests (POST, PUT, PATCH, DELETE) safe to retry: the first request carrying an
// Idempotency-Key runs, a repeat with the same key and the same request replays the stored answer (header
// Idempotent-Replay: true) without running the handler, a repeat while the first is still running gets 409 and
// Retry-After, and the same key with a different method, path or body gets 422. Server errors (5xx) and panics are not
// stored, so those can be retried and run again.
func Idempotency(cfg IdempotencyConfig) func(http.Handler) http.Handler {
	if cfg.Store == nil {
		cfg.Store = NewMemoryIdempotencyStore(0)
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 24 * time.Hour
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = 1 << 20
	}
	if cfg.MaxStore <= 0 {
		cfg.MaxStore = 1 << 20
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !unsafeMethod(r.Method) {
				next.ServeHTTP(w, r)
				return
			}
			k := r.Header.Get("Idempotency-Key")
			if k == "" {
				if cfg.RequireKey {
					idemErr(w, http.StatusBadRequest, "idempotency_key_required", "Send an Idempotency-Key header.")
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if !validIdemKey(k) {
				idemErr(w, http.StatusBadRequest, "idempotency_key_invalid", "Idempotency-Key must be 8 to 128 letters, digits, - _ . or :.")
				return
			}
			var body []byte
			if r.Body != nil && r.Body != http.NoBody {
				var err error
				body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, cfg.MaxBody))
				if err != nil {
					idemErr(w, http.StatusRequestEntityTooLarge, "body_too_large", "The request body is too large.")
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
			sum := sha256.Sum256(body)
			fp := r.Method + " " + r.URL.Path + "?" + r.URL.RawQuery + " " + hex.EncodeToString(sum[:])
			scope := ""
			if cfg.Scope != nil {
				scope = cfg.Scope(r)
			}
			key := scope + "\x00" + k
			st, stored, err := cfg.Store.Begin(key, fp, cfg.TTL)
			if err != nil {
				idemErr(w, http.StatusServiceUnavailable, "idempotency_unavailable", "Try again shortly.")
				return
			}
			switch st {
			case IdemInFlight:
				w.Header().Set("Retry-After", "1")
				idemErr(w, http.StatusConflict, "idempotency_in_progress", "A request with this key is still being processed.")
				return
			case IdemMismatch:
				idemErr(w, http.StatusUnprocessableEntity, "idempotency_key_reuse", "This Idempotency-Key was used with a different request.")
				return
			case IdemDone:
				if stored.Truncated {
					idemErr(w, http.StatusConflict, "idempotency_response_not_stored", "The first request finished but its response was too large to replay.")
					return
				}
				h := w.Header()
				if stored.ContentType != "" {
					h.Set("Content-Type", stored.ContentType)
				}
				if stored.Location != "" {
					h.Set("Location", stored.Location)
				}
				h.Set("Idempotent-Replay", "true")
				w.WriteHeader(stored.Status)
				_, _ = w.Write(stored.Body)
				return
			}
			cw := &captureWriter{ResponseWriter: w, status: 200, max: cfg.MaxStore}
			done := false
			defer func() {
				if done {
					return
				}
				_ = cfg.Store.Abort(key) // panic: let the client retry
			}()
			next.ServeHTTP(cw, r)
			done = true
			if cw.status >= 500 {
				_ = cfg.Store.Abort(key)
				return
			}
			_ = cfg.Store.Complete(key, StoredResponse{Status: cw.status, ContentType: cw.Header().Get("Content-Type"),
				Location: cw.Header().Get("Location"), Body: append([]byte(nil), cw.buf.Bytes()...), Truncated: cw.truncated}, cfg.TTL)
		})
	}
}

func idemErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "message": msg}})
}
