package guard

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func slogDiscard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// ---- idempotency ---------------------------------------------------------------------------------------------------

func idemServer(t *testing.T, cfg IdempotencyConfig, h http.HandlerFunc) (http.Handler, *atomic.Int32) {
	var n atomic.Int32
	return Idempotency(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1); h(w, r) })), &n
}

func idemDo(h http.Handler, method, path, body, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func created(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Location", "/payments/1")
	w.WriteHeader(201)
	_, _ = w.Write([]byte(`{"id":"pay_1"}`))
}

func TestIdempotencyReplaysSameRequest(t *testing.T) {
	h, n := idemServer(t, IdempotencyConfig{}, created)
	w1 := idemDo(h, "POST", "/pay", `{"a":1}`, "key-12345678")
	w2 := idemDo(h, "POST", "/pay", `{"a":1}`, "key-12345678")
	if n.Load() != 1 {
		t.Fatal("handler ran", n.Load(), "times")
	}
	if w2.Code != 201 || w2.Body.String() != w1.Body.String() || w2.Header().Get("Idempotent-Replay") != "true" ||
		w2.Header().Get("Location") != "/payments/1" || w2.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %q %v", w2.Code, w2.Body.String(), w2.Header())
	}
	if w1.Header().Get("Idempotent-Replay") != "" {
		t.Fatal("first response flagged as replay")
	}
}

func TestIdempotencyKeyReuseWithDifferentRequestIs422(t *testing.T) {
	h, n := idemServer(t, IdempotencyConfig{}, created)
	idemDo(h, "POST", "/pay", `{"a":1}`, "key-12345678")
	for _, c := range []struct{ m, p, b string }{{"POST", "/pay", `{"a":2}`}, {"POST", "/pay2", `{"a":1}`}, {"PUT", "/pay", `{"a":1}`}, {"POST", "/pay?x=1", `{"a":1}`}} {
		if w := idemDo(h, c.m, c.p, c.b, "key-12345678"); w.Code != 422 {
			t.Errorf("%v: %d", c, w.Code)
		}
	}
	if n.Load() != 1 {
		t.Fatal("handler re-ran")
	}
}

func TestIdempotencyInFlightGets409(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	h, n := idemServer(t, IdempotencyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		created(w, r)
	})
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- idemDo(h, "POST", "/pay", "x", "key-inflight1") }()
	<-started
	w := idemDo(h, "POST", "/pay", "x", "key-inflight1")
	if w.Code != 409 || w.Header().Get("Retry-After") == "" {
		t.Fatal(w.Code)
	}
	close(release)
	if first := <-done; first.Code != 201 {
		t.Fatal(first.Code)
	}
	if n.Load() != 1 {
		t.Fatal(n.Load())
	}
}

func TestIdempotencyConcurrentDuplicatesRunOnce(t *testing.T) {
	h, n := idemServer(t, IdempotencyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		created(w, r)
	})
	var wg sync.WaitGroup
	var created201, other int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := idemDo(h, "POST", "/pay", "x", "key-concurrent")
			if w.Code == 201 {
				atomic.AddInt32(&created201, 1)
			} else {
				atomic.AddInt32(&other, 1)
			}
		}()
	}
	wg.Wait()
	if n.Load() != 1 || created201 < 1 {
		t.Fatal("handler ran", n.Load(), "times")
	}
}

func TestIdempotencyServerErrorsAndPanicsAreNotStored(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	h, n := idemServer(t, IdempotencyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(500)
			return
		}
		created(w, r)
	})
	if w := idemDo(h, "POST", "/pay", "x", "key-500-retry"); w.Code != 500 {
		t.Fatal(w.Code)
	}
	fail.Store(false)
	if w := idemDo(h, "POST", "/pay", "x", "key-500-retry"); w.Code != 201 || n.Load() != 2 {
		t.Fatal("a 500 was cached:", w.Code, n.Load())
	}
	// Panic: the key is released.
	var boom atomic.Bool
	boom.Store(true)
	h2, _ := idemServer(t, IdempotencyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		if boom.Load() {
			panic("handler bug")
		}
		created(w, r)
	})
	func() {
		defer func() { _ = recover() }()
		idemDo(h2, "POST", "/pay", "x", "key-panic-1234")
	}()
	boom.Store(false)
	if w := idemDo(h2, "POST", "/pay", "x", "key-panic-1234"); w.Code != 201 {
		t.Fatal("key stuck in flight after a panic:", w.Code)
	}
}

func TestIdempotencyClientErrorsAreStored(t *testing.T) {
	h, n := idemServer(t, IdempotencyConfig{}, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(422) })
	idemDo(h, "POST", "/pay", "x", "key-client-err")
	if w := idemDo(h, "POST", "/pay", "x", "key-client-err"); w.Code != 422 || n.Load() != 1 {
		t.Fatal(w.Code, n.Load())
	}
}

func TestIdempotencyKeyRulesAndSafeMethods(t *testing.T) {
	h, n := idemServer(t, IdempotencyConfig{RequireKey: true}, created)
	if w := idemDo(h, "POST", "/pay", "x", ""); w.Code != 400 {
		t.Fatal("missing key accepted", w.Code)
	}
	for _, k := range []string{"short", strings.Repeat("a", 129), "key with space", "key\r\nX: y", "key;drop"} {
		if w := idemDo(h, "POST", "/pay", "x", k); w.Code != 400 {
			t.Errorf("%q accepted: %d", k, w.Code)
		}
	}
	if w := idemDo(h, "GET", "/pay", "", ""); w.Code != 201 || n.Load() != 1 {
		t.Fatal("GET must pass through without a key", w.Code)
	}
	h2, n2 := idemServer(t, IdempotencyConfig{}, created)
	idemDo(h2, "POST", "/pay", "x", "")
	idemDo(h2, "POST", "/pay", "x", "")
	if n2.Load() != 2 {
		t.Fatal("without RequireKey a request with no key runs every time")
	}
}

func TestIdempotencyScopeSeparatesCallers(t *testing.T) {
	h, n := idemServer(t, IdempotencyConfig{Scope: func(r *http.Request) string { return r.Header.Get("X-Account") }}, created)
	mk := func(acct string) {
		r := httptest.NewRequest("POST", "/pay", strings.NewReader("x"))
		r.Header.Set("Idempotency-Key", "shared-key-123")
		r.Header.Set("X-Account", acct)
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	mk("a")
	mk("b")
	mk("a")
	if n.Load() != 2 {
		t.Fatal("scopes shared a key:", n.Load())
	}
}

func TestIdempotencyBodyIsStillReadableByHandler(t *testing.T) {
	var got string
	h, _ := idemServer(t, IdempotencyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		w.WriteHeader(200)
	})
	idemDo(h, "POST", "/pay", `{"amount":5}`, "key-body-12345")
	if got != `{"amount":5}` {
		t.Fatal(got)
	}
	if w := idemDo(h, "POST", "/pay", strings.Repeat("a", 2<<20), "key-bigbody-123"); w.Code != 413 {
		t.Fatal("oversized body", w.Code)
	}
}

func TestIdempotencyTruncatedResponseCannotBeReplayed(t *testing.T) {
	h, n := idemServer(t, IdempotencyConfig{MaxStore: 10}, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("z", 100)))
	})
	w1 := idemDo(h, "POST", "/pay", "x", "key-truncate-1")
	if w1.Body.Len() != 100 {
		t.Fatal("first response must reach the client whole")
	}
	if w := idemDo(h, "POST", "/pay", "x", "key-truncate-1"); w.Code != 409 || n.Load() != 1 {
		t.Fatal(w.Code, n.Load())
	}
}

func TestMemoryIdempotencyStoreBoundedAndExpires(t *testing.T) {
	s := NewMemoryIdempotencyStore(2)
	now := time.Now()
	s.now = func() time.Time { return now }
	for _, k := range []string{"a", "b"} {
		if st, _, err := s.Begin(k, "fp", time.Minute); st != IdemNew || err != nil {
			t.Fatal(k, st, err)
		}
	}
	if _, _, err := s.Begin("c", "fp", time.Minute); !errors.Is(err, ErrIdempotencyStoreFull) {
		t.Fatal("full store must refuse, not evict a live key:", err)
	}
	now = now.Add(2 * time.Minute)
	if st, _, err := s.Begin("c", "fp", time.Minute); st != IdemNew || err != nil {
		t.Fatal(st, err)
	}
	if st, _, _ := s.Begin("a", "fp2", time.Minute); st != IdemNew {
		t.Fatal("expired key should be reusable")
	}
}

// ---- gRPC-shaped interceptor -------------------------------------------------------------------------------------

func grpcCall(ic UnaryServerInterceptor, ctx context.Context) (any, error, bool) {
	ran := false
	res, err := ic(ctx, "req", &UnaryServerInfo{FullMethod: "/bank.Transfers/Create"}, func(ctx context.Context, req any) (any, error) {
		ran = true
		return "ok", nil
	})
	return res, err, ran
}

func grpcCfg(decision string, err error) GRPCAssessConfig {
	return GRPCAssessConfig{
		Assess: func(ctx context.Context, req JSON) (JSON, error) {
			if err != nil {
				return nil, err
			}
			return JSON{"decision": decision}, nil
		},
		Build: func(ctx context.Context, method string, req any) (JSON, bool) {
			return JSON{"event": "transfer", "method": method}, true
		},
	}
}

func TestGRPCInterceptorDecisions(t *testing.T) {
	cases := []struct {
		decision string
		ran      bool
		code     uint32
	}{{"allow", true, 0}, {"review", true, 0}, {"deny", false, 7}, {"step_up", false, 9}}
	for _, c := range cases {
		res, err, ran := grpcCall(AssessInterceptor(grpcCfg(c.decision, nil)), context.Background())
		if ran != c.ran {
			t.Errorf("%s: ran=%v", c.decision, ran)
		}
		var d *DeniedError
		if c.code == 0 {
			if err != nil || res != "ok" {
				t.Errorf("%s: %v %v", c.decision, res, err)
			}
			continue
		}
		if !errors.As(err, &d) || d.GRPCCode() != c.code || d.Decision != c.decision || d.Method != "/bank.Transfers/Create" || res != nil {
			t.Errorf("%s: %v", c.decision, err)
		}
	}
}

func TestGRPCInterceptorFailOpenAndClosed(t *testing.T) {
	var seen error
	cfg := grpcCfg("", errors.New("down"))
	cfg.OnError = func(m string, err error) { seen = err }
	if _, err, ran := grpcCall(AssessInterceptor(cfg), context.Background()); err != nil || !ran || seen == nil {
		t.Fatal("must fail open and report", err, ran)
	}
	cfg.FailClosed = true
	_, err, ran := grpcCall(AssessInterceptor(cfg), context.Background())
	var d *DeniedError
	if ran || !errors.As(err, &d) || d.GRPCCode() != 14 {
		t.Fatal(err, ran)
	}
}

func TestGRPCInterceptorPropagatesContextAndSkips(t *testing.T) {
	type k struct{}
	var gotVal any
	var hasDeadline bool
	cfg := grpcCfg("allow", nil)
	cfg.Assess = func(ctx context.Context, req JSON) (JSON, error) {
		gotVal = ctx.Value(k{})
		_, hasDeadline = ctx.Deadline()
		return JSON{"decision": "allow"}, nil
	}
	ctx := context.WithValue(context.Background(), k{}, "trace-1")
	grpcCall(AssessInterceptor(cfg), ctx)
	if gotVal != "trace-1" || !hasDeadline {
		t.Fatal("context not propagated", gotVal, hasDeadline)
	}
	// A cancelled RPC cancels the assess call.
	cctx, cancel := context.WithCancel(context.Background())
	cfg.Assess = func(ctx context.Context, req JSON) (JSON, error) { <-ctx.Done(); return nil, ctx.Err() }
	cancel()
	if _, err, ran := grpcCall(AssessInterceptor(cfg), cctx); err != nil || !ran {
		t.Fatal("cancelled assess must fail open", err)
	}
	// Build can opt a method out.
	called := false
	cfg2 := grpcCfg("deny", nil)
	cfg2.Build = func(context.Context, string, any) (JSON, bool) { called = true; return nil, false }
	if _, err, ran := grpcCall(AssessInterceptor(cfg2), context.Background()); err != nil || !ran || !called {
		t.Fatal("opt-out ignored")
	}
	if _, err, ran := grpcCall(AssessInterceptor(GRPCAssessConfig{}), context.Background()); err != nil || !ran {
		t.Fatal("empty config must be a no-op")
	}
}

func TestGRPCInterceptorReviewHook(t *testing.T) {
	var method string
	cfg := grpcCfg("review", nil)
	cfg.OnReview = func(ctx context.Context, m string, a JSON) { method = m }
	grpcCall(AssessInterceptor(cfg), context.Background())
	if method != "/bank.Transfers/Create" {
		t.Fatal(method)
	}
	if (&DeniedError{Decision: "step_up"}).Error() == (&DeniedError{Decision: "deny"}).Error() {
		t.Fatal("messages should differ")
	}
}
