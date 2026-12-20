package products

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLofRouteMap(t *testing.T) {
	var keys []string
	c, log := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	ctx := context.Background()
	calls := []struct {
		name         string
		fn           func() error
		method, path string
		query        string
		write        bool
	}{
		{"status", func() error { _, e := c.Lof.Status(ctx); return e }, "GET", "/api/v1/lof/status", "", false},
		{"overview", func() error { _, e := c.Lof.Overview(ctx); return e }, "GET", "/api/v1/lof/overview", "", false},
		{"assess", func() error {
			_, e := c.Lof.Assess(ctx, JSON{"event": "transfer", "event_id": "evt-1", "amount_kobo": 250000})
			return e
		}, "POST", "/api/v1/lof/assess", "", true},
		{"outcome", func() error { _, e := c.Lof.Outcome(ctx, "asm_1", "fraud"); return e }, "POST", "/api/v1/lof/assessments/asm_1/outcome", "", true},
		{"assessments", func() error { _, e := c.Lof.Assessments(ctx, "deny", "login", 10, 20); return e }, "GET", "/api/v1/lof/assessments", "decision=deny&event=login&limit=10&offset=20", false},
		{"check", func() error {
			_, e := c.Lof.Check(ctx, []JSON{{"kind": "bvn", "token": "lofh1_x"}}, []string{"102.89.33.7"})
			return e
		}, "POST", "/api/v1/lof/consortium/check", "", true},
		{"report", func() error {
			_, e := c.Lof.Report(ctx, JSON{"kind": "bvn", "token": "lofh1_x", "category": "mule"})
			return e
		}, "POST", "/api/v1/lof/consortium/reports", "", true},
		{"reports", func() error { _, e := c.Lof.Reports(ctx); return e }, "GET", "/api/v1/lof/consortium/reports", "", false},
		{"policy get", func() error { _, e := c.Lof.PolicyGet(ctx); return e }, "GET", "/api/v1/lof/policy", "", false},
		{"policy put", func() error { _, e := c.Lof.PolicyPut(ctx, JSON{"deny": 900}); return e }, "PUT", "/api/v1/lof/policy", "", true},
		{"posture", func() error { _, e := c.Lof.Posture(ctx, JSON{"schema": "lof.manifest/1"}); return e }, "POST", "/api/v1/lof/posture", "", true},
		{"posture latest", func() error { _, e := c.Lof.PostureLatest(ctx); return e }, "GET", "/api/v1/lof/posture", "", false},
		{"snapshot", func() error {
			_, e := c.Lof.LedgerSnapshot(ctx, JSON{"as_of": "2026-12-20", "bank_balance_kobo": 100})
			return e
		}, "POST", "/api/v1/lof/ledger/snapshots", "", true},
		{"sweep", func() error {
			_, e := c.Lof.Sweep(ctx, JSON{"from_ref": "a", "to_ref": "b", "amount_kobo": 5})
			return e
		}, "POST", "/api/v1/lof/ledger/sweeps", "", true},
		{"ledger", func() error { _, e := c.Lof.Ledger(ctx); return e }, "GET", "/api/v1/lof/ledger", "", false},
	}
	for i, tc := range calls {
		if err := tc.fn(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		s := (*log)[i]
		if s.method != tc.method || s.path != tc.path || s.query != tc.query || s.auth != "Bearer "+fakeKey() {
			t.Errorf("%s: got %+v", tc.name, s)
		}
		if tc.write && keys[i] == "" {
			t.Errorf("%s: no Idempotency-Key", tc.name)
		}
		if !tc.write && keys[i] != "" {
			t.Errorf("%s: unexpected Idempotency-Key", tc.name)
		}
	}
	if keys[2] != "evt-1" {
		t.Errorf("assess key %q, want the event_id", keys[2])
	}
	var body map[string]any
	if err := json.Unmarshal([]byte((*log)[2].body), &body); err != nil || body["amount_kobo"] != float64(250000) {
		t.Errorf("assess body %q", (*log)[2].body)
	}
	if keys[3] == "" || keys[3] == keys[5] {
		t.Errorf("random keys not unique: %q %q", keys[3], keys[5])
	}
}

func TestLofWriteRetriesWithSameKey(t *testing.T) {
	var n int32
	var keys []string
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		if atomic.AddInt32(&n, 1) < 3 {
			writeJSON(w, 503, map[string]any{"error": map[string]any{"code": "busy", "message": "x"}})
			return
		}
		writeJSON(w, 200, map[string]any{"assessment_id": "asm_1", "decision": "allow"})
	})
	j, err := c.Lof.Assess(context.Background(), JSON{"event": "login", "event_id": "e-9"})
	if err != nil || Str(j, "decision") != "allow" || n != 3 {
		t.Fatal(j, err, n)
	}
	if keys[0] != "e-9" || keys[1] != "e-9" || keys[2] != "e-9" {
		t.Fatal(keys)
	}
}

func TestLofWriteDoesNotRetryClientErrors(t *testing.T) {
	var n int32
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		atomic.AddInt32(&n, 1)
		writeJSON(w, 402, map[string]any{"error": map[string]any{"code": "plan_required", "message": "Subscribe to LOF."}})
	})
	_, err := c.Lof.Assess(context.Background(), JSON{"event": "login"})
	ae, ok := err.(*ApiError)
	if !ok || ae.Status != 402 || ae.Code != "plan_required" || n != 1 {
		t.Fatal(err, n)
	}
}

func TestLofGivesUpAfterRetries(t *testing.T) {
	var n int32
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		atomic.AddInt32(&n, 1)
		writeJSON(w, 500, map[string]any{"error": map[string]any{"code": "boom", "message": "x"}})
	})
	if _, err := c.Lof.Sweep(context.Background(), JSON{"amount_kobo": 1}); err == nil || n != 3 {
		t.Fatal(err, n)
	}
}

func TestLofExplicitKeyAndValidation(t *testing.T) {
	var key string
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		key = r.Header.Get("Idempotency-Key")
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	ctx := WithIdempotencyKey(context.Background(), "mine-1")
	if _, err := c.Lof.Report(ctx, JSON{"kind": "ip", "ip": "1.2.3.4", "category": "attack_ip"}); err != nil || key != "mine-1" {
		t.Fatal(err, key)
	}
	if _, err := c.Lof.Outcome(context.Background(), "../x", "fraud"); err == nil {
		t.Fatal("bad id accepted")
	}
	if _, err := c.Lof.Outcome(context.Background(), "asm_1", "maybe"); err == nil || !strings.Contains(err.Error(), "outcome") {
		t.Fatal("bad outcome accepted")
	}
}
