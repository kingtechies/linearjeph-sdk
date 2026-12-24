package prophecy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"compress/gzip"
)

func TestDecisionsIdempotencyAndTraditions(t *testing.T) {
	var keys, seen []string
	fail := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := ""
		if zr, err := gzip.NewReader(r.Body); err == nil {
			raw, _ := io.ReadAll(zr)
			body = string(raw)
		}
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		seen = append(seen, r.Method+" "+r.URL.RequestURI()+" "+body)
		if fail > 0 {
			fail--
			w.WriteHeader(503)
			return
		}
		io.WriteString(w, `{"decision":{"id":7,"new":1},"decisions":[]}`)
	}))
	defer srv.Close()
	c, _ := New(Options{SecretKey: "ljp_sk_secret", Endpoint: srv.URL, Backoff: time.Millisecond, Retries: 2, FlushInterval: time.Hour})
	defer c.Close(time.Second)
	ctx := context.Background()
	day := time.Date(2027, 1, 31, 23, 0, 0, 0, time.FixedZone("", 3600))
	do := func(f func() error) []string {
		keys, seen, fail = nil, nil, 1
		if err := f(); err != nil {
			t.Fatal(err)
		}
		return keys
	}
	create := func() error {
		_, err := c.CreateDecision(ctx, map[string]any{"title": "t", "review_on": day})
		return err
	}
	a := do(create)
	b := do(create)
	if len(a) != 2 || len(a[0]) != 32 || a[0] != a[1] || a[0] == b[0] || !strings.Contains(seen[0], `"review_on":"2027-01-31"`) || !strings.HasPrefix(seen[0], "POST /api/v1/prophecy/sdk/decisions ") {
		t.Fatal(a, b, seen)
	}
	if k := do(func() error {
		_, err := c.Oracle(ctx, "x.y", nil, OracleOptions{Save: true})
		return err
	}); len(k[0]) != 32 || k[0] != k[1] {
		t.Fatal(k)
	}
	if k := do(func() error {
		_, err := c.Oracle(ctx, "x.y", nil, OracleOptions{Save: true, IdempotencyKey: "mine-1"})
		return err
	}); k[0] != "mine-1" || k[1] != "mine-1" {
		t.Fatal(k)
	}
	if k := do(func() error {
		_, err := c.CreateDecision(ctx, nil, OracleOptions{IdempotencyKey: "mine-2"})
		return err
	}); k[1] != "mine-2" {
		t.Fatal(k)
	}
	if k := do(func() error { _, err := c.Ask(ctx, "q", OracleOptions{Traditions: []string{"tarot"}}); return err }); k[0] != "" || !strings.Contains(seen[0], `"traditions":["tarot"]`) {
		t.Fatal(k, seen)
	}
	if k := do(func() error {
		_, err := c.Oracle(ctx, "x.y", nil, OracleOptions{IdempotencyKey: "mine-3"})
		return err
	}); k[0] != "" {
		t.Fatal("key sent without save", k)
	}
	if _, err := c.CreateDecision(ctx, nil, OracleOptions{IdempotencyKey: strings.Repeat("a", 201)}); err == nil {
		t.Fatal("long key accepted")
	}
	do(func() error { _, err := c.Decisions(ctx, "due"); return err })
	if !strings.HasPrefix(seen[0], "GET /api/v1/prophecy/sdk/decisions?status=due") {
		t.Fatal(seen)
	}
	do(func() error { _, err := c.UpdateDecision(ctx, 7, map[string]any{"actual": 3}); return err })
	if seen[0] != `PATCH /api/v1/prophecy/sdk/decisions/7 {"actual":3}` {
		t.Fatal(seen)
	}
	if _, err := c.CreateDecision(ctx, nil, OracleOptions{IdempotencyKey: "a b"}); err == nil {
		t.Fatal("bad key accepted")
	}
	if _, err := c.UpdateDecision(ctx, 0, nil); err == nil {
		t.Fatal("bad id accepted")
	}
}
