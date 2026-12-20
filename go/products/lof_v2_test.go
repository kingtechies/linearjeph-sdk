package products

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kingtechies/linearjeph-sdk/go/lof"
)

func TestLofV2RouteMap(t *testing.T) {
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
		{"cases", func() error { _, e := c.Lof.Cases(ctx, "open", 5, 10); return e }, "GET", "/api/v1/lof/cases", "limit=5&offset=10&status=open", false},
		{"case", func() error { _, e := c.Lof.Case(ctx, "42"); return e }, "GET", "/api/v1/lof/cases/42", "", false},
		{"assign", func() error { _, e := c.Lof.CaseAssign(ctx, "42", "a@b.ng"); return e }, "POST", "/api/v1/lof/cases/42/assign", "", true},
		{"note", func() error { _, e := c.Lof.CaseNote(ctx, "42", "called customer"); return e }, "POST", "/api/v1/lof/cases/42/notes", "", true},
		{"resolve", func() error { _, e := c.Lof.CaseResolve(ctx, "42", "confirmed_fraud", "ok", true, "mule"); return e }, "POST", "/api/v1/lof/cases/42/resolve", "", true},
		{"str", func() error { _, e := c.Lof.ReportSTR(ctx, []string{"1", "2"}, "narrative"); return e }, "POST", "/api/v1/lof/reports/str", "", true},
		{"ctr", func() error { _, e := c.Lof.ReportCTR(ctx, "2026-12-01", "2026-12-20"); return e }, "POST", "/api/v1/lof/reports/ctr", "", true},
		{"drafts", func() error { _, e := c.Lof.ReportDrafts(ctx); return e }, "GET", "/api/v1/lof/reports", "", false},
		{"download", func() error { _, e := c.Lof.ReportDownload(ctx, "7", "csv"); return e }, "GET", "/api/v1/lof/reports/7/download", "format=csv", false},
		{"webhooks", func() error { _, e := c.Lof.Webhooks(ctx); return e }, "GET", "/api/v1/lof/webhooks", "", false},
		{"webhook create", func() error { _, e := c.Lof.WebhookCreate(ctx, "https://x.ng/h", []string{"case.opened"}); return e }, "POST", "/api/v1/lof/webhooks", "", true},
		{"webhook delete", func() error { _, e := c.Lof.WebhookDelete(ctx, "3"); return e }, "DELETE", "/api/v1/lof/webhooks/3", "", true},
		{"webhook test", func() error { _, e := c.Lof.WebhookTest(ctx, "3"); return e }, "POST", "/api/v1/lof/webhooks/3/test", "", true},
		{"deliveries", func() error { _, e := c.Lof.WebhookDeliveries(ctx, "3"); return e }, "GET", "/api/v1/lof/webhooks/3/deliveries", "", false},
		{"screen", func() error { _, e := c.Lof.Screen(ctx, "Jane Doe", "person", "1980", "NG", 90); return e }, "POST", "/api/v1/lof/screen", "", true},
		{"screen status", func() error { _, e := c.Lof.ScreenStatus(ctx); return e }, "GET", "/api/v1/lof/screen/status", "", false},
		{"screen lists", func() error { _, e := c.Lof.ScreenLists(ctx); return e }, "GET", "/api/v1/lof/screen/lists", "", false},
		{"screen list create", func() error { _, e := c.Lof.ScreenListCreate(ctx, "pep", []JSON{{"name": "X"}}); return e }, "POST", "/api/v1/lof/screen/lists", "", true},
		{"screen list delete", func() error { _, e := c.Lof.ScreenListDelete(ctx, "9"); return e }, "DELETE", "/api/v1/lof/screen/lists/9", "", true},
		{"tokenize", func() error { _, e := c.Lof.VaultTokenize(ctx, "bvn", "22212345678"); return e }, "POST", "/api/v1/lof/vault/tokenize", "", true},
		{"detokenize", func() error { _, e := c.Lof.VaultDetokenize(ctx, "lofv_abc", "dispute 12"); return e }, "POST", "/api/v1/lof/vault/detokenize", "", true},
		{"vault delete", func() error { _, e := c.Lof.VaultDelete(ctx, "lofv_abc"); return e }, "DELETE", "/api/v1/lof/vault/lofv_abc", "", true},
		{"vault stats", func() error { _, e := c.Lof.VaultStats(ctx); return e }, "GET", "/api/v1/lof/vault/stats", "", false},
		{"audit append", func() error {
			_, e := c.Lof.AuditAppend(ctx, JSON{"actor": "a", "action": "b", "target": "c"})
			return e
		}, "POST", "/api/v1/lof/audit/events", "", true},
		{"audit list", func() error { _, e := c.Lof.AuditEvents(ctx, 5, 100); return e }, "GET", "/api/v1/lof/audit/events", "from_seq=5&limit=100", false},
		{"audit verify", func() error { _, e := c.Lof.AuditVerify(ctx); return e }, "GET", "/api/v1/lof/audit/verify", "", false},
		{"audit export", func() error { _, e := c.Lof.AuditExport(ctx, 3); return e }, "GET", "/api/v1/lof/audit/export", "from_seq=3", false},
		{"rules", func() error { _, e := c.Lof.Rules(ctx); return e }, "GET", "/api/v1/lof/rules", "", false},
		{"rule create", func() error { _, e := c.Lof.RuleCreate(ctx, JSON{"name": "n"}); return e }, "POST", "/api/v1/lof/rules", "", true},
		{"rule update", func() error { _, e := c.Lof.RuleUpdate(ctx, "4", JSON{"name": "n"}); return e }, "PUT", "/api/v1/lof/rules/4", "", true},
		{"rule delete", func() error { _, e := c.Lof.RuleDelete(ctx, "4"); return e }, "DELETE", "/api/v1/lof/rules/4", "", true},
		{"rule test", func() error { _, e := c.Lof.RuleTest(ctx, JSON{"name": "n"}, JSON{"event": "login"}); return e }, "POST", "/api/v1/lof/rules/test", "", true},
		{"bot classify", func() error { _, e := c.Lof.BotClassify(ctx, JSON{"ip": "1.2.3.4"}); return e }, "POST", "/api/v1/lof/bot/classify", "", false},
		{"bot verify", func() error { _, e := c.Lof.BotVerify(ctx, "lofc_x.y", "1.2.3.4", "ua"); return e }, "POST", "/api/v1/lof/bot/verify", "", false},
		{"bot overview", func() error { _, e := c.Lof.BotOverview(ctx); return e }, "GET", "/api/v1/lof/bot/overview", "", false},
		{"bundle key", func() error { _, e := c.Lof.BundleKeyCreate(ctx); return e }, "POST", "/api/v1/lof/net/bundle-key", "", true},
		{"net events", func() error { _, e := c.Lof.NetEvents(ctx, []JSON{{"ip": "1.2.3.4", "path": "/.env"}}); return e }, "POST", "/api/v1/lof/net/events", "", false},
		{"net blocks", func() error { _, e := c.Lof.NetBlocks(ctx); return e }, "GET", "/api/v1/lof/net/blocks", "", false},
		{"net block lift", func() error { _, e := c.Lof.NetBlockLift(ctx, "8"); return e }, "DELETE", "/api/v1/lof/net/blocks/8", "", true},
		{"bans", func() error { _, e := c.Lof.Bans(ctx); return e }, "GET", "/api/v1/lof/net/bans", "", false},
		{"ban create", func() error { _, e := c.Lof.BanCreate(ctx, JSON{"kind": "ip", "value": "1.2.3.4"}); return e }, "POST", "/api/v1/lof/net/bans", "", true},
		{"ban delete", func() error { _, e := c.Lof.BanDelete(ctx, "2"); return e }, "DELETE", "/api/v1/lof/net/bans/2", "", true},
		{"routes", func() error { _, e := c.Lof.Routes(ctx); return e }, "GET", "/api/v1/lof/net/routes", "", false},
		{"route create", func() error { _, e := c.Lof.RouteCreate(ctx, JSON{"pattern": "/a"}); return e }, "POST", "/api/v1/lof/net/routes", "", true},
		{"route update", func() error { _, e := c.Lof.RouteUpdate(ctx, "5", JSON{"pattern": "/a"}); return e }, "PUT", "/api/v1/lof/net/routes/5", "", true},
		{"route delete", func() error { _, e := c.Lof.RouteDelete(ctx, "5"); return e }, "DELETE", "/api/v1/lof/net/routes/5", "", true},
		{"ai inspect", func() error { _, e := c.Lof.AIInspect(ctx, "input", "hi", nil); return e }, "POST", "/api/v1/lof/ai/inspect", "", true},
		{"ai tool guard", func() error { _, e := c.Lof.AIToolGuard(ctx, JSON{"tool": "transfer"}); return e }, "POST", "/api/v1/lof/ai/tool-guard", "", true},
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
	if len(calls) < 40 {
		t.Fatal("route map shrank")
	}
}

func TestLofV2BodiesAreShapedPerContract(t *testing.T) {
	var last string
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		last = s.body
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	ctx := context.Background()
	_, _ = c.Lof.CaseResolve(ctx, "1", "confirmed_fraud", "n", true, "mule")
	if !strings.Contains(last, `"report_to_consortium":true`) || !strings.Contains(last, `"category":"mule"`) {
		t.Fatal(last)
	}
	_, _ = c.Lof.CaseResolve(ctx, "1", "false_positive", "n", false, "")
	if strings.Contains(last, "report_to_consortium") {
		t.Fatal(last)
	}
	_, _ = c.Lof.Screen(ctx, "Jane", "person", "", "", 0)
	if strings.Contains(last, "threshold") || strings.Contains(last, "dob") {
		t.Fatal("empty optional fields sent:", last)
	}
	_, _ = c.Lof.BotVerify(ctx, "lofc_t", "", "")
	if last != `{"token":"lofc_t"}` {
		t.Fatal(last)
	}
}

func TestLofV2Validation(t *testing.T) {
	c, log := server(t, func(w http.ResponseWriter, r *http.Request, s seen) { writeJSON(w, 200, map[string]any{}) })
	ctx := context.Background()
	bad := []func() error{
		func() error { _, e := c.Lof.Case(ctx, "../etc"); return e },
		func() error { _, e := c.Lof.Case(ctx, ""); return e },
		func() error { _, e := c.Lof.CaseNote(ctx, "1", ""); return e },
		func() error { _, e := c.Lof.CaseAssign(ctx, "1", ""); return e },
		func() error { _, e := c.Lof.CaseResolve(ctx, "1", "maybe", "", false, ""); return e },
		func() error { _, e := c.Lof.ReportSTR(ctx, nil, "x"); return e },
		func() error { _, e := c.Lof.ReportCTR(ctx, "", "x"); return e },
		func() error { _, e := c.Lof.ReportDownload(ctx, "1", "pdf"); return e },
		func() error { _, e := c.Lof.ReportDownload(ctx, "a/b", "csv"); return e },
		func() error { _, e := c.Lof.WebhookCreate(ctx, "", nil); return e },
		func() error { _, e := c.Lof.WebhookDelete(ctx, "x y"); return e },
		func() error { _, e := c.Lof.Screen(ctx, "", "person", "", "", 0); return e },
		func() error { _, e := c.Lof.Screen(ctx, "x", "robot", "", "", 0); return e },
		func() error { _, e := c.Lof.VaultTokenize(ctx, "", "x"); return e },
		func() error { _, e := c.Lof.VaultDetokenize(ctx, "t", ""); return e },
		func() error { _, e := c.Lof.VaultDelete(ctx, "../x"); return e },
		func() error { _, e := c.Lof.AuditAppend(ctx, JSON{"actor": "a"}); return e },
		func() error { _, e := c.Lof.BotVerify(ctx, "", "", ""); return e },
		func() error { _, e := c.Lof.AIInspect(ctx, "sideways", "x", nil); return e },
		func() error { _, e := c.Lof.RuleUpdate(ctx, "a/../b", JSON{}); return e },
		func() error { _, e := c.Lof.BanDelete(ctx, "%2e"); return e },
	}
	for i, f := range bad {
		if f() == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if len(*log) != 0 {
		t.Fatalf("invalid calls reached the network: %d", len(*log))
	}
}

func lofSign(secret string, body []byte, ts int64) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strconv.FormatInt(ts, 10) + "."))
	m.Write(body)
	return "t=" + strconv.FormatInt(ts, 10) + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

func TestLofWebhookVerify(t *testing.T) {
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {})
	body := []byte(`{"id":"evt_1","type":"case.opened","created_at":"2026-12-20T10:00:00Z","data":{}}`)
	now := time.Now().Unix()
	h := lofSign("whsec_test", body, now)
	if !c.Lof.VerifyWebhook("whsec_test", body, h) {
		t.Fatal("valid signature refused")
	}
	if c.Lof.VerifyWebhook("whsec_other", body, h) || c.Lof.VerifyWebhook("whsec_test", append(body, ' '), h) {
		t.Fatal("tampered accepted")
	}
	if c.Lof.VerifyWebhook("whsec_test", body, lofSign("whsec_test", body, now-3600)) {
		t.Fatal("stale delivery accepted")
	}
	if !VerifyLofWebhook("whsec_test", body, lofSign("whsec_test", body, 1000), 1100, 300) {
		t.Fatal("explicit clock")
	}
}

func TestReadLofWebhookRequest(t *testing.T) {
	body := `{"type":"case.opened"}`
	mk := func(sig string, b string) *http.Request {
		r := httptest.NewRequest("POST", "/hook", strings.NewReader(b))
		r.Header.Set(LofSignatureHeader, sig)
		return r
	}
	good := lofSign("whsec_k", []byte(body), time.Now().Unix())
	if got, ok := ReadLofWebhook(mk(good, body), "whsec_k", 0); !ok || string(got) != body {
		t.Fatal(ok)
	}
	if _, ok := ReadLofWebhook(mk("", body), "whsec_k", 0); ok {
		t.Fatal("unsigned accepted")
	}
	if _, ok := ReadLofWebhook(mk(good, body), "whsec_k", 5); ok {
		t.Fatal("oversized body accepted")
	}
	if _, ok := ReadLofWebhook(mk(good, body+" "), "whsec_k", 0); ok {
		t.Fatal("body swapped")
	}
}

func TestLofVerifyChainWrapper(t *testing.T) {
	var evs []JSON
	prev := lof.AuditGenesis
	for i := 1; i <= 3; i++ {
		e := JSON{"seq": float64(i), "at": "2026-12-20T10:00:00Z", "actor": "a", "action": "x", "target": "t", "data": map[string]any{"i": float64(i)}}
		h, _ := lof.AuditHash(prev, e)
		e["prev_hash"], e["hash"] = prev, h
		evs = append(evs, e)
		prev = h
	}
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {})
	if r := c.Lof.VerifyChain(evs); !r.OK || r.HeadSeq != 3 {
		t.Fatalf("%+v", r)
	}
	evs[1]["target"] = "other"
	if r := VerifyChain(evs); r.OK || r.FirstBadSeq != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestPolicyBundleETag(t *testing.T) {
	var inm []string
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		inm = append(inm, r.Header.Get("If-None-Match"))
		if r.Header.Get("If-None-Match") == `"abc"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"abc"`)
		writeJSON(w, 200, map[string]any{"version": 1})
	})
	ctx := context.Background()
	body, etag, nm, err := c.Lof.PolicyBundle(ctx, "")
	if err != nil || nm || etag != `"abc"` || !strings.Contains(string(body), `"version"`) {
		t.Fatal(string(body), etag, nm, err)
	}
	body, etag, nm, err = c.Lof.PolicyBundle(ctx, `"abc"`)
	if err != nil || !nm || etag != `"abc"` || body != nil {
		t.Fatal(string(body), etag, nm, err)
	}
	if inm[0] != "" || inm[1] != `"abc"` {
		t.Fatal(inm)
	}
}

func TestPolicyBundleErrorsAndFetcher(t *testing.T) {
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		writeJSON(w, 403, map[string]any{"error": map[string]any{"code": "forbidden", "message": "no"}})
	})
	if _, _, _, err := c.Lof.PolicyBundle(context.Background(), ""); err == nil {
		t.Fatal("403 must be an error")
	}
	f := c.Lof.BundleFetcher()
	if _, _, _, err := f(context.Background(), ""); err == nil {
		t.Fatal("fetcher must surface the error")
	}
}

func TestBotClassifyDoesNotRetry(t *testing.T) {
	var n int
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		n++
		writeJSON(w, 503, map[string]any{"error": map[string]any{"code": "busy", "message": "x"}})
	})
	if _, err := c.Lof.BotClassify(context.Background(), JSON{"ip": "1.2.3.4"}); err == nil || n != 1 {
		t.Fatal(err, n)
	}
	if _, err := c.Lof.NetEvents(context.Background(), nil); err != nil || n != 1 {
		t.Fatal("empty batch must not call the server")
	}
}
