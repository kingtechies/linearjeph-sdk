package prophecy

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const oracleReply = `{"tool":"future.tool","title":"T","basis":"framework","note":"n","version":"1.9.0","summary":"s",
"plain":{"what":"w","means":"m","next":"x","trust":"t","words":[{"term":"a","meaning":"b","later":1}],"later":true},
"sections":[{"title":"S","kind":"new_kind","data":{"a":1},"later":2}],"actions":[{"do":"d","why":"y","later":3}],
"sources":[],"confidence":"low","limits":["l"],"data":{"k":1},"brand_new_field":{"x":1}}`

func oracleServer(t *testing.T, status int, body string) (*Client, *atomic.Int32, *map[string]any, *http.Header) {
	var calls atomic.Int32
	got, hdr := map[string]any{}, http.Header{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		hdr = r.Header.Clone()
		if r.Method == "POST" {
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(500)
				return
			}
			raw, _ := io.ReadAll(zr)
			got = map[string]any{}
			json.Unmarshal(raw, &got)
			got["_path"] = r.URL.Path
		}
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	c, err := New(Options{SecretKey: "ljp_sk_secret", Endpoint: srv.URL, Backoff: time.Millisecond, Retries: 2, FlushInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(time.Second) })
	return c, &calls, &got, &hdr
}

func TestOracleUnknownToolAndFields(t *testing.T) {
	c, _, got, hdr := oracleServer(t, 200, oracleReply)
	when := time.Date(2027, 1, 31, 14, 30, 5, 123, time.FixedZone("", 3600))
	res, err := c.Oracle(context.Background(), "future.tool", map[string]any{"at": when, "on": DateOf(when), "list": []any{map[string]any{"at": &when}}}, OracleOptions{Save: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Plain == nil || res.Plain.Trust != "t" || res.Plain.Words[0].Term != "a" || res.Sections[0].Kind != "new_kind" || res.Raw["brand_new_field"] == nil {
		t.Fatalf("bad result %+v", res)
	}
	sent, _ := json.Marshal(*got)
	want := `{"_path":"/api/v1/prophecy/sdk/oracle","input":{"at":"2027-01-31T14:30:05+01:00","list":[{"at":"2027-01-31T14:30:05+01:00"}],"on":"2027-01-31"},"save":true,"tool":"future.tool"}`
	if string(sent) != want || hdr.Get("Authorization") != "Bearer ljp_sk_secret" {
		t.Fatalf("sent %s", sent)
	}
}

func TestOracleHelpersAndAsk(t *testing.T) {
	c, _, got, _ := oracleServer(t, 200, `{"summary":"s"}`)
	ctx := context.Background()
	res, err := c.Ask(ctx, "Should I raise my price?")
	if err != nil || res.Plain != nil || (*got)["tool"] != "start.ask" || (*got)["input"].(map[string]any)["question"] != "Should I raise my price?" {
		t.Fatal(err, *got)
	}
	var none map[string]any
	for want, f := range map[string]func(context.Context, any, ...OracleOptions) (*OracleResult, error){
		"decide.choice": c.Decide().Choice, "decide.forecast": c.Decide().Forecast, "mind.interests": c.Mind().Interests,
		"seo.ai_answers": c.SEO().AIAnswers, "cards.iching": c.Cards().IChing, "sky.business_chart": c.Sky().BusinessChart,
		"almanac.moon_plan": c.Almanac().MoonPlan, "industry.unit_economics": c.Industry().UnitEconomics, "start.explain_report": c.Start().ExplainReport,
		"quantum.similar_days": c.Quantum().SimilarDays, "physics.flow": c.Physics().Flow, "start.topics": c.Start().Topics,
		"patterns.sky_test": c.Patterns().SkyTest, "learn.payments_watch": c.Learn().PaymentsWatch, "craft.ifa": c.Craft().Ifa, "sky.events": c.Sky().Events,
	} {
		if _, err := f(ctx, none); err != nil || (*got)["tool"] != want || (*got)["input"] == nil {
			t.Fatal(want, err, *got)
		}
	}
	if _, err := c.Ask(ctx, "", OracleOptions{Topic: "runway"}); err != nil {
		t.Fatal(err)
	}
	if in := (*got)["input"].(map[string]any); len(in) != 1 || in["topic"] != "runway" {
		t.Fatal(*got)
	}
}

func TestOracleErrors(t *testing.T) {
	for _, tc := range []struct{ status, calls int }{{400, 1}, {402, 1}, {429, 3}} {
		c, calls, _, _ := oracleServer(t, tc.status, `{"error":{"code":"some_code","message":"Question: is required."}}`)
		_, err := c.Oracle(context.Background(), "start.ask", map[string]any{"q": "private-words"})
		var ae *APIError
		if !errors.As(err, &ae) || ae.Status != tc.status || ae.Code != "some_code" || !strings.Contains(err.Error(), "Question: is required.") {
			t.Fatal(tc.status, err)
		}
		if strings.Contains(err.Error(), "private-words") || strings.Contains(err.Error(), "ljp_sk") || int(calls.Load()) != tc.calls {
			t.Fatal(tc.status, err, calls.Load())
		}
	}
	c, _, _, _ := oracleServer(t, 400, "echo private-words")
	if _, err := c.Ask(context.Background(), "private-words"); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal(err)
	}
	c, _, _, _ = oracleServer(t, 200, "<html>")
	if _, err := c.Ask(context.Background(), "q"); err == nil {
		t.Fatal("expected invalid response")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Ask(ctx, "q"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestOracleTools(t *testing.T) {
	c, _, _, hdr := oracleServer(t, 200, `{"version":"1.0.0","groups":[{"key":"start","label":"Start here"}],"tools":[{"key":"future.tool","title":"F","later":1,"params":[{"name":"a","kind":"list","max":5,"choices":[{"value":1,"label":"one"}]}]}]}`)
	cat, err := c.OracleTools(context.Background())
	if err != nil || cat.Tools[0].Key != "future.tool" || *cat.Tools[0].Params[0].Max != 5 {
		t.Fatal(err, cat)
	}
	if hdr.Get("Authorization") != "" || hdr.Get("X-LJ-Key") != "" {
		t.Fatal("catalogue must not send a key")
	}
}
