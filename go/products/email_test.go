package products

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestEmailSend(t *testing.T) {
	var gotIdem, gotBody string
	c, log := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		gotIdem, gotBody = r.Header.Get("Idempotency-Key"), s.body
		writeJSON(w, 200, map[string]any{"id": "m1", "status": "queued"})
	})
	f := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(f, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	att, err := AttachmentFromFile(f)
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Email.Send(context.Background(), Message{From: "Acme <hi@acme.com>", To: []string{"a@x.com", "b@x.com"}, Cc: []string{"c@x.com"},
		ReplyTo: "r@acme.com", Subject: "Hi", HTML: "<p>x</p>", Text: "x", Headers: map[string]string{"X-A": "1"},
		Tags: []Tag{{"k", "v"}}, Attachments: []Attachment{att, AttachmentFromBytes("raw.bin", []byte{0, 1})}, IdempotencyKey: "order-42"})
	if err != nil || Str(res, "id") != "m1" {
		t.Fatal(res, err)
	}
	s := (*log)[0]
	if s.method != "POST" || s.path != "/api/v1/email/send" || gotIdem != "order-42" {
		t.Fatalf("%+v idem=%q", s, gotIdem)
	}
	var b map[string]any
	if err := json.Unmarshal([]byte(gotBody), &b); err != nil {
		t.Fatal(err)
	}
	if b["from"] != "Acme <hi@acme.com>" || b["reply_to"] != "r@acme.com" || b["cc"].([]any)[0] != "c@x.com" || b["bcc"] != nil {
		t.Fatal(b)
	}
	atts := b["attachments"].([]any)
	first := atts[0].(map[string]any)
	dec, _ := base64.StdEncoding.DecodeString(first["content"].(string))
	if first["filename"] != "report.txt" || string(dec) != "hello" || len(atts) != 2 {
		t.Fatal(atts)
	}
	// no key: no header
	if _, err := c.Email.Send(context.Background(), Message{From: "a@acme.com", To: []string{"b@x.com"}, Subject: "s", Text: "t"}); err != nil || gotIdem != "" {
		t.Fatal(err, gotIdem)
	}
}

func TestEmailErrorsAndRoutes(t *testing.T) {
	c, log := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/email/send":
			writeJSON(w, 422, map[string]any{"error": map[string]any{"code": "domain_not_verified", "message": "Verify acme.com first."}})
		default:
			writeJSON(w, 200, map[string]any{"results": []any{}, "plan": "starter"})
		}
	})
	ctx := context.Background()
	_, err := c.Email.Send(ctx, Message{From: "a@acme.com", To: []string{"b@x.com"}, Subject: "s", Text: "t"})
	var ae *ApiError
	if !errors.As(err, &ae) || ae.Status != 422 || ae.Code != "domain_not_verified" || !SendRejectedCodes[ae.Code] {
		t.Fatal(err)
	}
	c.Email.Domains.List(ctx)
	c.Email.Domains.Create(ctx, "x.com")
	c.Email.Domains.Get(ctx, "2")
	c.Email.Domains.Verify(ctx, "2")
	c.Email.Domains.AutoDNS(ctx, "2")
	c.Email.Domains.Delete(ctx, "2")
	c.Email.Messages.List(ctx, "bounced", 5, 10)
	c.Email.Messages.Get(ctx, "m1")
	if u, err := c.Email.Usage(ctx); err != nil || Str(u, "plan") != "starter" {
		t.Fatal(u, err)
	}
	want := []string{"POST /api/v1/email/send", "GET /api/v1/email/domains", "POST /api/v1/email/domains", "GET /api/v1/email/domains/2",
		"POST /api/v1/email/domains/2/verify", "POST /api/v1/email/domains/2/auto-dns", "DELETE /api/v1/email/domains/2",
		"GET /api/v1/email/messages", "GET /api/v1/email/messages/m1", "GET /api/v1/email/usage"}
	for i, w := range want {
		if got := (*log)[i].method + " " + (*log)[i].path; got != w {
			t.Fatalf("call %d: %s want %s", i, got, w)
		}
	}
	if (*log)[2].body != `{"name":"x.com"}`+"\n" && (*log)[2].body != `{"name":"x.com"}` {
		t.Fatal((*log)[2].body)
	}
	if (*log)[7].query != "limit=5&offset=10&status=bounced" {
		t.Fatal((*log)[7].query)
	}
}
