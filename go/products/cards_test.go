package products

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

func TestCardsReadAndShapes(t *testing.T) {
	list := any([]any{map[string]any{"id": 7, "last4": "6610"}})
	c, log := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		switch r.URL.Path {
		case "/api/v1/cards":
			writeJSON(w, 200, list)
		case "/api/v1/cards/7":
			writeJSON(w, 200, map[string]any{"id": 7, "balance": "42.00", "currency": "USD"})
		case "/api/v1/cards/7/transactions":
			writeJSON(w, 200, map[string]any{"results": []any{map[string]any{"id": 1}}})
		default:
			writeJSON(w, 403, map[string]any{"error": map[string]any{"code": "scope_denied", "message": "no"}})
		}
	})
	ctx := context.Background()
	j, err := c.Cards.List(ctx)
	if err != nil || len(Results(j)) != 1 {
		t.Fatal(j, err)
	}
	list = map[string]any{"results": []any{map[string]any{"id": 8}}}
	if j, err = c.Cards.List(ctx); err != nil || Int(Results(j)[0], "id") != 8 {
		t.Fatal(j, err)
	}
	if j, err = c.Cards.Get(ctx, "7"); err != nil || Str(j, "balance") != "42.00" {
		t.Fatal(j, err)
	}
	if _, err = c.Cards.Transactions(ctx, "7", 5, 10); err != nil {
		t.Fatal(err)
	}
	last := (*log)[len(*log)-1]
	if last.query != "limit=5&offset=10" || last.auth != "Bearer "+fakeKey() {
		t.Fatalf("%+v", last)
	}
	if _, err = c.Cards.Get(ctx, "../x"); err == nil {
		t.Fatal("bad id accepted")
	}
	if _, err = c.Cards.Get(ctx, "9"); err == nil {
		t.Fatal("expected error")
	} else if ae, ok := err.(*ApiError); !ok || ae.Status != 403 || ae.Code != "scope_denied" {
		t.Fatal(err)
	}
}

func TestCardsPay(t *testing.T) {
	var body string
	c, _ := server(t, func(w http.ResponseWriter, r *http.Request, s seen) {
		body = s.body
		if r.URL.Path == "/api/v1/x/approve" {
			writeJSON(w, 202, map[string]any{"status": "approval_pending", "approval": 31})
			return
		}
		writeJSON(w, 201, map[string]any{"id": 9, "status": "paid"})
	})
	ctx := context.Background()
	res, err := c.Cards.Pay(ctx, "/api/v1/x/order", JSON{"sku": "s"}, "7")
	if err != nil || res.Pending != nil || Str(res.Order, "status") != "paid" {
		t.Fatal(res, err)
	}
	var b map[string]any
	_ = json.Unmarshal([]byte(body), &b)
	if b["pay_with"] != "ljcard" || b["ljcard_id"] != "7" || b["sku"] != "s" {
		t.Fatal(b)
	}
	res, err = c.Cards.Pay(ctx, "/api/v1/x/approve", JSON{}, "7")
	if err != nil || res.Pending == nil || res.Pending.Approval != "31" || res.Pending.Status() != "approval_pending" {
		t.Fatal(res, err)
	}
}
