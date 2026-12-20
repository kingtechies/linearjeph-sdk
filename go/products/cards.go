package products

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"
)

const cardsBase = "/api/v1/cards"

var cardID = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Cards reads LJ Cards. The API key needs the "cards" scope. It is read only: creating, funding, closing, revealing
// and sharing cards happens in the dashboard and is deliberately not offered here.
type Cards struct{ c *Client }

func checkCardID(id string) error {
	if !cardID.MatchString(id) {
		return errors.New("linearjeph: card id is not valid")
	}
	return nil
}

// List returns the cards your organization can spend from, always as {"results": [...]} (the API may answer a bare list).
func (k *Cards) List(ctx context.Context) (JSON, error) {
	j, err := k.c.get(ctx, cardsBase, nil)
	if err != nil {
		return nil, err
	}
	if d, ok := j["data"]; ok && j["results"] == nil {
		return JSON{"results": d}, nil
	}
	return j, nil
}

// Get returns one card: masked number, last4, exp, status, balance, currency, limits, monthly_spent.
func (k *Cards) Get(ctx context.Context, id string) (JSON, error) {
	if err := checkCardID(id); err != nil {
		return nil, err
	}
	return k.c.get(ctx, cardsBase+"/"+url.PathEscape(id), nil)
}

// Transactions lists a card's transactions. limit and offset are skipped when zero.
func (k *Cards) Transactions(ctx context.Context, id string, limit, offset int) (JSON, error) {
	if err := checkCardID(id); err != nil {
		return nil, err
	}
	q := Query{}
	if limit > 0 {
		q["limit"] = strconv.Itoa(limit)
	}
	if offset > 0 {
		q["offset"] = strconv.Itoa(offset)
	}
	return k.c.get(ctx, cardsBase+"/"+url.PathEscape(id)+"/transactions", q)
}

// ApprovalPending is the answer of an order that needs a team approval before the card is charged (HTTP 202).
type ApprovalPending struct {
	Approval string // the approval request id
	Body     JSON
}

func (a *ApprovalPending) Error() string {
	return "linearjeph: order awaits approval " + a.Approval
}

// Status is always "approval_pending".
func (a *ApprovalPending) Status() string { return "approval_pending" }

// PayResult is what Pay returns: either Order (the decoded answer) or Pending is set.
type PayResult struct {
	Order   JSON
	Pending *ApprovalPending
}

// Pay POSTs an order to path (such as "/api/v1/...") paying with an LJ Card (payWithCard). cardID may be empty to let
// the server pick the default card. A 202 answer comes back as PayResult.Pending.
func (k *Cards) Pay(ctx context.Context, path string, body JSON, cardID string) (*PayResult, error) {
	merged := JSON{}
	for key, v := range body {
		merged[key] = v
	}
	merged["pay_with"] = "ljcard"
	if cardID != "" {
		if err := checkCardID(cardID); err != nil {
			return nil, err
		}
		merged["ljcard_id"] = cardID
	}
	data, _, status, err := k.c.doFull(ctx, "POST", path, merged, nil, nil)
	if err != nil {
		return nil, err
	}
	order := JSON{}
	if len(data) > 0 {
		_ = json.Unmarshal(data, &order)
	}
	if status == 202 || Str(order, "status") == "approval_pending" {
		return &PayResult{Order: order, Pending: &ApprovalPending{Approval: idString(order["approval"]), Body: order}}, nil
	}
	return &PayResult{Order: order}, nil
}

func idString(v any) string {
	switch x := v.(type) {
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case string:
		return x
	case nil:
		return ""
	}
	return ""
}
