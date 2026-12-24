// The decision log: saved forecasts that are checked against what happened.

package prophecy

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strconv"
	"time"
)

const decisionsPath = "/api/v1/prophecy/sdk/decisions"

// Decisions returns {"decisions": [...], "max": 500}. status is open, due, reviewed, dropped or "" for all.
func (c *Client) Decisions(ctx context.Context, status string) (map[string]any, error) {
	path := decisionsPath
	if status != "" {
		path += "?status=" + url.QueryEscape(status)
	}
	return c.decisionCall(ctx, "GET", path, nil, "")
}

// CreateDecision saves a forecast to check later and returns {"decision", "result"}. Fields: title, metric, low, likely,
// high, and optionally baseline, review_on (a day), probability (0-1), kill_value, note.
func (c *Client) CreateDecision(ctx context.Context, decision map[string]any, opts ...OracleOptions) (map[string]any, error) {
	own := ""
	if len(opts) > 0 {
		own = opts[0].IdempotencyKey
	}
	key, err := idempotencyKey(own)
	if err != nil {
		return nil, err
	}
	return c.decisionCall(ctx, "POST", decisionsPath, decision, key)
}

// UpdateDecision changes actual, status (open, dropped, reviewed), review_on or note and returns {"decision"}.
func (c *Client) UpdateDecision(ctx context.Context, id int, changes map[string]any) (map[string]any, error) {
	if id < 1 {
		return nil, errors.New("prophecy: decision id must be a positive whole number")
	}
	return c.decisionCall(ctx, "PATCH", decisionsPath+"/"+strconv.Itoa(id), changes, "")
}

func (c *Client) decisionCall(ctx context.Context, method, path string, fields map[string]any, key string) (map[string]any, error) {
	if c == nil {
		return nil, errors.New("prophecy: call Init first")
	}
	if c.o.SecretKey == "" {
		return nil, errors.New("prophecy: Options.SecretKey is required for this call")
	}
	var body any
	if method != "GET" {
		copied := make(map[string]any, len(fields))
		for k, v := range fields {
			copied[k] = v
		}
		switch t := copied["review_on"].(type) { // a day, not a date and time
		case time.Time:
			copied["review_on"] = DateOf(t)
		case *time.Time:
			if t != nil {
				copied["review_on"] = DateOf(*t)
			}
		}
		raw, err := json.Marshal(wireValue(reflect.ValueOf(copied)))
		if err != nil {
			return nil, errors.New("prophecy: input cannot be encoded as JSON")
		}
		body = json.RawMessage(raw)
	}
	_, data, err := c.do(ctx, method, path, body, true, key)
	if err != nil {
		return nil, apiError(err)
	}
	var out map[string]any
	if json.Unmarshal(data, &out) != nil || out == nil {
		return nil, errors.New("prophecy: invalid response from the server")
	}
	return out, nil
}

// Decisions, CreateDecision and UpdateDecision on the package-level client.
func Decisions(ctx context.Context, status string) (map[string]any, error) {
	return def().Decisions(ctx, status)
}

// CreateDecision saves a forecast using the package-level client.
func CreateDecision(ctx context.Context, decision map[string]any, opts ...OracleOptions) (map[string]any, error) {
	return def().CreateDecision(ctx, decision, opts...)
}

// UpdateDecision changes a saved forecast using the package-level client.
func UpdateDecision(ctx context.Context, id int, changes map[string]any) (map[string]any, error) {
	return def().UpdateDecision(ctx, id, changes)
}
