package products

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
)

const lofBase = "/api/v1/lof"

type lofKeyCtx struct{}

// WithIdempotencyKey sets the Idempotency-Key of the next LOF write made with ctx. Without it Assess uses the
// request's event_id and every other write gets a random key, so a retry after a timeout is never applied twice.
func WithIdempotencyKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, lofKeyCtx{}, key)
}

// Lof is the LOF (Layers of Fintech) namespace. The API key needs the "lof" scope and the organization an active LOF
// subscription. Use it from your server only: never ship an ljk_ key in a browser or mobile app. Tokenise identifiers
// first with the lof package (lof.Tokenize) so raw BVN, NIN, phone, email and account numbers never leave your system.
//
// Reads retry 429, 5xx and network errors like every other namespace. Writes carry an Idempotency-Key and are retried
// the same way, because the key makes a repeat safe.
type Lof struct{ c *Client }

func (l *Lof) get(ctx context.Context, path string, q Query) (JSON, error) {
	return l.c.get(ctx, lofBase+path, q)
}

func (l *Lof) write(ctx context.Context, method, path string, body any, fallbackKey string) (JSON, error) {
	key, _ := ctx.Value(lofKeyCtx{}).(string)
	if key == "" {
		key = fallbackKey
	}
	if key == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		key = "lof-" + hex.EncodeToString(b)
	}
	hdr := map[string]string{"Idempotency-Key": key}
	var last error
	for attempt := 0; attempt <= l.c.o.Retries; attempt++ {
		if attempt > 0 {
			if err := sleep(ctx, l.c.delay(attempt, last)); err != nil {
				return nil, err
			}
		}
		j, err := l.c.RequestWithHeaders(ctx, method, lofBase+path, body, nil, hdr)
		if err == nil {
			return j, nil
		}
		last = err
		var ae *ApiError
		if errors.As(err, &ae) {
			if ae.Status != 429 && ae.Status < 500 {
				return nil, err
			}
		} else if ctx.Err() != nil {
			return nil, err
		}
	}
	return nil, last
}

func lofID(id string) (string, error) {
	if !cardID.MatchString(id) {
		return "", errors.New("linearjeph: assessment id is not valid")
	}
	return url.PathEscape(id), nil
}

// Status reports whether the organization is subscribed: {subscribed, tier, interval, current_period_end}.
func (l *Lof) Status(ctx context.Context) (JSON, error) { return l.get(ctx, "/status", nil) }

// Overview is the dashboard summary: decisions, top reasons, the ten layers, posture, reconciliation and network.
func (l *Lof) Overview(ctx context.Context) (JSON, error) { return l.get(ctx, "/overview", nil) }

// Assess scores one event and answers {assessment_id, decision, score, layers, reasons, consortium, limits, algorithm}.
// req needs "event" and should carry a unique "event_id" (used as the Idempotency-Key). Identifiers must be tokens.
func (l *Lof) Assess(ctx context.Context, req JSON) (JSON, error) {
	return l.write(ctx, "POST", "/assess", req, Str(req, "event_id"))
}

// Outcome feeds the real result of an assessment back for calibration: fraud, legit, chargeback or mule.
func (l *Lof) Outcome(ctx context.Context, assessmentID, outcome string) (JSON, error) {
	id, err := lofID(assessmentID)
	if err != nil {
		return nil, err
	}
	switch outcome {
	case "fraud", "legit", "chargeback", "mule":
	default:
		return nil, errors.New("linearjeph: outcome must be fraud, legit, chargeback or mule")
	}
	return l.write(ctx, "POST", "/assessments/"+id+"/outcome", JSON{"outcome": outcome}, "")
}

// Assessments lists past assessments. decision and event filter when not empty; limit and offset when not zero.
func (l *Lof) Assessments(ctx context.Context, decision, event string, limit, offset int) (JSON, error) {
	q := Query{}
	if decision != "" {
		q["decision"] = decision
	}
	if event != "" {
		q["event"] = event
	}
	if limit > 0 {
		q["limit"] = strconv.Itoa(limit)
	}
	if offset > 0 {
		q["offset"] = strconv.Itoa(offset)
	}
	return l.get(ctx, "/assessments", q)
}

// Check looks identifiers (tokens, {kind, token}) and raw IPs up in the consortium: {hits: [...]}.
func (l *Lof) Check(ctx context.Context, identifiers []JSON, ips []string) (JSON, error) {
	if identifiers == nil {
		identifiers = []JSON{}
	}
	if ips == nil {
		ips = []string{}
	}
	return l.write(ctx, "POST", "/consortium/check", JSON{"identifiers": identifiers, "ips": ips}, "")
}

// Report files a consortium report (kind, token or ip, category, description, evidence_refs, occurred_at). It stays
// pending until LOF staff review it.
func (l *Lof) Report(ctx context.Context, report JSON) (JSON, error) {
	return l.write(ctx, "POST", "/consortium/reports", report, "")
}

// Reports lists your organization's own consortium reports with their status.
func (l *Lof) Reports(ctx context.Context) (JSON, error) {
	return l.get(ctx, "/consortium/reports", nil)
}

// PolicyGet returns the current policy.
func (l *Lof) PolicyGet(ctx context.Context) (JSON, error) { return l.get(ctx, "/policy", nil) }

// PolicyPut replaces the policy (deny, review, step_up, step_up_events, consortium_identity_action, ...).
func (l *Lof) PolicyPut(ctx context.Context, policy JSON) (JSON, error) {
	return l.write(ctx, "PUT", "/policy", policy, "")
}

// Posture sends a lof.manifest/1 manifest (never source code) and returns the scored run.
func (l *Lof) Posture(ctx context.Context, manifest JSON) (JSON, error) {
	return l.write(ctx, "POST", "/posture", manifest, "")
}

// PostureLatest returns the latest posture run.
func (l *Lof) PostureLatest(ctx context.Context) (JSON, error) { return l.get(ctx, "/posture", nil) }

// LedgerSnapshot reconciles a day: {as_of, accounts: [{ref, kind, balance_kobo}], bank_balance_kobo, tolerance_kobo}.
// All amounts are integer kobo. The answer is {id, status: balanced|break, difference_kobo, explain}.
func (l *Lof) LedgerSnapshot(ctx context.Context, snapshot JSON) (JSON, error) {
	return l.write(ctx, "POST", "/ledger/snapshots", snapshot, "")
}

// Sweep records a sweep between two ledger accounts: {from_ref, to_ref, amount_kobo, at, reference}.
func (l *Lof) Sweep(ctx context.Context, sweep JSON) (JSON, error) {
	return l.write(ctx, "POST", "/ledger/sweeps", sweep, "")
}

// Ledger returns the last snapshots and sweeps and the current status.
func (l *Lof) Ledger(ctx context.Context) (JSON, error) { return l.get(ctx, "/ledger", nil) }
