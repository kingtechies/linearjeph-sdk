package lof

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
)

// AuditGenesis is the prev_hash of audit event 1: 64 zeros.
const AuditGenesis = "0000000000000000000000000000000000000000000000000000000000000000"

// ChainResult is the outcome of VerifyChain.
type ChainResult struct {
	OK          bool
	HeadSeq     int64
	HeadHash    string
	FirstBadSeq int64 // 0 when OK
	Reason      string
}

// AuditHash computes hash = hex(SHA256(prevHash + "\n" + canonical_json({seq, at, actor, action, target, data})))
// (CONTRACT-v2 §D). event needs seq, at, actor, action, target and data; other keys (hash, prev_hash) are ignored.
func AuditHash(prevHash string, event map[string]any) (string, error) {
	body := map[string]any{}
	for _, k := range []string{"seq", "at", "actor", "action", "target", "data"} {
		v, ok := event[k]
		if !ok {
			return "", errors.New("lof: audit event is missing " + k)
		}
		body[k] = v
	}
	c, err := Canonical(body)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(prevHash+"\n"), c...))
	return hex.EncodeToString(sum[:]), nil
}

// VerifyChain recomputes a list of audit events (as returned by audit/events or audit/export, decoded with
// json.Unmarshal; float64 sequence numbers are fine) locally, with no network call. Events must be in order. When the
// first event is seq 1 its prev_hash must be the genesis value; an export that starts later is anchored on the
// prev_hash it carries. Each event's seq must follow the one before, each prev_hash must equal the previous hash and
// each hash must recompute. It never panics on malformed input.
func VerifyChain(events []map[string]any) ChainResult {
	var res ChainResult
	prev := ""
	for i, ev := range events {
		seq, ok := toInt64(ev["seq"])
		if !ok {
			return ChainResult{HeadSeq: res.HeadSeq, HeadHash: res.HeadHash, FirstBadSeq: int64(i + 1), Reason: "seq is not an integer"}
		}
		ph, _ := ev["prev_hash"].(string)
		h, _ := ev["hash"].(string)
		bad := func(why string) ChainResult {
			return ChainResult{HeadSeq: res.HeadSeq, HeadHash: res.HeadHash, FirstBadSeq: seq, Reason: why}
		}
		if i == 0 {
			if seq == 1 && ph != AuditGenesis {
				return bad("first prev_hash is not the genesis value")
			}
		} else {
			if seq != res.HeadSeq+1 {
				return bad("seq is not consecutive")
			}
			if !strings.EqualFold(ph, prev) {
				return bad("prev_hash does not match the previous hash")
			}
		}
		want, err := AuditHash(ph, ev)
		if err != nil {
			return bad(err.Error())
		}
		if !strings.EqualFold(want, h) {
			return bad("hash does not match the event")
		}
		res.HeadSeq, res.HeadHash = seq, want
		prev = want
	}
	res.OK = true
	return res
}

func toInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		if x == float64(int64(x)) {
			return int64(x), true
		}
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}
