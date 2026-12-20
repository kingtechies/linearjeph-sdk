package lof

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCanonicalSortsAndCompacts(t *testing.T) {
	var v any
	_ = json.Unmarshal([]byte(`{"b":[1,2,{"z":1,"a":null}],"a":"x y","é":true}`), &v)
	got, err := Canonical(v)
	if err != nil || string(got) != `{"a":"x y","b":[1,2,{"a":null,"z":1}],"é":true}` {
		t.Fatalf("%s %v", got, err)
	}
}

func TestCanonicalEscapes(t *testing.T) {
	got, _ := Canonical(map[string]any{"k": "a\"b\\c\n\x01<>& é"})
	if string(got) != "{\"k\":\"a\\\"b\\\\c\\n\\u0001<>& é\"}" {
		t.Fatalf("%q", got)
	}
}

func TestCanonicalStrictRejectsFloats(t *testing.T) {
	if _, err := CanonicalStrict(map[string]any{"a": 1.5}); err == nil {
		t.Fatal("float accepted")
	}
	if _, err := CanonicalStrict(map[string]any{"a": json.Number("1.5")}); err == nil {
		t.Fatal("float number accepted")
	}
	b, err := CanonicalStrict(map[string]any{"a": 3.0, "b": json.Number("7")})
	if err != nil || string(b) != `{"a":3,"b":7}` {
		t.Fatal(string(b), err)
	}
	if _, err := Canonical(map[string]any{"a": 1.5}); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalRejectsBadInput(t *testing.T) {
	if _, err := Canonical(map[string]any{"a": "\xff"}); err == nil {
		t.Fatal("invalid utf8 accepted")
	}
	deep := any("x")
	for i := 0; i < 100; i++ {
		deep = []any{deep}
	}
	if _, err := Canonical(deep); err == nil {
		t.Fatal("too deep accepted")
	}
}

func TestCanonicalStructAndInts(t *testing.T) {
	type s struct {
		B int    `json:"b"`
		A string `json:"a"`
	}
	b, err := Canonical(s{2, "x"})
	if err != nil || string(b) != `{"a":"x","b":2}` {
		t.Fatal(string(b), err)
	}
	b, _ = Canonical([]any{int8(-3), uint16(9), int64(1) << 60})
	if string(b) != `[-3,9,1152921504606846976]` {
		t.Fatal(string(b))
	}
}

func buildChain(n int) []map[string]any {
	var out []map[string]any
	prev := AuditGenesis
	for i := 1; i <= n; i++ {
		ev := map[string]any{"seq": float64(i), "at": "2026-12-20T10:00:0" + string(rune('0'+i)) + "Z", "actor": "ops@acme.ng",
			"action": "limit.change", "target": "acct_" + string(rune('0'+i)), "data": map[string]any{"to": float64(i * 1000), "note": "é"}}
		h, _ := AuditHash(prev, ev)
		ev["prev_hash"], ev["hash"] = prev, h
		out = append(out, ev)
		prev = h
	}
	return out
}

func TestVerifyChainThreeEvents(t *testing.T) {
	ch := buildChain(3)
	r := VerifyChain(ch)
	if !r.OK || r.HeadSeq != 3 || r.HeadHash != ch[2]["hash"] || r.FirstBadSeq != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestVerifyChainRoundTripsThroughJSON(t *testing.T) {
	raw, _ := json.Marshal(buildChain(3))
	var evs []map[string]any
	if err := json.Unmarshal(raw, &evs); err != nil {
		t.Fatal(err)
	}
	if r := VerifyChain(evs); !r.OK {
		t.Fatalf("%+v", r)
	}
}

func TestVerifyChainDetectsTamper(t *testing.T) {
	ch := buildChain(3)
	ch[1]["actor"] = "mallory"
	r := VerifyChain(ch)
	if r.OK || r.FirstBadSeq != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestVerifyChainDetectsGapAndReorderAndBadGenesis(t *testing.T) {
	ch := buildChain(3)
	if r := VerifyChain([]map[string]any{ch[0], ch[2]}); r.OK || r.FirstBadSeq != 3 {
		t.Fatalf("gap %+v", r)
	}
	if r := VerifyChain([]map[string]any{ch[1], ch[0]}); r.OK {
		t.Fatalf("reorder %+v", r)
	}
	bad := buildChain(1)
	bad[0]["prev_hash"] = strings.Repeat("1", 64)
	if r := VerifyChain(bad); r.OK || r.FirstBadSeq != 1 {
		t.Fatalf("genesis %+v", r)
	}
}

func TestVerifyChainPartialExportAndEmpty(t *testing.T) {
	ch := buildChain(4)
	if r := VerifyChain(ch[2:]); !r.OK || r.HeadSeq != 4 {
		t.Fatalf("%+v", r)
	}
	if r := VerifyChain(nil); !r.OK || r.HeadSeq != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestVerifyChainMalformedDoesNotPanic(t *testing.T) {
	for _, ev := range []map[string]any{{}, {"seq": "x"}, {"seq": 1.5}, {"seq": float64(1), "prev_hash": AuditGenesis}} {
		if r := VerifyChain([]map[string]any{ev}); r.OK {
			t.Fatalf("%v accepted", ev)
		}
	}
}
