package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOracleCLI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			io.WriteString(w, `{"tools":[{"key":"start.ask","basis":"framework","title":"Ask"}]}`)
			return
		}
		io.WriteString(w, `{"title":"Ask","plain":{"what":"W","means":"M","next":"N","trust":"T","words":[{"term":"a","meaning":"b"}]},"extra":1}`)
	}))
	defer srv.Close()
	t.Setenv("LINEARJEPH_SECRET_KEY", "ljp_sk_secret")
	t.Setenv("LINEARJEPH_INGEST_KEY", "")
	t.Setenv("LINEARJEPH_ENDPOINT", srv.URL)
	file := filepath.Join(t.TempDir(), "in.json")
	os.WriteFile(file, []byte(`{"question":"q"}`), 0o600)
	do := func(in string, args ...string) (int, string, string) {
		var out, errw bytes.Buffer
		stdin = strings.NewReader(in)
		code := run(args, &out, &errw)
		return code, out.String(), errw.String()
	}
	for _, c := range [][]string{{`{"question":"q"}`, "-"}, {"", file}} {
		code, out, errs := do(c[0], "oracle", "start.ask", "--input", c[1])
		if code != 0 || !strings.Contains(out, "What it means: M") || !strings.Contains(out, "  a: b") || strings.Contains(out, "extra") {
			t.Fatal(code, out, errs)
		}
	}
	if code, out, _ := do("", "oracle", "start.ask", "--json"); code != 0 || !strings.Contains(out, `"extra": 1`) {
		t.Fatal(code, out)
	}
	if code, out, _ := do("", "oracle", "tools"); code != 0 || !strings.Contains(out, "start.ask") {
		t.Fatal(code, out)
	}
	for _, bad := range []string{"private-words", `["private-words"]`, `{} private-words`, "null"} {
		if code, _, errs := do(bad, "oracle", "start.ask", "--input", "-"); code != 1 || strings.Contains(errs, "private") {
			t.Fatal(bad, code, errs)
		}
	}
	if code, _, _ := do("", "oracle"); code != 2 {
		t.Fatal("usage")
	}
}
