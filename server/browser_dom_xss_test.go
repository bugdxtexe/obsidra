package server

import (
	"encoding/json"
	"net/url"
	"testing"
)

func TestXSSTestURLInjectsQueryParam(t *testing.T) {
	payload := `"><img src=x onerror="window.__obsidraXss=1">`
	got, err := xssTestURL("https://app.test/search?q=hello&page=2", "q", payload)
	if err != nil || got == "" {
		t.Fatalf("xssTestURL error=%v got=%q", err, got)
	}
	u, perr := url.Parse(got)
	if perr != nil {
		t.Fatalf("parse: %v", perr)
	}
	if u.Query().Get("q") != payload {
		t.Fatalf("q = %q, want payload", u.Query().Get("q"))
	}
	if u.Query().Get("page") != "2" {
		t.Fatalf("other query params lost: %q", u.RawQuery)
	}
	if u.Host != "app.test" || u.Path != "/search" {
		t.Fatalf("host/path changed: %v", u)
	}
	if _, err := xssTestURL("ftp://x/y", "q", "x"); err == nil {
		t.Fatal("non-http scheme accepted")
	}
}

func TestDomXssMarkerExecuted(t *testing.T) {
	cases := []struct {
		raw  string
		want bool
	}{
		{`"1"`, true}, {`"true"`, true}, {`"0"`, false}, {`""`, false}, {`" "`, false}, {`1`, true},
	}
	for _, c := range cases {
		if got := domXssMarkerExecuted(json.RawMessage(c.raw)); got != c.want {
			t.Fatalf("domXssMarkerExecuted(%s) = %v, want %v", c.raw, got, c.want)
		}
	}
}

func TestDomXssMarkerValueExecutedHandlesSpecialCharacters(t *testing.T) {
	if !domXssMarkerValueExecuted("1") || !domXssMarkerValueExecuted("true") {
		t.Fatal("marker values 1/true must be recognised")
	}
	// A marker containing a quote used to build invalid JSON via string
	// concatenation and report executed=false.
	if domXssMarkerValueExecuted(`1"`) || domXssMarkerValueExecuted(`x\`) {
		t.Fatal("non-marker strings must not be recognised")
	}
	if domXssMarkerValueExecuted("") || domXssMarkerValueExecuted("0") {
		t.Fatal("empty/0 markers must not be recognised")
	}
	// The old construction (`"` + value + `"`) is invalid JSON for a value
	// containing a quote, so the old code path read it as "not executed".
	var str string
	if err := json.Unmarshal([]byte(`"`+`1"`+`"`), &str); err == nil {
		t.Fatal("test premise broken: concatenated value unexpectedly valid JSON")
	}
	if domXssMarkerExecuted(json.RawMessage(`"` + `1"` + `"`)) {
		t.Fatal("malformed concatenated JSON must not be read as the marker")
	}
}
