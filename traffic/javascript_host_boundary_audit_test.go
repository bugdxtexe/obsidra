package traffic

import (
	"context"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// AF-09 regression: the scoped JS export used an unanchored SQL `host LIKE
// '%suffix'`, so suffix `in.scope.test` also matched `notin.scope.test` and
// `evilin.scope.test`. Only the exact host and true subdomains are in scope.
func TestScopedJavaScriptExportEnforcesHostLabelBoundary(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	tr.record(newFlow("in.scope.test", "GET", "/exact.js", nil, []byte("var exact = 1;"), withRespType("application/javascript")))
	tr.record(newFlow("static.in.scope.test", "GET", "/sub.js", nil, []byte("var sub = 1;"), withRespType("application/javascript")))
	tr.record(newFlow("notin.scope.test", "GET", "/foreign.js", nil, []byte("var foreign = 1;"), withRespType("application/javascript")))
	tr.record(newFlow("evilin.scope.test", "GET", "/lookalike.js", nil, []byte("var lookalike = 1;"), withRespType("application/javascript")))
	tr.record(newFlow("example.com", "GET", "/root.js", nil, []byte("var root = 1;"), withRespType("application/javascript")))
	tr.record(newFlow("notexample.com", "GET", "/not.js", nil, []byte("var not = 1;"), withRespType("application/javascript")))

	dest := filepath.Join(t.TempDir(), "data", "protected", "tasks", "1", "js")
	recs, err := tr.ExportJavaScriptScoped(context.Background(), 100, dest, []string{"in.scope.test"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(recs))
	for _, rec := range recs {
		got = append(got, rec.URL)
	}
	sort.Strings(got)
	want := []string{
		"http://in.scope.test/exact.js",
		"http://static.in.scope.test/sub.js",
	}
	if len(got) != len(want) || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("scoped export hosts = %v, want exactly %v (unanchored suffix match leaked a foreign host)", got, want)
	}

	// A company scope suffix (`example.com`) must not admit `notexample.com`.
	dest2 := filepath.Join(t.TempDir(), "data", "protected", "tasks", "2", "js")
	recs2, err := tr.ExportJavaScriptScoped(context.Background(), 100, dest2, []string{"example.com"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range recs2 {
		if strings.Contains(rec.URL, "notexample.com") {
			t.Fatalf("company suffix example.com exported lookalike %s", rec.URL)
		}
	}
	if len(recs2) != 1 || recs2[0].URL != "http://example.com/root.js" {
		t.Fatalf("example.com scoped export = %+v, want only the exact-domain bundle", recs2)
	}
}

// AF-09 (inline half): inline script export shares the same host filter and
// must not extract HTML-script content from suffix-lookalike hosts.
func TestScopedInlineScriptExportEnforcesHostLabelBoundary(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	for i, host := range []string{"www.in.scope.test", "notin.scope.test", "evilin.scope.test"} {
		page := []byte(`<html><body><script>window.inlineAuditMarker = "in-scope-inline-marker-` + host + `"; fetch("/api/x` + string(rune('0'+i)) + `");</script></body></html>`)
		tr.record(newFlow(host, "GET", "/"+host+".html", nil, page, withRespType("text/html; charset=utf-8")))
	}

	dest := filepath.Join(t.TempDir(), "data", "protected", "tasks", "3", "js")
	recs, err := tr.ExportInlineScriptsScopedPage(context.Background(), 100, dest, []string{"in.scope.test"}, 0, JavaScriptCursor{})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs.Records) == 0 {
		t.Fatal("in-scope inline script was not exported")
	}
	for _, rec := range recs.Records {
		if !strings.Contains(rec.URL, "www.in.scope.test") {
			t.Fatalf("inline export leaked a suffix-lookalike host record: %s", rec.URL)
		}
	}
}

// AF-09 boundary helper edge: an in-scope empty page scan must not report a
// foreign-host exchange as its resume boundary; that cursor would skip real
// in-scope exchanges captured slightly earlier.
func TestScopedJSCursorBoundaryIgnoresForeignHosts(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	tr.record(newFlow("notin.scope.test", "GET", "/foreign.js", nil, []byte("var foreign = 1;"), withRespType("application/javascript")))
	tr.record(newFlow("other.test", "GET", "/other.js", nil, []byte("var other = 1;"), withRespType("application/javascript")))

	dest := filepath.Join(t.TempDir(), "data", "protected", "tasks", "4", "js")
	page, err := tr.ExportJavaScriptScopedPage(context.Background(), 10, dest, []string{"in.scope.test"}, 0, JavaScriptCursor{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Records) != 0 {
		t.Fatalf("foreign hosts were exported: %+v", page.Records)
	}
	if page.Cursor.TS != 0 || page.Cursor.ID != "" {
		t.Fatalf("empty in-scope page cursor = %+v, want zero (foreign exchange must not become the resume boundary)", page.Cursor)
	}
}
