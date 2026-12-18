package traffic

import (
	"context"
	"path/filepath"
	"sort"
	"testing"
)

// AF-02 regression: the candidate LIMIT must count JavaScript candidates, not
// every exchange. A burst of newer JSON responses must not hide older in-scope
// JS bundles beyond an unfiltered sweep window.
func TestScopedJavaScriptExportDoesNotStarveOlderBundles(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	tr.record(newFlow("in.scope.test", "GET", "/old.js", nil, []byte("old js body"), withRespType("application/javascript")))
	tr.record(newFlow("in.scope.test", "GET", "/middle.js", nil, []byte("middle js body"), withRespType("text/javascript")))
	tr.record(newFlow("in.scope.test", "GET", "/newest.js", nil, []byte("newest js body"), withRespType("application/javascript")))
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=1000 WHERE url LIKE '%/old.js'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=2000 WHERE url LIKE '%/middle.js'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=3000 WHERE url LIKE '%/newest.js'`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		tr.record(newFlow("in.scope.test", "GET", "/api/nonjs", nil, []byte(`{"ok":true}`), withRespType("application/json")))
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=5000 WHERE url LIKE '%/api/nonjs'`); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "data", "protected", "tasks", "1", "js")
	recs, err := tr.ExportJavaScriptScoped(context.Background(), 2, dest, []string{"in.scope.test"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("export returned %d JS records at limit=2; older JS bundles are starved by newer non-JS traffic", len(recs))
	}
	for _, rec := range recs {
		if rec.SHA256 == "" || rec.Bytes == 0 {
			t.Fatalf("export returned an incomplete JS record: %+v", rec)
		}
	}
}

// AF-02 regression: incremental raw-JS export must use a stable (ts,id)
// cursor, including ties at the same second, and return every bundle exactly
// once across pages.
func TestScopedJavaScriptExportPageResumesByTimestampAndID(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	paths := []string{"/a.js", "/b.js", "/c.js", "/d.js", "/e.js"}
	times := []int64{1000, 1000, 2000, 3000, 4000}
	type wantPair struct {
		ts int64
		id string
	}
	var expected []wantPair
	for i, path := range paths {
		tr.record(newFlow("in.scope.test", "GET", path, nil, []byte("unique body for "+path), withRespType("application/javascript")))
		fullURL := "http://in.scope.test" + path
		var id string
		if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE url=?`, fullURL).Scan(&id); err != nil {
			t.Fatalf("lookup exchange %s: %v", fullURL, err)
		}
		if _, err := tr.db.Exec(`UPDATE exchanges SET ts=? WHERE id=?`, times[i], id); err != nil {
			t.Fatal(err)
		}
		expected = append(expected, wantPair{ts: times[i], id: id})
	}
	sort.Slice(expected, func(i, j int) bool {
		if expected[i].ts != expected[j].ts {
			return expected[i].ts < expected[j].ts
		}
		return expected[i].id < expected[j].id
	})

	dest := filepath.Join(t.TempDir(), "data", "protected", "tasks", "1", "js")
	var got []string
	var cursor JavaScriptCursor
	for pageNo := 0; pageNo < len(paths); pageNo++ {
		page, err := tr.ExportJavaScriptScopedPage(context.Background(), 1, dest, []string{"in.scope.test"}, 0, cursor)
		if err != nil {
			t.Fatalf("page %d: %v", pageNo, err)
		}
		if len(page.Records) != 1 {
			t.Fatalf("page %d returned %d records, want 1 (cursor=%+v)", pageNo, len(page.Records), cursor)
		}
		got = append(got, page.Records[0].ID)
		cursor = page.Cursor
	}
	for i := range expected {
		if got[i] != expected[i].id {
			t.Fatalf("page order[%d] = %q, want %q (ts=%d); all page ids=%v, expected=%v", i, got[i], expected[i].id, expected[i].ts, got, expected)
		}
	}
	page, err := tr.ExportJavaScriptScopedPage(context.Background(), 1, dest, []string{"in.scope.test"}, 0, cursor)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Records) != 0 {
		t.Fatalf("page after cursor end returned %+v, want none", page.Records)
	}
}

// AF-02 regression: a body read failure on a later candidate must fail the page
// and provide no cursor; retrying from the previous cursor after restoring the
// body must export all bundles instead of skipping the failed one.
func TestScopedJavaScriptExportPageReturnsNoCursorOnReadError(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()
	tr.record(newFlow("in.scope.test", "GET", "/first.js", nil, []byte("first body"), withRespType("application/javascript")))
	tr.record(newFlow("in.scope.test", "GET", "/second.js", nil, []byte("second body"), withRespType("application/javascript")))
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=1000 WHERE url LIKE '%/first.js'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET ts=2000 WHERE url LIKE '%/second.js'`); err != nil {
		t.Fatal(err)
	}
	var secondID string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE url LIKE '%/second.js'`).Scan(&secondID); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`DELETE FROM exchange_bodies WHERE id=?`, secondID); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "data", "protected", "tasks", "1", "js")
	page, err := tr.ExportJavaScriptScopedPage(context.Background(), 10, dest, []string{"in.scope.test"}, 0, JavaScriptCursor{})
	if err == nil {
		t.Fatal("page with an unreadable candidate must return an error")
	}
	if len(page.Records) != 0 || page.Cursor != (JavaScriptCursor{}) {
		t.Fatalf("failed page must not hand the caller records or an advanced cursor: %+v", page)
	}
	// Restoring the body and retrying from the original cursor must export both.
	if _, err := tr.db.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		secondID, "GET /second.js HTTP/1.1", []byte{}, "HTTP/1.1 200 OK", []byte("second body")); err != nil {
		t.Fatal(err)
	}
	page, err = tr.ExportJavaScriptScopedPage(context.Background(), 10, dest, []string{"in.scope.test"}, 0, JavaScriptCursor{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Records) != 2 {
		t.Fatalf("retry after restoring body returned %d records, want 2: %+v", len(page.Records), page.Records)
	}
}
