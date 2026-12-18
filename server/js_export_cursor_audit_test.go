package server

import (
	"context"
	"fmt"
	neturl "net/url"
	"strings"
	"testing"
)

// seedJSAuditExchange records an arbitrary in-scope response type in the
// traffic fixture (raw JS or an HTML page with inline scripts).
func seedJSAuditExchange(t *testing.T, f *jsPipelineFixture, id, rawURL, contentType string, body []byte, ts int64) {
	t.Helper()
	parsed, err := neturl.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.manager.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
	VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, ts, parsed.Hostname(), "GET", parsed.Path, rawURL, 200, contentType, 0, len(body), ""); err != nil {
		t.Fatalf("seed JS audit exchange %s: %v", id, err)
	}
	seedJSAuditBody(t, f, id, rawURL, body)
}

func seedJSAuditBody(t *testing.T, f *jsPipelineFixture, id, rawURL string, body []byte) {
	t.Helper()
	parsed, err := neturl.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.manager.traffic.DB().Exec(`INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, "GET "+parsed.Path+" HTTP/1.1", []byte{}, "HTTP/1.1 200 OK", body); err != nil {
		t.Fatalf("seed JS audit body %s: %v", id, err)
	}
}

// AF-02 regression: the automatic JS pipeline used a single timestamp
// watermark and descending export. With three bundles and limit=2 the first
// cycle exported the two newest, then set the watermark to the oldest of those
// two, so the third (older) bundle could never be exported. A cursor over the
// stable (ts,id) ordering must drain all bundles across cycles.
func TestAutoJSPipelinePaginatesOlderBundlesAcrossCursorPages(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	base := jsPipelineSeedTS(t, f)
	for i, body := range []string{
		`fetch("/api/page-one");`,
		`fetch("/api/page-two");`,
		`fetch("/api/page-three");`,
	} {
		id := fmt.Sprintf("jsaudit-page-%d-%d", f.taskID, i)
		rawURL := fmt.Sprintf("https://static.%s/assets/page-%d.js", f.baseHost, i)
		seedJSAuditExchange(t, f, id, rawURL, "application/javascript", []byte(body), base+int64(i))
	}

	analyzed, _ := f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 2)
	if analyzed != 2 {
		t.Fatalf("first cycle analyzed=%d, want 2", analyzed)
	}
	if rows := f.jsFileRows(t); len(rows) != 2 {
		t.Fatalf("after first cycle js_files=%d, want 2: %+v", len(rows), rows)
	}
	analyzed, _ = f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 2)
	if analyzed != 1 {
		t.Fatalf("second cycle analyzed=%d, want the remaining older bundle (1); the cursor must resume after the exported (ts,id) pair", analyzed)
	}
	analyzed, _ = f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 2)
	if analyzed != 0 {
		t.Fatalf("third cycle analyzed=%d, want 0 after all bundles were drained: %+v", analyzed, f.jsFileRows(t))
	}
	if rows := f.jsFileRows(t); len(rows) != 3 {
		t.Fatalf("final js_files=%d, want all 3 bundles: %+v", len(rows), rows)
	}
}

// AF-02 regression: inline exports had no cursor of their own. With two HTML
// documents each carrying an inline script and limit=1, the old descending
// export returned the newest document and the shared watermark skipped the
// older document forever. Document-level (ts,id) pagination must drain both.
func TestAutoJSPipelinePaginatesInlineScriptsAcrossDocuments(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	base := jsPipelineSeedTS(t, f)
	for i := 0; i < 2; i++ {
		id := fmt.Sprintf("jsaudit-inline-%d-%d", f.taskID, i)
		rawURL := fmt.Sprintf("https://www.%s/page-%d.html", f.baseHost, i)
		body := fmt.Sprintf(`<html><body><script>fetch("/api/inline-document-%d");window.__auditInline=%d;</script></body></html>`, i, i)
		seedJSAuditExchange(t, f, id, rawURL, "text/html; charset=utf-8", []byte(body), base+int64(i))
	}

	analyzed, _ := f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 1)
	if analyzed != 1 {
		t.Fatalf("first inline cycle analyzed=%d, want 1", analyzed)
	}
	analyzed, _ = f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 1)
	if analyzed != 1 {
		t.Fatalf("second inline cycle analyzed=%d, want the older document's inline script (1); inline export has no resume cursor", analyzed)
	}
	analyzed, _ = f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 1)
	if analyzed != 0 {
		t.Fatalf("third inline cycle analyzed=%d, want 0 after both documents drained: %+v", analyzed, f.jsFileRows(t))
	}
	if rows := f.jsFileRows(t); len(rows) != 2 {
		t.Fatalf("final js_files=%d, want both inline documents: %+v", len(rows), rows)
	}
}

// AF-02 regression: a failed raw-JS export must not advance a cursor past the
// failed bundle just because an inline export in the same cycle succeeded.
// Here the older raw bundle's body is temporarily unreadable while a newer
// HTML document exports successfully. After the raw body is restored, the next
// cycle must retry and analyze the raw bundle.
func TestAutoJSPipelineExportErrorDoesNotSkipRawBundle(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	base := jsPipelineSeedTS(t, f)
	rawID := fmt.Sprintf("jsaudit-error-raw-%d", f.taskID)
	rawURL := fmt.Sprintf("https://static.%s/assets/retry.js", f.baseHost)
	rawBody := []byte(`fetch("/api/retry-raw");`)
	seedJSAuditExchange(t, f, rawID, rawURL, "application/javascript", rawBody, base)

	inlineID := fmt.Sprintf("jsaudit-error-inline-%d", f.taskID)
	inlineURL := fmt.Sprintf("https://www.%s/retry.html", f.baseHost)
	inlineBody := []byte(`<html><body><script>fetch("/api/inline-survives");</script></body></html>`)
	seedJSAuditExchange(t, f, inlineID, inlineURL, "text/html", inlineBody, base+5)

	if _, err := f.manager.traffic.DB().Exec(`DELETE FROM exchange_bodies WHERE id=?`, rawID); err != nil {
		t.Fatalf("corrupt raw body: %v", err)
	}
	analyzed, _ := f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 25)
	if analyzed != 1 {
		t.Fatalf("cycle with unreadable raw bundle analyzed=%d, want the inline document still analyzed (1)", analyzed)
	}
	for _, row := range f.jsFileRows(t) {
		if strings.Contains(row.URL, "retry.js") {
			t.Fatalf("unreadable raw bundle was registered despite export failure: %+v", row)
		}
	}

	seedJSAuditBody(t, f, rawID, rawURL, rawBody)
	analyzed, _ = f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 25)
	if analyzed != 1 {
		t.Fatalf("after raw body restoration analyzed=%d, want the raw bundle retried (1): export error advanced the shared watermark past it", analyzed)
	}
	foundRaw := false
	for _, row := range f.jsFileRows(t) {
		if strings.Contains(row.URL, "retry.js") {
			foundRaw = true
		}
	}
	if !foundRaw {
		t.Fatalf("restored raw bundle was not registered: %+v", f.jsFileRows(t))
	}
}
