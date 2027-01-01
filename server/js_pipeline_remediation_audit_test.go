package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	pgdb "obsidra/db"
	"obsidra/jsanalysis"
	"obsidra/traffic"
)

func seedJSPipelineAuditFile(t *testing.T, f *jsPipelineFixture, rawURL string, body []byte, status string, metadata map[string]any) (pgdb.JSFile, int64) {
	t.Helper()
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])
	if err := os.MkdirAll(f.protectedJSDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.protectedJSDir(), sha+".js")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	taskID := f.taskID
	file, err := f.manager.PG().JavaScript().PutFile(pgdb.JSFile{
		TaskID:      &taskID,
		URL:         rawURL,
		ContentType: "application/javascript",
		SHA256:      sha,
		Path:        path,
		Bytes:       int64(len(body)),
		Status:      200,
		Metadata:    map[string]any{"audit_fixture": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := f.manager.PG().JavaScript().PutRecord(pgdb.JSAnalysisRecord{
		FileID:   file.ID,
		Analyzer: jsanalysis.AnalyzerName,
		Version:  jsanalysis.DefaultAnalyzerVersion,
		Status:   status,
		Error:    "audit fixture failure",
		Metadata: metadata,
	})
	if err != nil {
		t.Fatal(err)
	}
	return file, rec.ID
}

func countPipelineAuditRows(t *testing.T, f *jsPipelineFixture, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.manager.PG().QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	return n
}

// AF-10 regression: the lazy JS/source-map fetch client had no CheckRedirect,
// so an authorized in-scope URL could 302 to an out-of-scope or internal host
// and Go would follow it through the proxy. The redirect target must be
// re-authorized on every hop; an in-scope redirect must still be followed.
func TestJSLazyFetchRechecksRedirectHostAuthorization(t *testing.T) {
	f := newJSPipelineFixture(t, true)

	var mu sync.Mutex
	var hosts []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, strings.ToLower(r.Host))
		mu.Unlock()
		switch strings.ToLower(r.Host) {
		case "static." + f.baseHost:
			http.Redirect(w, r, "http://evil.example.invalid/owned.js.map", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}
	})
	srv := httptest.NewUnstartedServer(handler)
	tr, err := traffic.Open(filepath.Join(f.manager.dir, "traffic-lazy-redirect"), srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("open local traffic proxy-bound recorder: %v", err)
	}
	oldTraffic := f.manager.traffic
	f.manager.traffic = tr
	t.Cleanup(func() {
		_ = tr.Close()
		f.manager.traffic = oldTraffic
	})
	srv.Start()
	t.Cleanup(srv.Close)

	initialURL := "http://static." + f.baseHost + "/assets/app.js.map"
	file, recID := seedJSPipelineAuditFile(t, f, "https://static."+f.baseHost+"/assets/app.js", []byte("fetch('/api/audit');"), pgdb.JSStatusAnalyzed, map[string]any{
		"classification": map[string]any{"kind": "first_party"},
		"source_map":     map[string]any{"url": initialURL},
	})
	entry := jsPipelineFileOut{ID: file.ID, URL: file.URL, SHA256: file.SHA256, RecordID: recID, Classification: jsanalysis.BundleFirstParty}
	f.server.emitJSMiningHintsAndFetchLazy(context.Background(), f.taskID, f.expID, file, entry)

	mu.Lock()
	gotHosts := append([]string(nil), hosts...)
	mu.Unlock()
	sawInitial := false
	for _, host := range gotHosts {
		if host == "static."+f.baseHost {
			sawInitial = true
		}
		if host == "evil.example.invalid" {
			t.Fatalf("lazy source-map fetch followed a redirect to an unauthorized host: requests=%v", gotHosts)
		}
	}
	if !sawInitial {
		t.Fatalf("test harness did not observe the initial authorized request through the local proxy: requests=%v", gotHosts)
	}
}

// Compatibility for AF-10: redirects between two AUTHORIZED in-scope hosts
// (e.g. bundle host -> CDN subdomain) must still be followed.
func TestJSLazyFetchAllowsAuthorizedRedirect(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	var mu sync.Mutex
	var hosts []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, strings.ToLower(r.Host))
		mu.Unlock()
		if strings.ToLower(r.Host) == "static."+f.baseHost {
			http.Redirect(w, r, "http://cdn."+f.baseHost+"/assets/app.js.map", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewUnstartedServer(handler)
	tr, err := traffic.Open(filepath.Join(f.manager.dir, "traffic-lazy-authorized"), srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("open local traffic proxy-bound recorder: %v", err)
	}
	oldTraffic := f.manager.traffic
	f.manager.traffic = tr
	t.Cleanup(func() {
		_ = tr.Close()
		f.manager.traffic = oldTraffic
	})
	srv.Start()
	t.Cleanup(srv.Close)

	initialURL := "http://static." + f.baseHost + "/assets/app.js.map"
	file, recID := seedJSPipelineAuditFile(t, f, "https://static."+f.baseHost+"/assets/app.js", []byte("fetch('/api/audit');"), pgdb.JSStatusAnalyzed, map[string]any{
		"classification": map[string]any{"kind": "first_party"},
		"source_map":     map[string]any{"url": initialURL},
	})
	entry := jsPipelineFileOut{ID: file.ID, URL: file.URL, SHA256: file.SHA256, RecordID: recID, Classification: jsanalysis.BundleFirstParty}
	f.server.emitJSMiningHintsAndFetchLazy(context.Background(), f.taskID, f.expID, file, entry)

	mu.Lock()
	gotHosts := append([]string(nil), hosts...)
	mu.Unlock()
	sawCDN := false
	for _, host := range gotHosts {
		if host == "cdn."+f.baseHost {
			sawCDN = true
		}
	}
	if !sawCDN {
		t.Fatalf("authorized in-scope redirect was not followed; requests=%v", gotHosts)
	}
}

// AF-14 regression: manual js_pipeline source=traffic exported from the task
// creation floor on every call, analyzed only the newest limit window, and
// never ran the post-analysis integration (mining hints, lazy fetch, canonical
// sync). The auto loop then skipped the same SHA because a record existed.
// Manual export must share the per-task (ts,id) cursor, drain older bundles,
// and run the same integration hook as auto.
func TestManualJSPipelineTrafficIntegratesAndPaginates(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	enableJSPipelineForWorker(t, f.server)
	ctx := f.taskContext()
	base := jsPipelineSeedTS(t, f)
	var shas []string
	for i := 0; i < 3; i++ {
		body := fmt.Sprintf("const cfg = { apiKey: %q };\nfetch(%q, {method: \"POST\", body: JSON.stringify({role: \"admin\"})});\n",
			jsPipelineSecretCanary, f.apiURL(fmt.Sprintf("/v1/manual-audit-%d", i)))
		seedPipelineJSExchange(t, f.manager, fmt.Sprintf("js-manual-audit-%d", i),
			fmt.Sprintf("https://static.%s/assets/manual-%d.js", f.baseHost, i), []byte(body), base+int64(i))
		shas = append(shas, jsContentSHA(body))
	}
	tool := jsPipelineToolFor(t, f.server, ctx)

	first, _ := callJSPipeline(t, tool, ctx, `{"source":"traffic","limit":2}`)
	if first.Exported != 2 || first.Analyzed != 2 || first.Failed != 0 {
		t.Fatalf("first manual traffic run = %+v, want exported=2 analyzed=2 failed=0", first)
	}
	rows := f.jsFileRows(t)
	if len(rows) != 2 {
		t.Fatalf("after first manual run js_files=%d, want 2", len(rows))
	}
	// The manual path must emit the same mining hint as auto and sync JS
	// observations into canonical routes.
	for _, row := range rows {
		if n := countPipelineAuditRows(t, f, `SELECT count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, f.expID, "jsmine|"+row.SHA256); n != 1 {
			t.Errorf("manual js_pipeline analysis of %s produced %d mining hints, want 1", row.SHA256, n)
		}
	}
	if n := countPipelineAuditRows(t, f, `SELECT count(*) FROM canonical_routes WHERE task_id=$1`, f.taskID); n < 2 {
		t.Fatalf("manual js_pipeline synced %d canonical routes, want at least 2 JS observations", n)
	}

	// Second manual call must resume after the first page (the old legacy
	// newest-first export returned the same 2 newest bundles again) and reach
	// the older bundle.
	second, _ := callJSPipeline(t, tool, ctx, `{"source":"traffic","limit":2}`)
	if second.Exported != 1 || second.Analyzed != 1 || second.Failed != 0 {
		t.Fatalf("second manual traffic run = %+v, want the one remaining older bundle (exported=1 analyzed=1)", second)
	}
	rows = f.jsFileRows(t)
	if len(rows) != 3 {
		t.Fatalf("after second manual run js_files=%d, want all 3", len(rows))
	}
	for _, row := range rows {
		if n := countPipelineAuditRows(t, f, `SELECT count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, f.expID, "jsmine|"+row.SHA256); n != 1 {
			t.Errorf("manual js_pipeline analysis of %s produced %d mining hints, want 1", row.SHA256, n)
		}
	}
	if n := countPipelineAuditRows(t, f, `SELECT count(*) FROM canonical_routes WHERE task_id=$1`, f.taskID); n < 3 {
		t.Fatalf("manual js_pipeline synced %d canonical routes, want all 3 JS observations", n)
	}

	// Both cursors have drained; the auto loop must not re-analyze or duplicate
	// hints for manual results.
	analyzed, _ := f.server.autoRunTaskJSPipeline(ctx, f.taskID, f.expID, 25)
	if analyzed != 0 {
		t.Fatalf("auto pipeline re-analyzed %d bundles already integrated by manual js_pipeline", analyzed)
	}
	if n := countPipelineAuditRows(t, f, `SELECT count(*) FROM js_files WHERE task_id=$1`, f.taskID); n != 3 {
		t.Fatalf("js_files after auto cycle=%d, want 3", n)
	}
	for _, sha := range shas {
		if n := countPipelineAuditRows(t, f, `SELECT count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='hint' AND payload->>'dedup_key'=$2`, f.expID, "jsmine|"+sha); n != 1 {
			t.Errorf("hint count for %s = %d, want exactly 1 (no duplicates after auto cycle)", sha, n)
		}
	}
}

// AF-16 regression: the auto-loop SHA dedupe counted ANY js_analysis_records
// row. A failed or degraded record therefore caused the bundle to be skipped
// forever. It must retry failed/degraded records (bounded) and skip only an
// analyzed record whose post-analysis integration completed.
func TestAutoJSPipelineRetriesFailedAndDegradedRecords(t *testing.T) {
	for _, status := range []string{pgdb.JSStatusFailed, pgdb.JSStatusDegraded} {
		t.Run(status, func(t *testing.T) {
			f := newJSPipelineFixture(t, true)
			base := jsPipelineSeedTS(t, f)
			body := []byte(fmt.Sprintf(`fetch(%q, {method:"POST", body: JSON.stringify({role:"admin"})});`, f.apiURL("/v1/retry-audit")))
			rawURL := fmt.Sprintf("https://static.%s/assets/retry-%s.js", f.baseHost, status)
			seedPipelineJSExchange(t, f.manager, "js-retry-"+status, rawURL, body, base)
			file, recID := seedJSPipelineAuditFile(t, f, rawURL, body, status, map[string]any{
				"classification": map[string]any{"kind": "first_party"},
			})
			_ = file

			analyzed, _ := f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 25)
			if analyzed != 1 {
				t.Fatalf("auto pipeline analyzed=%d for an existing %s record, want 1 retry (dedupe must not count failed/degraded rows as done)", analyzed, status)
			}
			var gotStatus string
			var integrated string
			if err := f.manager.PG().QueryRow(`SELECT status, COALESCE(metadata->'pipeline_integration'->>'completed_at','') FROM js_analysis_records WHERE id=$1`, recID).Scan(&gotStatus, &integrated); err != nil {
				t.Fatal(err)
			}
			if gotStatus != pgdb.JSStatusAnalyzed {
				t.Fatalf("retried record status=%q, want analyzed", gotStatus)
			}
			if integrated == "" {
				t.Fatalf("retried record was not marked pipeline-integrated: %v", integrated)
			}
			// A second cycle has nothing new to do and must not duplicate work.
			analyzedAgain, _ := f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 25)
			if analyzedAgain != 0 {
				t.Fatalf("second auto cycle re-analyzed %d already-retried bundles", analyzedAgain)
			}
		})
	}
}

// AF-16 regression (cursor-passed failure): after a bundle's page has been
// consumed, a transient failure leaves a failed record that the export cursor
// will never revisit. The auto cycle must repair failed/degraded records from
// their registered js_files row, not rely on re-export.
func TestAutoJSPipelineRepairsFailedRecordAfterCursorPassed(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	base := jsPipelineSeedTS(t, f)
	body := []byte(fmt.Sprintf(`fetch(%q);`, f.apiURL("/v1/cursor-repair")))
	rawURL := fmt.Sprintf("https://static.%s/assets/cursor-repair.js", f.baseHost)
	seedPipelineJSExchange(t, f.manager, "js-cursor-repair", rawURL, body, base)

	analyzed, _ := f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 25)
	if analyzed != 1 {
		t.Fatalf("initial auto analyze=%d, want 1", analyzed)
	}
	var recID int64
	if err := f.manager.PG().QueryRow(`SELECT r.id FROM js_analysis_records r JOIN js_files f ON f.id=r.file_id WHERE f.task_id=$1 ORDER BY r.id DESC LIMIT 1`, f.taskID).Scan(&recID); err != nil {
		t.Fatal(err)
	}
	// Simulate a transient failure recorded after the export cursor has moved
	// past this bundle.
	if _, err := f.manager.PG().Exec(`UPDATE js_analysis_records
SET status='failed', error='transient analyzer fault',
    metadata = COALESCE(metadata,'{}'::jsonb) - 'pipeline_integration'
WHERE id=$1`, recID); err != nil {
		t.Fatal(err)
	}
	// The cursor has drained, so this is a pure DB repair path.
	analyzed, _ = f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 25)
	if analyzed != 1 {
		t.Fatalf("auto pipeline analyzed=%d after a failed record became stranded past the cursor, want 1 repair retry", analyzed)
	}
	var status, integrated string
	if err := f.manager.PG().QueryRow(`SELECT status, COALESCE(metadata->'pipeline_integration'->>'completed_at','') FROM js_analysis_records WHERE id=$1`, recID).Scan(&status, &integrated); err != nil {
		t.Fatal(err)
	}
	if status != pgdb.JSStatusAnalyzed || integrated == "" {
		t.Fatalf("stranded failed record was not repaired/integrated: status=%q integration=%q", status, integrated)
	}
}

func TestAutoJSPipelineReanalyzesOlderAnalyzerVersion(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	body := []byte(`fetch("/api/v1/version-repair");`)
	rawURL := fmt.Sprintf("https://static.%s/assets/version-repair.js", f.baseHost)
	file, recID := seedJSPipelineAuditFile(t, f, rawURL, body, pgdb.JSStatusAnalyzed, map[string]any{
		"classification": map[string]any{"kind": "first_party"},
		"deep_re":        map[string]any{"partial": false, "attempts": 1, "summary": "existing dossier"},
	})
	// Simulate a complete old-version analysis: without version-aware dedupe
	// the v2 analyzer would never revisit this bundle.
	if _, err := f.manager.PG().Exec(`UPDATE js_analysis_records
SET version='v1',
    metadata = metadata || '{"pipeline_integration":{"completed_at":"2026-01-01T00:00:00Z"}}'::jsonb
WHERE id=$1`, recID); err != nil {
		t.Fatal(err)
	}
	analyzed, _ := f.server.autoRunTaskJSPipeline(context.Background(), f.taskID, f.expID, 25)
	if analyzed != 1 {
		t.Fatalf("auto pipeline analyzed=%d for an older-version record, want 1", analyzed)
	}
	var version, status, integrated string
	if err := f.manager.PG().QueryRow(`SELECT version, status, COALESCE(metadata->'pipeline_integration'->>'completed_at','')
FROM js_analysis_records WHERE file_id=$1 ORDER BY updated_at DESC, id DESC LIMIT 1`, file.ID).Scan(&version, &status, &integrated); err != nil {
		t.Fatal(err)
	}
	if version != jsanalysis.DefaultAnalyzerVersion || status != pgdb.JSStatusAnalyzed || integrated == "" {
		t.Fatalf("re-analyzed record = version=%q status=%q integrated=%q", version, status, integrated)
	}
	var records int
	if err := f.manager.PG().QueryRow(`SELECT count(*) FROM js_analysis_records WHERE file_id=$1`, file.ID).Scan(&records); err != nil {
		t.Fatal(err)
	}
	if records != 2 {
		t.Fatalf("records after version upgrade = %d, want old v1 plus new v2", records)
	}
	var carried string
	if err := f.manager.PG().QueryRow(`SELECT COALESCE(metadata->'deep_re'->>'summary','') FROM js_analysis_records WHERE file_id=$1 ORDER BY updated_at DESC, id DESC LIMIT 1`, file.ID).Scan(&carried); err != nil {
		t.Fatal(err)
	}
	if carried != "existing dossier" {
		t.Fatalf("deep_re dossier was not carried to the new analyzer-version record: %q", carried)
	}
}

// Regression: a bundle registered in js_files with no analysis record yet
// (crash after capture, protected-body read failure, or interrupted pipeline)
// must still be selected by the retry/backfill query. The lateral subquery
// needs LEFT JOIN so r.id IS NULL / r.version IS NULL can match.
func TestRetryFailedJSAnalysesPicksUpRegisteredFileWithNoRecord(t *testing.T) {
	f := newJSPipelineFixture(t, true)
	body := []byte(`fetch("/api/v1/no-record-repair");`)
	sum := sha256.Sum256(body)
	sha := hex.EncodeToString(sum[:])
	if err := os.MkdirAll(f.protectedJSDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.protectedJSDir(), sha+".js")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	taskID := f.taskID
	file, err := f.manager.PG().JavaScript().PutFile(pgdb.JSFile{
		TaskID:      &taskID,
		URL:         fmt.Sprintf("https://static.%s/assets/no-record-repair.js", f.baseHost),
		ContentType: "application/javascript",
		SHA256:      sha,
		Path:        path,
		Bytes:       int64(len(body)),
		Status:      200,
		Metadata:    map[string]any{"audit_fixture": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := countPipelineAuditRows(t, f, `SELECT count(*) FROM js_analysis_records WHERE file_id=$1`, file.ID); n != 0 {
		t.Fatalf("precondition: expected no analysis record, got %d", n)
	}
	analyzed, _, attempted, err := f.server.retryFailedJSAnalysesProgress(context.Background(), f.taskID, f.expID, 25)
	if err != nil {
		t.Fatalf("retry returned error: %v", err)
	}
	if attempted != 1 || analyzed != 1 {
		t.Fatalf("retry for no-record file: attempted=%d analyzed=%d, want 1/1", attempted, analyzed)
	}
	var version, status string
	if err := f.manager.PG().QueryRow(`SELECT version, status FROM js_analysis_records WHERE file_id=$1 ORDER BY id DESC LIMIT 1`, file.ID).Scan(&version, &status); err != nil {
		t.Fatalf("missing analysis record after retry: %v", err)
	}
	if version != jsanalysis.DefaultAnalyzerVersion || status != pgdb.JSStatusAnalyzed {
		t.Fatalf("no-record repair produced version=%q status=%q", version, status)
	}
}
