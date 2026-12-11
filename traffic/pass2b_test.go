package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TR-9: a rejected JS candidate (HTML error served at a .js URL) must be
// negative-cached so the next export cycle does not re-stream it.
func TestJSExportNegativeCacheSkipsRejected(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("neg.example", "GET", "/app.js", nil,
		[]byte("<!DOCTYPE html><html><body>not javascript</body></html>")))
	ctx := context.Background()
	recs, err := tr.JavaScript(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("first export=%d, want 0 (HTML rejected)", len(recs))
	}
	// The origin "fixes" the body; within the negative-cache TTL the export
	// must still skip this exchange instead of re-streaming rejected work.
	var id string
	if err := tr.db.QueryRow(`SELECT id FROM exchanges WHERE host='neg.example'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchange_bodies SET resp_body=? WHERE id=?`, []byte("var ok=1;"), id); err != nil {
		t.Fatal(err)
	}
	recs, err = tr.JavaScript(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("second export=%d, want 0 (negative-cached within TTL)", len(recs))
	}
	// After TTL expiry the fixed body is picked up again.
	tr.jsRejectMu.Lock()
	tr.jsRejected[id] = time.Now().Add(-time.Minute)
	tr.jsRejectMu.Unlock()
	recs, err = tr.JavaScript(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("post-TTL export=%d, want 1", len(recs))
	}
}

// TR-21: the legacy Get path must validate the stored relative path and
// propagate read errors instead of returning empty strings.
func TestGetLegacyPathValidatedAndErrorsPropagated(t *testing.T) {
	tr, _ := openTraffic(t)
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,path) VALUES('legacy-escape',1,'h.example','GET','/x','https://h.example/x',200,'../escape')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.Get("legacy-escape"); err == nil || !strings.Contains(err.Error(), "invalid legacy") {
		t.Fatalf("escaping legacy path err=%v, want invalid-legacy error", err)
	}
	if _, err := tr.db.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,path) VALUES('legacy-missing',1,'h.example','GET','/y','https://h.example/y',200,'no/such/tree')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := tr.Get("legacy-missing"); err == nil {
		t.Fatal("missing legacy files must propagate an error, not empty strings")
	}
}

// TR-20: ImportArchive must reject exchanges referencing blobs that are not
// in the snapshot's blob list, before inserting anything.
func TestImportArchiveRejectsUnlistedBlob(t *testing.T) {
	tr, _ := openTraffic(t)
	dir := t.TempDir()
	phantom := strings.Repeat("a", 64)
	snap := ArchiveSnapshot{Version: 1, Exchanges: []ArchiveExchange{{
		ID: "imp-phantom", TS: 1, Host: "imp.example", Method: "GET",
		URLTemplate: "/x", URL: "https://imp.example/x", Status: 200,
		ReqBlob: phantom,
	}}}
	raw, _ := json.Marshal(snap)
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ImportArchive(dir); err == nil {
		t.Fatal("import with phantom blob reference must be rejected")
	}
	var n int
	if err := tr.db.QueryRow(`SELECT count(*) FROM exchanges WHERE id='imp-phantom'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("phantom exchange was inserted despite validation failure")
	}
}

// TR-20: imported blobs are owner-only (0600 file in 0700 dir), matching the
// recorder's file modes.
func TestImportArchiveBlobModesOwnerOnly(t *testing.T) {
	tr, _ := openTraffic(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		t.Fatal(err)
	}
	data := []byte(strings.Repeat("B", 1024))
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(dir, "blobs", hash+".bin"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	snap := ArchiveSnapshot{Version: 1, Blobs: []string{hash}, Exchanges: []ArchiveExchange{{
		ID: "imp-mode", TS: 1, Host: "imp.example", Method: "GET",
		URLTemplate: "/x", URL: "https://imp.example/x", Status: 200, RespBlob: hash,
	}}}
	raw, _ := json.Marshal(snap)
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ImportArchive(dir); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(tr.dir, "_blobs", "sha256", hash[:2], hash+".bin")
	info, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("imported blob mode=%o, want 600", info.Mode().Perm())
	}
}

// TR-20: archive caps bound manifest/exchange counts (vars so tests can
// shrink them; production defaults live in archive.go).
func TestImportArchiveCaps(t *testing.T) {
	tr, _ := openTraffic(t)
	oldMax := importMaxExchanges
	importMaxExchanges = 2
	defer func() { importMaxExchanges = oldMax }()
	dir := t.TempDir()
	snap := ArchiveSnapshot{Version: 1}
	for i := 0; i < 3; i++ {
		snap.Exchanges = append(snap.Exchanges, ArchiveExchange{
			ID: fmt.Sprintf("cap-%d", i), TS: 1, Host: "c.example", Method: "GET",
			URL: "https://c.example/x", Status: 200,
		})
	}
	raw, _ := json.Marshal(snap)
	if err := os.WriteFile(filepath.Join(dir, "traffic.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ImportArchive(dir); err == nil {
		t.Fatal("over-cap archive must be rejected")
	}
}

// TR-13: per-task jump/pool proxies must apply host policies registered for
// their task (and the main instance's), never another task's; teardown
// clears the task's registrations.
func TestSharedHostPolicyRegistryPerTask(t *testing.T) {
	ClearSharedHostPolicies(77001)
	ClearSharedHostPolicies(77002)
	ClearSharedHostPolicies(0)
	defer ClearSharedHostPolicies(77001)
	main := &Traffic{}
	main.SetHostPolicy("*.example.com", HostTrafficPolicy{RequiredHeaders: map[string]string{"X-Main": "1"}})
	SetSharedHostPolicy(77001, "api.example.com", HostTrafficPolicy{RequiredHeaders: map[string]string{"X-Task": "7"}})
	SetSharedHostPolicy(77002, "api.example.com", HostTrafficPolicy{RequiredHeaders: map[string]string{"X-Other": "8"}})

	jump := &Traffic{}
	jump.SetPolicyTaskID(77001)
	other := &Traffic{}
	other.SetPolicyTaskID(77002)

	pol, ok := jump.hostPolicyFor("api.example.com")
	if !ok || pol.RequiredHeaders["X-Main"] != "1" || pol.RequiredHeaders["X-Task"] != "7" {
		t.Fatalf("jump instance policy=%+v ok=%v, want main+task7 headers", pol, ok)
	}
	if _, leaked := pol.RequiredHeaders["X-Other"]; leaked {
		t.Fatalf("jump instance leaked task8 policy: %+v", pol.RequiredHeaders)
	}
	pol2, _ := other.hostPolicyFor("api.example.com")
	if _, leaked := pol2.RequiredHeaders["X-Task"]; leaked {
		t.Fatalf("task8 instance leaked task7 policy: %+v", pol2.RequiredHeaders)
	}
	ClearSharedHostPolicies(77001)
	pol3, _ := jump.hostPolicyFor("api.example.com")
	if _, present := pol3.RequiredHeaders["X-Task"]; present {
		t.Fatalf("cleared task7 policy still applied: %+v", pol3.RequiredHeaders)
	}
	ClearSharedHostPolicies(77002)
	// Main instance's task-0 registration survives per-task teardown.
	if pol4, ok := jump.hostPolicyFor("www.example.com"); !ok || pol4.RequiredHeaders["X-Main"] != "1" {
		t.Fatalf("main policy lost after task teardown: %+v ok=%v", pol4, ok)
	}
	// Local map of the main instance also carries it (pre-existing path).
	if _, ok := main.hostPolicyFor("www.example.com"); !ok {
		t.Fatal("main local policy missing")
	}
	// Clean the task-0 entry this test registered on the shared main instance.
	main.hostPolicyMu.Lock()
	delete(main.hostPolicies, "*.example.com")
	main.hostPolicyMu.Unlock()
	sharedHostPolicies.Lock()
	delete(sharedHostPolicies.byHost, "*.example.com")
	sharedHostPolicies.Unlock()
}

// TR-16: param-evidenced 400 responses are real captured surface and must be
// included; bare 400s without any param evidence stay excluded.
func TestCapturedEndpointsIncludesParamEvidenced400(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("e400.example", "GET", "/search?q=term&page=2", nil, []byte("bad request missing field x")))
	tr.record(newFlow("e400.example", "GET", "/bare", nil, []byte("bad request")))
	// Force the /search exchange to a 400 while keeping its query evidence.
	if _, err := tr.db.Exec(`UPDATE exchanges SET status=400 WHERE url LIKE '%/search%'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.db.Exec(`UPDATE exchanges SET status=400 WHERE url LIKE '%/bare%'`); err != nil {
		t.Fatal(err)
	}
	eps, err := tr.CapturedEndpoints(context.Background(), time.Unix(0, 0), 100)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, e := range eps {
		found[e.URL] = true
	}
	if !found["http://e400.example/search"] {
		t.Fatalf("param-evidenced 400 missing from CapturedEndpoints: %+v", eps)
	}
	if found["http://e400.example/bare"] {
		t.Fatalf("bare 400 without params must stay excluded: %+v", eps)
	}
}

// TR-16: parameters in a SPILLED request body must be mined from the blob,
// not lost with the 8KiB preview.
func TestCapturedEndpointsReadsSpilledRequestBody(t *testing.T) {
	tr, _ := openTraffic(t)
	// JSON body far beyond the inline cutoff; the param key sits past the
	// 8KiB preview so only a blob read can see it.
	var b strings.Builder
	b.WriteString(`{"pad":"` + strings.Repeat("p", maxInlineBody+1024) + `","tenant_marker":"x"}`)
	tr.record(newFlow("spill.example", "POST", "/transfer", []byte(b.String()), []byte("ok")))
	eps, err := tr.CapturedEndpoints(context.Background(), time.Unix(0, 0), 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		for _, p := range e.Params {
			if p["name"] == "tenant_marker" {
				return // mined from the spilled blob: pass
			}
		}
	}
	t.Fatalf("spilled-body param tenant_marker not mined: %+v", eps)
}
