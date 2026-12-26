package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/sourceintel"
)

type fakeSourceIngestRoute struct {
	RawURL string
	Method string
}

type fakeSourceIngestBackend struct {
	authorized bool
	authErr    error
	dropReason db.IngestDropReason
	ingestErr  error
	factErr    error
	factResult db.FactMemoryResult

	hosts  []string
	routes []fakeSourceIngestRoute
	facts  []factItem
}

func (f *fakeSourceIngestBackend) HostAuthorized(_ int64, host string) (bool, error) {
	f.hosts = append(f.hosts, host)
	return f.authorized, f.authErr
}

func (f *fakeSourceIngestBackend) IngestCanonicalRoute(_ context.Context, _ int64, rawURL, method string) (int64, db.IngestDropReason, error) {
	if f.ingestErr != nil {
		return 0, db.IngestDropNone, f.ingestErr
	}
	f.routes = append(f.routes, fakeSourceIngestRoute{RawURL: rawURL, Method: method})
	if f.dropReason != db.IngestDropNone {
		return 0, f.dropReason, nil
	}
	return int64(len(f.routes)), db.IngestDropNone, nil
}

func (f *fakeSourceIngestBackend) RecordSourceFact(fact factItem) (db.FactMemoryResult, error) {
	f.facts = append(f.facts, fact)
	if f.factErr != nil {
		return db.FactMemoryResult{}, f.factErr
	}
	return f.factResult, nil
}

func newSourceIngestTestToolSet(t *testing.T, base string) *ToolSet {
	t.Helper()
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-sourceintel")
	tsx.SetTaskID(7)
	tsx.SetAssetStore(&db.AssetStore{}, nil)
	tsx.SetWorkBase(base)
	return tsx
}

func writeSourceTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sourceTestMap(t *testing.T, sources map[string]string) string {
	t.Helper()
	names := make([]string, 0, len(sources))
	contents := make([]string, 0, len(sources))
	for name, content := range sources {
		names = append(names, name)
		contents = append(contents, content)
	}
	raw, err := json.Marshal(map[string]any{
		"version": 3, "mappings": "AAAA", "sources": names, "sourcesContent": contents,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func callSourceIngest(t *testing.T, tsx *ToolSet, backend sourceIngestBackend, tc *actool.ToolContext, args map[string]any) (actool.Result, map[string]any) {
	t.Helper()
	in, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tsx.runIngestSourceSurfaceWithBackend(context.Background(), in, tc, backend)
	if err != nil {
		t.Fatalf("runIngestSourceSurfaceWithBackend: %v", err)
	}
	if res.IsError {
		return res, nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v: %s", err, res.Flatten())
	}
	return res, out
}

func TestNormalizeSourceTarget(t *testing.T) {
	good := []struct {
		in, base, host string
	}{
		{"api.example.test", "https://api.example.test", "api.example.test"},
		{"api.example.test:8443", "https://api.example.test:8443", "api.example.test"},
		{"api.example.test:80", "http://api.example.test", "api.example.test"},
		{"http://api.example.test:8080/base/", "http://api.example.test:8080/base", "api.example.test"},
		{"https://API.Example.Test/app", "https://api.example.test/app", "api.example.test"},
		{"https://api.example.test:443/", "https://api.example.test", "api.example.test"},
		{"https://[2001:db8::1]:8443/x", "https://[2001:db8::1]:8443/x", "2001:db8::1"},
		{"http://[::1]:80", "http://[::1]", "::1"},
	}
	for _, c := range good {
		base, host, err := normalizeSourceTarget(c.in)
		if err != nil || base != c.base || host != c.host {
			t.Errorf("normalizeSourceTarget(%q) = %q, %q, %v; want %q, %q", c.in, base, host, err, c.base, c.host)
		}
	}
	bad := []string{
		"", "   ", "ftp://api.example.test", "https://user:pass@api.example.test",
		"https://api.example.test/?q=1", "https://api.example.test/#frag",
		"https://api.example.test/a b", "/relative", "user@api.example.test",
		"https://api.example.test:99999", "https://api..example.test",
	}
	for _, in := range bad {
		if base, host, err := normalizeSourceTarget(in); err == nil {
			t.Errorf("normalizeSourceTarget(%q) = %q, %q; want an error", in, base, host)
		}
	}
}

func TestCanonicalSourceRoutePath(t *testing.T) {
	for in, want := range map[string]string{
		"/api/users/:id":                     "/api/users/{id}",
		"/users/<int:id>/orders/<order_id>":  "/users/{id}/orders/{order_id}",
		"/api/{version}/users/{user_id:int}": "/api/{version}/users/{user_id}",
		`/^api/(?P<version>v[0-9]+)/users/$`: "/api/{version}/users/",
		"/files/[...path]":                   "/files/{path}",
		"/health":                            "/health",
		"/":                                  "/",
		"/a//b":                              "/a/b",
		"/orders/:id/?":                      "/orders/{id}/",
		"orders/:id":                         "/orders/{id}",
	} {
		if got := canonicalSourceRoutePath(in); got != want {
			t.Errorf("canonicalSourceRoutePath(%q) = %q; want %q", in, got, want)
		}
	}
}

func TestSourceRoutePlans(t *testing.T) {
	surf := &sourceintel.Surface{Routes: []sourceintel.SourceRoute{
		{Method: "GET", Path: "/api/users/:id", File: "a.go", Line: 1},
		{Method: "GET", Path: "/api/users/{id}", File: "b.go", Line: 2},
		{Method: "ANY", Path: "/inline", File: "a.go", Line: 3},
		{Method: "POST", Path: "/api/run", File: "a.go", Line: 4},
		{Method: "GET", Path: "/" + strings.Repeat("x", sourceIngestMaxPathRunes+1), File: "a.go", Line: 5},
		{Method: "GET", Path: "/bad path", File: "a.go", Line: 6},
	}}
	plans, methodless, skipped := sourceRoutePlans(surf, "https://api.example.test")
	if len(plans) != 3 || methodless != 1 || skipped != 2 {
		t.Fatalf("plans=%+v methodless=%d skipped=%d; want 3, 1, 2", plans, methodless, skipped)
	}
	got := map[string]string{}
	for _, p := range plans {
		got[p.Method] = p.RawURL
	}
	for method, want := range map[string]string{
		"GET":  "https://api.example.test/api/users/{id}",
		"":     "https://api.example.test/inline",
		"POST": "https://api.example.test/api/run",
	} {
		if got[method] != want {
			t.Errorf("plan method %q = %q; want %q", method, got[method], want)
		}
	}
}

func TestIngestSourceSurfaceScopeAndInputGuards(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "7", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tsx := newSourceIngestTestToolSet(t, base)
	tc := &actool.ToolContext{WorkingDir: runDir}

	// Out of scope is refused before any file read: the source_dir does not exist.
	fake := &fakeSourceIngestBackend{authorized: false}
	res, _ := callSourceIngest(t, tsx, fake, tc, map[string]any{
		"target_host": "api.example.test", "source_dir": "does-not-exist",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "not in the task's authorized scope") {
		t.Fatalf("out of scope: %q", res.Flatten())
	}
	if len(fake.routes) != 0 || len(fake.facts) != 0 || len(fake.hosts) != 1 || fake.hosts[0] != "api.example.test" {
		t.Fatalf("out-of-scope call reached stores: hosts=%v routes=%+v facts=%d", fake.hosts, fake.routes, len(fake.facts))
	}

	// A failed scope lookup fails closed.
	fake = &fakeSourceIngestBackend{authorized: true, authErr: errors.New("scope store down")}
	res, _ = callSourceIngest(t, tsx, fake, tc, map[string]any{
		"target_host": "api.example.test", "source_dir": "does-not-exist",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "host scope check: scope store down") {
		t.Fatalf("scope lookup error: %q", res.Flatten())
	}
	if len(fake.routes) != 0 || len(fake.facts) != 0 {
		t.Fatalf("failed scope lookup reached stores")
	}

	// Exactly one source input.
	fake = &fakeSourceIngestBackend{authorized: true}
	for _, args := range []map[string]any{
		{"target_host": "api.example.test"},
		{"target_host": "api.example.test", "source_dir": "src", "surface_json": "{}"},
	} {
		res, _ = callSourceIngest(t, tsx, fake, tc, args)
		if !res.IsError || !strings.Contains(res.Flatten(), "provide exactly one") {
			t.Fatalf("input count for %v: %q", args, res.Flatten())
		}
	}

	// Scope is checked before the inline surface JSON is parsed.
	fake = &fakeSourceIngestBackend{authorized: false}
	res, _ = callSourceIngest(t, tsx, fake, tc, map[string]any{
		"target_host": "api.example.test", "surface_json": "not json",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "not in the task's authorized scope") {
		t.Fatalf("scope must be checked before parsing: %q", res.Flatten())
	}

	// A malformed inline surface is rejected.
	fake = &fakeSourceIngestBackend{authorized: true}
	res, _ = callSourceIngest(t, tsx, fake, tc, map[string]any{
		"target_host": "api.example.test", "surface_json": "not json",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "surface_json:") {
		t.Fatalf("malformed surface_json: %q", res.Flatten())
	}
}

func TestIngestSourceSurfaceConfined(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "7", "i1")
	keys := filepath.Join(base, "keys")
	for _, d := range []string{runDir, keys} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const secret = "CONFINED_SOURCE_SECRET_12345"
	outsideJSON := `{"schema":"` + sourceintel.SchemaVersion + `","routes":[{"method":"GET","path":"/outside-route","file":"x.go","line":1,"auth_hint":"unknown"}]}`
	outside := filepath.Join(keys, "surface.json")
	if err := os.WriteFile(outside, []byte(outsideJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	// A benign source tree inside the run directory.
	writeSourceTestFile(t, runDir, "src/main.go", "package main\nfunc routes(r *gin.Engine) { r.GET(\"/inside\", handler) }\n")
	if runtime.GOOS != "windows" {
		_ = os.Symlink(outside, filepath.Join(runDir, "lnabs.json"))
		_ = os.Symlink(keys, filepath.Join(runDir, "lndir"))
		_ = os.Symlink(filepath.Join("..", "..", "..", "keys", "surface.json"), filepath.Join(runDir, "lnrel.json"))
		_ = os.Link(outside, filepath.Join(runDir, "hard.json"))
	}
	tsx := newSourceIngestTestToolSet(t, base)
	tc := &actool.ToolContext{WorkingDir: runDir}

	paths := []string{
		outside,
		filepath.Join("..", "..", "..", "keys", "surface.json"),
		filepath.Join(runDir, "..", "..", "..", "keys", "surface.json"),
		"/etc/passwd",
	}
	if runtime.GOOS != "windows" {
		paths = append(paths, "lnabs.json", "lndir/surface.json", "lnrel.json", "hard.json")
	}
	for _, p := range paths {
		fake := &fakeSourceIngestBackend{authorized: true}
		res, _ := callSourceIngest(t, tsx, fake, tc, map[string]any{"target_host": "api.example.test", "path": p})
		if !res.IsError || !strings.HasPrefix(res.Flatten(), "open: ") {
			t.Errorf("path %q: %q; want an open error", p, res.Flatten())
		}
		if strings.Contains(res.Flatten(), secret) || strings.Contains(res.Flatten(), "/outside-route") {
			t.Errorf("path %q leaked the outside file: %q", p, res.Flatten())
		}
		if len(fake.routes) != 0 || len(fake.facts) != 0 {
			t.Errorf("path %q reached stores", p)
		}
	}

	// source_dir escapes are refused too.
	for _, dir := range []string{
		"..",
		filepath.Join("..", "..", "..", "keys"),
		keys,
		filepath.Join(runDir, "..", "..", "..", "keys"),
		"/etc",
	} {
		fake := &fakeSourceIngestBackend{authorized: true}
		res, _ := callSourceIngest(t, tsx, fake, tc, map[string]any{"target_host": "api.example.test", "source_dir": dir})
		if !res.IsError || !strings.Contains(res.Flatten(), "extract source_dir:") {
			t.Errorf("source_dir %q: %q; want an extraction error", dir, res.Flatten())
		}
		if len(fake.routes) != 0 || len(fake.facts) != 0 {
			t.Errorf("source_dir %q reached stores", dir)
		}
	}
	if runtime.GOOS != "windows" {
		for _, dir := range []string{"lndir", "lndir/"} {
			fake := &fakeSourceIngestBackend{authorized: true}
			res, _ := callSourceIngest(t, tsx, fake, tc, map[string]any{"target_host": "api.example.test", "source_dir": dir})
			if !res.IsError {
				t.Errorf("source_dir %q through an outside symlink was accepted", dir)
			}
		}
	}

	// No working directory / no base fail closed.
	fake := &fakeSourceIngestBackend{authorized: true}
	res, _ := callSourceIngest(t, tsx, fake, nil, map[string]any{"target_host": "api.example.test", "source_dir": "src"})
	if !res.IsError || !strings.Contains(res.Flatten(), "working directory") {
		t.Errorf("nil ToolContext: %q", res.Flatten())
	}
	noBase := NewToolSet(&db.ExplorationStore{}, "worker-sourceintel")
	noBase.SetTaskID(7)
	noBase.SetAssetStore(&db.AssetStore{}, nil)
	fake = &fakeSourceIngestBackend{authorized: true}
	res, _ = callSourceIngest(t, noBase, fake, tc, map[string]any{"target_host": "api.example.test", "source_dir": "src"})
	if !res.IsError || !strings.Contains(res.Flatten(), "no data directory") {
		t.Errorf("no base: %q", res.Flatten())
	}
	fake = &fakeSourceIngestBackend{authorized: true}
	res, _ = callSourceIngest(t, tsx, fake, &actool.ToolContext{WorkingDir: base}, map[string]any{"target_host": "api.example.test", "path": "keys/surface.json"})
	if !res.IsError {
		t.Errorf("the base directory itself was accepted as a working directory: %q", res.Flatten())
	}

	// The inside tree works and registers only the inside route.
	fake = &fakeSourceIngestBackend{authorized: true}
	res, out := callSourceIngest(t, tsx, fake, tc, map[string]any{"target_host": "api.example.test", "source_dir": "src"})
	if res.IsError {
		t.Fatalf("inside source_dir: %s", res.Flatten())
	}
	if len(fake.routes) != 1 || fake.routes[0].RawURL != "https://api.example.test/inside" || fake.routes[0].Method != "GET" {
		t.Fatalf("inside routes = %+v", fake.routes)
	}
	if out["routes_registered"] != float64(1) {
		t.Fatalf("routes_registered = %v", out["routes_registered"])
	}
}

const sourceIngestGoFixture = `package main

func routes(r *gin.Engine) {
	r.GET("/api/users/:id", authRequired, getUser)
	r.POST("/api/run", runJob)
	mux.HandleFunc("/inline", func(w http.ResponseWriter, r *http.Request) {
		cmd := r.FormValue("cmd")
		exec.Command("sh", "-c", cmd).Run()
	})
}

func getUser(c *gin.Context) {
	id := c.Param("id")
	db.Query("SELECT * FROM users WHERE id = " + id)
}

func runJob(c *gin.Context) {
	cmd := c.PostForm("cmd")
	exec.Command("sh", "-c", cmd).Run()
}
`

const sourceIngestAdminFixture = `app.get("/admin/users/:id", requireAuth, adminUser);
app.get("/admin/orders/:id", requireAuth, adminOrder);
app.get("/admin/export", exportAll);
`

const sourceIngestMappedServer = `app.post("/api/upload", (req, res) => {
  exec(req.body.file);
});
`

func TestIngestSourceSurfaceExtractsAndRegisters(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "7", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	jwtSecret := "toolTestJwtSigningSecret_998877"
	dbPass := "ToolTestDBPass!2026"
	writeSourceTestFile(t, runDir, "src/main.go", sourceIngestGoFixture)
	writeSourceTestFile(t, runDir, "src/config.py", "AWS_KEY = \""+awsKey+"\"\nJWT_SECRET = \""+jwtSecret+"\"\ndb_password = \""+dbPass+"\"\n")
	writeSourceTestFile(t, runDir, "src/routes/admin.js", sourceIngestAdminFixture)
	writeSourceTestFile(t, runDir, "src/loot/app.js.map", sourceTestMap(t, map[string]string{
		"webpack://shop/./src/server.ts?1f2e": sourceIngestMappedServer,
	}))

	tsx := newSourceIngestTestToolSet(t, base)
	tc := &actool.ToolContext{WorkingDir: runDir}
	fake := &fakeSourceIngestBackend{
		authorized: true,
		factResult: db.FactMemoryResult{ID: 77, ClaimKey: "normalized-claim", Duplicate: true},
	}
	res, out := callSourceIngest(t, tsx, fake, tc, map[string]any{
		"target_host": "api.example.test", "source_dir": "src",
	})
	if res.IsError {
		t.Fatalf("ingest_source_surface: %s", res.Flatten())
	}
	if len(fake.hosts) != 1 || fake.hosts[0] != "api.example.test" {
		t.Fatalf("scope-checked hosts = %v", fake.hosts)
	}
	if out["target_host"] != "api.example.test" || out["base_url"] != "https://api.example.test" {
		t.Fatalf("target = %v / %v", out["target_host"], out["base_url"])
	}
	if out["fact_id"] != float64(77) || out["fact_duplicate"] != true || out["fact_claim_key"] != "normalized-claim" {
		t.Fatalf("fact result = id %v duplicate %v claim %v", out["fact_id"], out["fact_duplicate"], out["fact_claim_key"])
	}
	if len(fake.facts) != 1 {
		t.Fatalf("facts recorded = %d, want 1", len(fake.facts))
	}

	registered := map[string]bool{}
	for _, r := range fake.routes {
		registered[r.Method+" "+r.RawURL] = true
		if r.Method == "ANY" || strings.Contains(r.RawURL, "<") || strings.Contains(r.RawURL, "/:") || strings.Contains(r.RawURL, "(") {
			t.Errorf("route was not canonicalized: %+v", r)
		}
	}
	for _, want := range []string{
		"GET https://api.example.test/api/users/{id}",
		"POST https://api.example.test/api/run",
		" https://api.example.test/inline",
		"GET https://api.example.test/admin/users/{id}",
		"GET https://api.example.test/admin/orders/{id}",
		"GET https://api.example.test/admin/export",
		"POST https://api.example.test/api/upload",
	} {
		if !registered[want] {
			t.Errorf("canonical route %q was not registered; got %+v", want, fake.routes)
		}
	}
	if out["routes_registered"] != float64(len(fake.routes)) {
		t.Errorf("routes_registered = %v, routes passed = %d", out["routes_registered"], len(fake.routes))
	}
	if n, _ := out["routes_methodless"].(float64); n < 1 {
		t.Errorf("routes_methodless = %v, want >= 1", out["routes_methodless"])
	}
	if out["missing_guard_total"].(float64) < 1 {
		t.Errorf("missing_guard_total = %v, want >= 1", out["missing_guard_total"])
	}

	// Leads must include the linked sink leads and the missing-guard lead.
	leadText := string(mustJSON(t, out["lead_samples"]))
	for _, want := range []string{"sqli", "rce", "missing_guard", "/api/users/{id}", "/api/run", "/inline", "/admin/export", "/api/upload"} {
		if !strings.Contains(leadText, want) {
			t.Errorf("lead_samples missing %q: %s", want, leadText)
		}
	}
	routeText := string(mustJSON(t, out["route_samples"]))
	if !strings.Contains(routeText, "loot/app.js.map#src/server.ts") {
		t.Errorf("route_samples missing the source-map file label: %s", routeText)
	}
	if !strings.Contains(routeText, `"canonical_path":"/api/users/{id}"`) {
		t.Errorf("route_samples missing canonical path: %s", routeText)
	}

	// No raw secret leaves the tool or reaches the fact.
	fact := fake.facts[0]
	blobs := map[string]string{
		"tool result":   res.Flatten(),
		"fact summary":  fact.Summary,
		"fact detail":   fact.Detail,
		"fact evidence": fact.Evidence,
		"fact claim":    fact.ClaimKey,
	}
	for _, sec := range []string{awsKey, jwtSecret, dbPass} {
		for where, blob := range blobs {
			if strings.Contains(blob, sec) {
				t.Errorf("raw secret %q leaked into %s", sec, where)
			}
		}
	}
	if !strings.Contains(res.Flatten(), "[REDACTED]") {
		t.Errorf("expected a [REDACTED] sink snippet in the result: %s", res.Flatten())
	}
	if !strings.Contains(fact.Summary, "not an observed finding") || !strings.Contains(fact.Summary, "sourceintel") {
		t.Errorf("fact summary does not frame the source as static analysis: %q", fact.Summary)
	}
	if fact.Confidence != db.FactConfidenceObserved {
		t.Errorf("fact confidence = %q", fact.Confidence)
	}
	if fact.ClaimKey == "" || utf8.RuneCountInString(fact.ClaimKey) > 200 {
		t.Errorf("fact claim key = %q", fact.ClaimKey)
	}
	if n := utf8.RuneCountInString(fact.Detail); n > sourceIngestFactDetailRunes {
		t.Errorf("fact detail is %d runes, over the %d cap", n, sourceIngestFactDetailRunes)
	}
	var detail sourceSurfaceFactMeta
	if err := json.Unmarshal([]byte(fact.Detail), &detail); err != nil {
		t.Fatalf("fact detail is not structured JSON: %v", err)
	}
	if detail.SurfaceHash != out["surface_hash"] || detail.RoutesTotal != int(out["routes_total"].(float64)) || detail.LeadsTotal != int(out["leads_total"].(float64)) {
		t.Errorf("fact detail does not match the result: %+v", detail)
	}

	// Same source, same deterministic surface hash and claim key.
	fake2 := &fakeSourceIngestBackend{authorized: true}
	_, out2 := callSourceIngest(t, tsx, fake2, tc, map[string]any{"target_host": "api.example.test", "source_dir": "src"})
	if out2["surface_hash"] != out["surface_hash"] || fake2.facts[0].ClaimKey != fact.ClaimKey {
		t.Errorf("re-ingest is not deterministic: hash %v/%v claim %q/%q", out["surface_hash"], out2["surface_hash"], fact.ClaimKey, fake2.facts[0].ClaimKey)
	}
}

func TestIngestSourceSurfaceInlineAndPathJSON(t *testing.T) {
	base := t.TempDir()
	runDir := filepath.Join(base, "tasks", "7", "i1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := "InlineSurfaceSecret_554433"
	surface := map[string]any{
		"schema": sourceintel.SchemaVersion,
		"routes": []map[string]any{{
			"method": "POST", "path": "/orders/:id", "file": "api.js", "line": 1,
			"handler": "show", "auth_hint": "unknown", "params": []string{"id"},
		}},
		"sinks": []map[string]any{{
			"kind": "sqli", "file": "api.js", "line": 2, "symbol": "query",
			"function": "show", "param": "id",
			"snippet": "db.query(\"SELECT * FROM orders WHERE id = \" + id) // password = \"" + secret + "\"",
		}},
	}
	raw, err := json.Marshal(surface)
	if err != nil {
		t.Fatal(err)
	}
	tsx := newSourceIngestTestToolSet(t, base)
	tc := &actool.ToolContext{WorkingDir: runDir}

	for _, args := range []map[string]any{
		{"target_host": "https://shop.example.test/base", "surface_json": string(raw)},
		{"target_host": "https://shop.example.test/base", "path": "surface.json"},
	} {
		if _, ok := args["path"]; ok {
			writeSourceTestFile(t, runDir, "surface.json", string(raw))
		}
		fake := &fakeSourceIngestBackend{authorized: true}
		res, out := callSourceIngest(t, tsx, fake, tc, args)
		if res.IsError {
			t.Fatalf("inline/path surface: %s", res.Flatten())
		}
		if len(fake.routes) != 1 || fake.routes[0].RawURL != "https://shop.example.test/base/orders/{id}" || fake.routes[0].Method != "POST" {
			t.Fatalf("routes = %+v", fake.routes)
		}
		if out["base_url"] != "https://shop.example.test/base" || out["routes_registered"] != float64(1) {
			t.Fatalf("result = %v", out)
		}
		leadText := string(mustJSON(t, out["lead_samples"]))
		if !strings.Contains(leadText, `"kind":"sqli"`) || !strings.Contains(leadText, `"param":"id"`) || !strings.Contains(leadText, `/orders/{id}`) {
			t.Errorf("inline surface lead missing: %s", leadText)
		}
		if strings.Contains(res.Flatten(), secret) || strings.Contains(fake.facts[0].Detail, secret) {
			t.Errorf("inline surface secret leaked")
		}
		if !strings.Contains(res.Flatten(), "[REDACTED]") {
			t.Errorf("inline surface secret was not redacted: %s", res.Flatten())
		}
	}
}

func TestSourceFactDetailBounded(t *testing.T) {
	long := strings.Repeat("x", 2000)
	meta := &sourceSurfaceFactMeta{
		TargetHost:  "api.example.test",
		BaseURL:     "https://api.example.test",
		SurfaceHash: strings.Repeat("a", 64),
		RoutesTotal: 500,
		SinksTotal:  200,
		LeadsTotal:  300,
	}
	for range 20 {
		meta.RouteSamples = append(meta.RouteSamples, sourceRouteSample{Method: "GET", Path: long, File: long, Handler: long})
		meta.SinkSamples = append(meta.SinkSamples, sourceSinkSample{Kind: "rce", File: long, Snippet: long})
	}
	for range 25 {
		meta.LeadSamples = append(meta.LeadSamples, sourceLeadSample{Kind: "rce", Path: long, File: long})
	}
	detail, err := sourceFactDetail(meta)
	if err != nil {
		t.Fatal(err)
	}
	if n := utf8.RuneCountInString(detail); n > sourceIngestFactDetailRunes {
		t.Fatalf("detail is %d runes, over the %d cap", n, sourceIngestFactDetailRunes)
	}
	if len(meta.RouteSamples) != 20 || len(meta.SinkSamples) != 20 || len(meta.LeadSamples) != 25 {
		t.Fatalf("sourceFactDetail mutated the caller's samples")
	}
	var got sourceSurfaceFactMeta
	if err := json.Unmarshal([]byte(detail), &got); err != nil {
		t.Fatal(err)
	}
	if got.RoutesTotal != 500 || got.SinksTotal != 200 || got.LeadsTotal != 300 || !got.SamplesTruncated {
		t.Fatalf("bounded detail lost counts or the truncation mark: %+v", got)
	}

	key := sourceSurfaceClaimKey(strings.Repeat("h", 300), "https://api.example.test/"+strings.Repeat("p", 500), strings.Repeat("b", 64))
	if n := utf8.RuneCountInString(key); n > 200 {
		t.Fatalf("claim key is %d runes, over the 200 claim-key cap: %q", n, key)
	}
	if key != sourceSurfaceClaimKey(strings.Repeat("h", 300), "https://api.example.test/"+strings.Repeat("p", 500), strings.Repeat("b", 64)) {
		t.Fatal("claim key is not deterministic")
	}
	if key == sourceSurfaceClaimKey(strings.Repeat("h", 300), "https://api.example.test/"+strings.Repeat("p", 500), strings.Repeat("c", 64)) {
		t.Fatal("claim key does not distinguish surfaces")
	}
}

func TestSourceIngestToolNameAndExplorationGuard(t *testing.T) {
	tsx := NewToolSet(&db.ExplorationStore{}, "worker-sourceintel")
	tool := tsx.ingestSourceSurface()
	if tool.Name() != "ingest_source_surface" {
		t.Fatalf("tool name = %q", tool.Name())
	}
	if !tsx.RequiresExploration("ingest_source_surface") {
		t.Fatal("ingest_source_surface must be marked exploration-only")
	}
	if tool.IsReadOnly(nil) || tool.IsConcurrencySafe(nil) {
		t.Fatal("ingest_source_surface writes canonical routes/facts and must not be read-only or concurrent-safe")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
