package jsanalysis

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"obsidra/db"
	"obsidra/ingest"
)

// TestMain serializes the database-backed promotion tests below against the
// packages that share the same PostgreSQL advisory-lock convention (db,
// ingest, agent, server), so parallel `go test` runs never race schema
// application or row cleanup. The pure analysis tests run unchanged when no
// database is configured.
func TestMain(m *testing.M) {
	os.Exit(runJSAnalysisTests(m))
}

func runJSAnalysisTests(m *testing.M) int {
	dsn, _, err := db.DSN()
	if err != nil {
		return m.Run()
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "jsanalysis tests: postgres is not reachable (%s); failing the suite\n", dsn)
		return 1
	}
	defer conn.Close()
	if conn.Ping() != nil {
		if created, cerr := db.Open(dsn); cerr == nil {
			_ = created.Close()
		}
		if conn.Ping() != nil {
			fmt.Fprintf(os.Stderr, "jsanalysis tests: postgres is not reachable (%s); failing the suite\n", dsn)
			return 1
		}
	}
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		fmt.Fprintf(os.Stderr, "jsanalysis tests: acquire advisory lock: %v; failing the suite\n", err)
		return 1
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	return m.Run()
}

// testFile builds an unpersisted File whose identity matches body exactly.
func testFile(url, body string) File {
	sum := sha256.Sum256([]byte(body))
	return File{
		URL:         url,
		ContentType: "application/javascript",
		SHA256:      hex.EncodeToString(sum[:]),
		Bytes:       int64(len(body)),
	}
}

func candidateByURL(t *testing.T, result Result, rawURL string) Candidate {
	t.Helper()
	for _, candidate := range result.Candidates {
		if candidate.URL == rawURL {
			return candidate
		}
	}
	t.Fatalf("candidate %q not found among %+v", rawURL, result.Candidates)
	return Candidate{}
}

func candidateURLs(result Result) []string {
	out := make([]string, 0, len(result.Candidates))
	for _, candidate := range result.Candidates {
		out = append(out, candidate.URL)
	}
	return out
}

func paramByName(t *testing.T, params []map[string]any, name string) map[string]any {
	t.Helper()
	for _, param := range params {
		if param["name"] == name {
			return param
		}
	}
	t.Fatalf("param %q not found among %+v", name, params)
	return nil
}

func findingKinds(findings []map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for _, finding := range findings {
		kind, _ := finding["kind"].(string)
		out[kind] = finding
	}
	return out
}

func sinkLines(sinks []map[string]any) map[string]int {
	out := map[string]int{}
	for _, sink := range sinks {
		kind, _ := sink["kind"].(string)
		line, _ := sink["line"].(int)
		out[kind] = line
	}
	return out
}

func assertEnglishWarnings(t *testing.T, warnings []string) {
	t.Helper()
	for _, warning := range warnings {
		if strings.TrimSpace(warning) == "" {
			t.Fatalf("an empty warning was returned: %+q", warnings)
		}
		if warning[0] < 'A' || warning[0] > 'Z' {
			t.Fatalf("warning does not start an English sentence: %q", warning)
		}
		if !strings.HasSuffix(warning, ".") {
			t.Fatalf("warning is not a complete English sentence: %q", warning)
		}
		for _, r := range warning {
			if r > 127 {
				t.Fatalf("warning contains non-ASCII text: %q", warning)
			}
		}
	}
}

func assertNotInOutput(t *testing.T, values ...string) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"result":  lastResult,
		"warning": lastWarnings,
		"error":   lastError,
	})
	if err != nil {
		t.Fatal(err)
	}
	haystack := string(raw) + lastError
	for _, value := range values {
		if value != "" && strings.Contains(haystack, value) {
			t.Fatalf("output leaked prohibited content %q", value)
		}
	}
}

// lastResult/lastWarnings/lastError let assertNotInOutput inspect the most
// recent Analyze output without every test threading three values around.
var (
	lastResult   Result
	lastWarnings string
	lastError    string
)

func analyzeChecked(t *testing.T, file File, body string, opts Options) Result {
	t.Helper()
	result, err := Analyze(file, []byte(body), opts)
	lastResult, lastWarnings, lastError = result, strings.Join(result.Warnings, "\n"), ""
	if err != nil {
		lastError = err.Error()
	}
	return result
}

func TestAnalyzeResolvesRelativeURLsAgainstBaseURL(t *testing.T) {
	body := `const routes = [
  "/api/v1/users",
  "../shared/config.json",
  "api/v2/items",
  "https://other.example/absolute.js",
  "//cdn.example.com/lib.js",
  "/api/v1/users",
];`
	file := testFile("https://app.example.com/bundle.js", body)
	opts := Options{BaseURL: "https://app.example.com/dashboard/index.html", AnalyzerVersion: "v1"}
	result := analyzeChecked(t, file, body, opts)
	if lastError != "" {
		t.Fatal(lastError)
	}
	if result.Analysis.Status != db.JSStatusAnalyzed || len(result.Warnings) != 0 {
		t.Fatalf("clean bundle was not analyzed: status=%q warnings=%q", result.Analysis.Status, result.Warnings)
	}
	if len(result.Candidates) != 5 {
		t.Fatalf("candidates=%v", candidateURLs(result))
	}
	want := []struct {
		url  string
		line int
	}{
		{"https://app.example.com/api/v1/users", 2},
		{"https://app.example.com/shared/config.json", 3},
		{"https://app.example.com/dashboard/api/v2/items", 4},
		{"https://other.example/absolute.js", 5},
		{"https://cdn.example.com/lib.js", 6},
	}
	for _, item := range want {
		candidate := candidateByURL(t, result, item.url)
		if candidate.Line != item.line {
			t.Fatalf("candidate %q line=%d, want %d", item.url, candidate.Line, item.line)
		}
		if candidate.Method != "" {
			t.Fatalf("candidate %q invented method %q", item.url, candidate.Method)
		}
		if len(candidate.Params) != 0 {
			t.Fatalf("candidate %q invented params %+v", item.url, candidate.Params)
		}
		if candidate.SourceFile != file.URL {
			t.Fatalf("candidate %q source file=%q, want %q", item.url, candidate.SourceFile, file.URL)
		}
	}

	scoped, err := Analyze(file, []byte(body), Options{BaseURL: opts.BaseURL, AllowedHosts: []string{"app.example.com"}, AnalyzerVersion: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range candidateURLs(scoped) {
		if !strings.Contains(url, "app.example.com") {
			t.Fatalf("allowed host filter kept foreign candidate %q", url)
		}
	}
	if len(scoped.Candidates) != 3 {
		t.Fatalf("allowed host filter kept %d candidates: %v", len(scoped.Candidates), candidateURLs(scoped))
	}
	suffix, err := Analyze(file, []byte(body), Options{BaseURL: opts.BaseURL, AllowedHosts: []string{"example.com"}, AnalyzerVersion: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	// "example.com" keeps its subdomains (app.example.com, cdn.example.com)
	// but not the sibling domain other.example.
	if len(suffix.Candidates) != 4 {
		t.Fatalf("subdomain filtering kept %d candidates: %v", len(suffix.Candidates), candidateURLs(suffix))
	}
	candidateByURL(t, suffix, "https://cdn.example.com/lib.js")
	candidateByURL(t, suffix, "https://app.example.com/api/v1/users")

	unresolved, err := Analyze(file, []byte(body), Options{BaseURL: "://bad", AnalyzerVersion: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	if unresolved.Analysis.Status != db.JSStatusDegraded {
		t.Fatalf("unparseable base URL was not degraded: %q", unresolved.Analysis.Status)
	}
	if len(unresolved.Warnings) == 0 || !strings.Contains(strings.Join(unresolved.Warnings, " "), "base URL") {
		t.Fatalf("unparseable base URL produced no warning: %q", unresolved.Warnings)
	}
	candidateByURL(t, unresolved, "/api/v1/users")
	assertEnglishWarnings(t, unresolved.Warnings)
}

func TestAnalyzeRecoversMethodAndParamsOnlyWhenEvidenced(t *testing.T) {
	body := `fetch("/api/users", { method: "POST", body: JSON.stringify({ role: "admin", flag: true }) });
axios.get("/api/search?q=term&limit=20");
axios.put("/api/items", { data: { sku: 42 } });
fetch("/api/plain");
const url = "/api/string-only";`
	file := testFile("https://app.example.com/app.js", body)
	result := analyzeChecked(t, file, body, Options{BaseURL: "https://app.example.com/", AnalyzerVersion: "v1"})
	if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
		t.Fatalf("analysis failed: err=%q status=%q", lastError, result.Analysis.Status)
	}
	if len(result.Candidates) != 5 {
		t.Fatalf("candidates=%v", candidateURLs(result))
	}

	users := candidateByURL(t, result, "https://app.example.com/api/users")
	if users.Method != "POST" {
		t.Fatalf("/api/users method=%q, want POST", users.Method)
	}
	if got := paramByName(t, users.Params, "role"); got["value"] != "admin" {
		t.Fatalf("role param=%+v", got)
	}
	if got := paramByName(t, users.Params, "flag"); got["value"] != "true" {
		t.Fatalf("flag param=%+v", got)
	}
	if users.Line != 1 {
		t.Fatalf("/api/users line=%d, want 1", users.Line)
	}

	search := candidateByURL(t, result, "https://app.example.com/api/search?q=term&limit=20")
	if search.Method != "GET" {
		t.Fatalf("/api/search method=%q, want GET", search.Method)
	}
	if got := paramByName(t, search.Params, "q"); got["value"] != "term" {
		t.Fatalf("q param=%+v", got)
	}
	if got := paramByName(t, search.Params, "limit"); got["value"] != "20" {
		t.Fatalf("limit param=%+v", got)
	}

	items := candidateByURL(t, result, "https://app.example.com/api/items")
	if items.Method != "PUT" {
		t.Fatalf("/api/items method=%q, want PUT", items.Method)
	}
	if got := paramByName(t, items.Params, "sku"); got["value"] != "42" {
		t.Fatalf("sku param=%+v", got)
	}

	plain := candidateByURL(t, result, "https://app.example.com/api/plain")
	if plain.Method != "" || len(plain.Params) != 0 {
		t.Fatalf("unevidenced candidate was promoted: %+v", plain)
	}
	only := candidateByURL(t, result, "https://app.example.com/api/string-only")
	if only.Method != "" || len(only.Params) != 0 {
		t.Fatalf("string literal was promoted: %+v", only)
	}
	if result.Analysis.Counts["candidates"] != 5 {
		t.Fatalf("counts=%+v", result.Analysis.Counts)
	}
}

func TestAnalyzeExtractsSourceMapCandidatesAndSafeLocalRecovery(t *testing.T) {
	const mapJSON = `{"version":3,"sources":["webpack://src/api.js","./util.js"],"names":[],"mappings":"AAAA"}`

	t.Run("candidate and local recovery", func(t *testing.T) {
		workspace := t.TempDir()
		if err := os.WriteFile(filepath.Join(workspace, "app.js.map"), []byte(mapJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		body := "console.log('x');\n//# sourceMappingURL=app.js.map\n"
		file := testFile("https://cdn.example.com/assets/app.js", body)
		result := analyzeChecked(t, file, body, Options{BaseURL: "https://cdn.example.com/assets/app.js", Workspace: workspace, AnalyzerVersion: "v1"})
		if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
			t.Fatalf("recovery failed: err=%q status=%q warnings=%q", lastError, result.Analysis.Status, result.Warnings)
		}
		sourceMap, ok := result.Analysis.Metadata["source_map"].(map[string]any)
		if !ok {
			t.Fatalf("source map metadata missing: %+v", result.Analysis.Metadata)
		}
		if sourceMap["reference"] != "app.js.map" || sourceMap["url"] != "https://cdn.example.com/assets/app.js.map" {
			t.Fatalf("source map candidate=%+v", sourceMap)
		}
		if recovered, _ := sourceMap["recovered"].(bool); !recovered {
			t.Fatalf("local source map was not recovered: %+v", sourceMap)
		}
		sources, _ := sourceMap["sources"].([]any)
		if len(sources) != 2 || sources[0] != "webpack://src/api.js" || sources[1] != "./util.js" {
			t.Fatalf("recovered sources=%+v", sources)
		}
	})

	t.Run("data uri is recovered from the body", func(t *testing.T) {
		reference := "data:application/json;base64," + base64.StdEncoding.EncodeToString([]byte(`{"sources":["inline://a.js"]}`))
		body := "console.log('x');\n//# sourceMappingURL=" + reference + "\n"
		file := testFile("https://cdn.example.com/assets/app.js", body)
		result := analyzeChecked(t, file, body, Options{AnalyzerVersion: "v1"})
		if lastError != "" {
			t.Fatal(lastError)
		}
		sourceMap, _ := result.Analysis.Metadata["source_map"].(map[string]any)
		if sourceMap == nil || sourceMap["recovered"] != true {
			t.Fatalf("inline source map was not recovered: %+v", sourceMap)
		}
		sources, _ := sourceMap["sources"].([]any)
		if len(sources) != 1 || sources[0] != "inline://a.js" {
			t.Fatalf("inline sources=%+v", sources)
		}
		if url, _ := sourceMap["url"].(string); !strings.HasPrefix(url, "data:") {
			t.Fatalf("inline source map url=%q", url)
		}
	})

	t.Run("remote references stay candidates without recovery", func(t *testing.T) {
		body := "console.log('x');\n//# sourceMappingURL=https://maps.example.com/app.js.map\n"
		file := testFile("https://cdn.example.com/assets/app.js", body)
		result := analyzeChecked(t, file, body, Options{Workspace: t.TempDir(), AnalyzerVersion: "v1"})
		if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
			t.Fatalf("remote reference degraded analysis: status=%q warnings=%q", result.Analysis.Status, result.Warnings)
		}
		sourceMap, _ := result.Analysis.Metadata["source_map"].(map[string]any)
		if sourceMap["url"] != "https://maps.example.com/app.js.map" || sourceMap["recovered"] != false {
			t.Fatalf("remote source map metadata=%+v", sourceMap)
		}
	})

	t.Run("traversal is refused", func(t *testing.T) {
		body := "console.log('x');\n//# sourceMappingURL=../../outside.map\n"
		file := testFile("https://cdn.example.com/assets/app.js", body)
		result := analyzeChecked(t, file, body, Options{BaseURL: "https://cdn.example.com/assets/app.js", Workspace: t.TempDir(), AnalyzerVersion: "v1"})
		if lastError != "" {
			t.Fatal(lastError)
		}
		sourceMap, _ := result.Analysis.Metadata["source_map"].(map[string]any)
		if sourceMap["recovered"] != false {
			t.Fatalf("traversal reference was recovered: %+v", sourceMap)
		}
		joined := strings.Join(result.Warnings, " ")
		if !strings.Contains(joined, "workspace") {
			t.Fatalf("traversal produced no workspace warning: %q", result.Warnings)
		}
		if result.Analysis.Status != db.JSStatusDegraded {
			t.Fatalf("traversal was not degraded: %q", result.Analysis.Status)
		}
		assertEnglishWarnings(t, result.Warnings)
	})

	t.Run("symlinked maps are refused", func(t *testing.T) {
		workspace := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside.map")
		if err := os.WriteFile(outside, []byte(mapJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(workspace, "app.js.map")); err != nil {
			t.Fatal(err)
		}
		body := "console.log('x');\n//# sourceMappingURL=app.js.map\n"
		file := testFile("https://cdn.example.com/assets/app.js", body)
		result := analyzeChecked(t, file, body, Options{Workspace: workspace, AnalyzerVersion: "v1"})
		sourceMap, _ := result.Analysis.Metadata["source_map"].(map[string]any)
		if sourceMap["recovered"] != false {
			t.Fatalf("symlinked source map was recovered: %+v", sourceMap)
		}
		if !strings.Contains(strings.Join(result.Warnings, " "), "symlink") {
			t.Fatalf("symlink produced no warning: %q", result.Warnings)
		}
	})

	t.Run("oversized maps are refused", func(t *testing.T) {
		workspace := t.TempDir()
		huge := `{"sources":["` + strings.Repeat("a", 3<<20) + `"]}`
		if err := os.WriteFile(filepath.Join(workspace, "app.js.map"), []byte(huge), 0o600); err != nil {
			t.Fatal(err)
		}
		body := "console.log('x');\n//# sourceMappingURL=app.js.map\n"
		file := testFile("https://cdn.example.com/assets/app.js", body)
		result := analyzeChecked(t, file, body, Options{Workspace: workspace, AnalyzerVersion: "v1"})
		sourceMap, _ := result.Analysis.Metadata["source_map"].(map[string]any)
		if sourceMap["recovered"] != false {
			t.Fatalf("oversized source map was recovered: %+v", sourceMap)
		}
		if !strings.Contains(strings.Join(result.Warnings, " "), "size") {
			t.Fatalf("oversized map produced no warning: %q", result.Warnings)
		}
	})

	t.Run("missing local maps stay candidates", func(t *testing.T) {
		body := "console.log('x');\n//# sourceMappingURL=missing.map\n"
		file := testFile("https://cdn.example.com/assets/app.js", body)
		result := analyzeChecked(t, file, body, Options{Workspace: t.TempDir(), AnalyzerVersion: "v1"})
		if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
			t.Fatalf("an absent local map degraded analysis: status=%q warnings=%q", result.Analysis.Status, result.Warnings)
		}
		sourceMap, _ := result.Analysis.Metadata["source_map"].(map[string]any)
		if sourceMap["recovered"] != false || sourceMap["reference"] != "missing.map" {
			t.Fatalf("absent map metadata=%+v", sourceMap)
		}
	})

	t.Run("malformed data uris warn without recovery", func(t *testing.T) {
		body := "console.log('x');\n//# sourceMappingURL=data:application/json;base64,%%%not-base64%%%\n"
		file := testFile("https://cdn.example.com/assets/app.js", body)
		result := analyzeChecked(t, file, body, Options{AnalyzerVersion: "v1"})
		sourceMap, _ := result.Analysis.Metadata["source_map"].(map[string]any)
		if sourceMap["recovered"] != false {
			t.Fatalf("malformed data uri was recovered: %+v", sourceMap)
		}
		if !strings.Contains(strings.Join(result.Warnings, " "), "parse") {
			t.Fatalf("malformed data uri produced no warning: %q", result.Warnings)
		}
		if result.Analysis.Status != db.JSStatusDegraded {
			t.Fatalf("malformed data uri was not degraded: %q", result.Analysis.Status)
		}
		assertEnglishWarnings(t, result.Warnings)
	})

	t.Run("malformed maps warn without recovery", func(t *testing.T) {
		workspace := t.TempDir()
		if err := os.WriteFile(filepath.Join(workspace, "app.js.map"), []byte("not-json"), 0o600); err != nil {
			t.Fatal(err)
		}
		body := "console.log('x');\n//# sourceMappingURL=app.js.map\n"
		file := testFile("https://cdn.example.com/assets/app.js", body)
		result := analyzeChecked(t, file, body, Options{Workspace: workspace, AnalyzerVersion: "v1"})
		sourceMap, _ := result.Analysis.Metadata["source_map"].(map[string]any)
		if sourceMap["recovered"] != false {
			t.Fatalf("malformed source map was recovered: %+v", sourceMap)
		}
		if !strings.Contains(strings.Join(result.Warnings, " "), "parse") {
			t.Fatalf("malformed map produced no warning: %q", result.Warnings)
		}
		if result.Analysis.Status != db.JSStatusDegraded {
			t.Fatalf("malformed map was not degraded: %q", result.Analysis.Status)
		}
	})
}

func TestAnalyzeClassifiesSecretsWithoutValues(t *testing.T) {
	const awsKey = "AKIAIOSFODNN7EXAMPLE"
	const githubToken = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
	const googleKey = "AIzaSy-1234567890abcdefghijklmnopqrstuv"
	const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	body := fmt.Sprintf(`var config = {
  awsKey: %q,
  github: %q,
  mapKey: %q,
  auth: "Bearer %s",
};
-----BEGIN RSA PRIVATE KEY-----
`, awsKey, githubToken, googleKey, jwt)
	file := testFile("https://app.example.com/secrets.js", body)
	result := analyzeChecked(t, file, body, Options{AnalyzerVersion: "v1"})
	if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
		t.Fatalf("secret scanning degraded: status=%q warnings=%q", result.Analysis.Status, result.Warnings)
	}
	kinds := findingKinds(result.SecretFindings)
	want := map[string]int{
		"aws_access_key_id": 2,
		"github_token":      3,
		"google_api_key":    4,
		"jwt":               5,
		"private_key":       7,
	}
	if len(kinds) != len(want) {
		t.Fatalf("secret kinds=%+v", kinds)
	}
	for kind, line := range want {
		finding, ok := kinds[kind]
		if !ok {
			t.Fatalf("secret kind %q missing: %+v", kind, kinds)
		}
		if got, _ := finding["line"].(int); got != line {
			t.Fatalf("%s line=%d, want %d", kind, got, line)
		}
		if finding["file"] != file.URL || finding["source"] != file.URL {
			t.Fatalf("%s citation=%+v", kind, finding)
		}
		fingerprint, _ := finding["fingerprint"].(string)
		if len(fingerprint) != 16 {
			t.Fatalf("%s fingerprint=%q", kind, fingerprint)
		}
		if _, leaked := finding["value"]; leaked {
			t.Fatalf("%s finding exposed its value", kind)
		}
	}
	assertNotInOutput(t, awsKey, githubToken, googleKey, jwt)

	t.Run("findings are capped", func(t *testing.T) {
		var builder strings.Builder
		builder.WriteString("var keys = [\n")
		for i := 0; i < 600; i++ {
			fmt.Fprintf(&builder, "  %q,\n", fmt.Sprintf("AKIA%016d", i))
		}
		builder.WriteString("];\n")
		flood := builder.String()
		file := testFile("https://app.example.com/flood.js", flood)
		result := analyzeChecked(t, file, flood, Options{AnalyzerVersion: "v1"})
		if len(result.SecretFindings) != 500 {
			t.Fatalf("secret findings=%d, want the 500 cap", len(result.SecretFindings))
		}
		if result.Analysis.Status != db.JSStatusDegraded {
			t.Fatalf("capped scan was not degraded: %q", result.Analysis.Status)
		}
		if !strings.Contains(strings.Join(result.Warnings, " "), "capped") {
			t.Fatalf("cap produced no warning: %q", result.Warnings)
		}
		assertEnglishWarnings(t, result.Warnings)
	})
}

func TestAnalyzeCitesSinksWithFileAndLine(t *testing.T) {
	body := `function render(userInput) {
  eval(userInput);
  panel.innerHTML = userInput;
  document.write(userInput);
  setTimeout("render(" + userInput + ")", 10);
  var fn = new Function(userInput);
  window.parent.postMessage(userInput, "*");
  console.log(userInput);
}`
	file := testFile("https://app.example.com/sinks.js", body)
	result := analyzeChecked(t, file, body, Options{AnalyzerVersion: "v1"})
	if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
		t.Fatalf("sink scanning degraded: status=%q warnings=%q", result.Analysis.Status, result.Warnings)
	}
	sinks := sinkLines(result.Sinks)
	want := map[string]int{
		"eval":                 2,
		"innerHTML":            3,
		"document.write":       4,
		"setTimeout-string":    5,
		"new Function":         6,
		"postMessage-wildcard": 7,
	}
	if len(sinks) != len(want) {
		t.Fatalf("sinks=%+v", sinks)
	}
	for kind, line := range want {
		if sinks[kind] != line {
			t.Fatalf("sink %q line=%d, want %d (all: %+v)", kind, sinks[kind], line, sinks)
		}
	}
	if _, present := sinks["console.log"]; present {
		t.Fatal("console.log was reported as a sink")
	}
	for _, sink := range result.Sinks {
		if sink["file"] != file.URL {
			t.Fatalf("sink citation=%+v", sink)
		}
		if _, leaked := sink["value"]; leaked {
			t.Fatalf("sink exposed a value: %+v", sink)
		}
	}
}

func TestAnalyzeReconstructsWebpackViteNextChunks(t *testing.T) {
	const base = "https://app.example.com/"

	t.Run("webpack", func(t *testing.T) {
		body := `__webpack_require__.p = "/app/";
__webpack_require__.u = e => "static/js/" + e + "." + {"admin":"a1b2c3","login":"b2c3d4"}[e] + ".chunk.js";
__webpack_require__.e("admin").then(loadAdmin);
__webpack_require__.e("login");`
		file := testFile("https://app.example.com/bundle.js", body)
		result := analyzeChecked(t, file, body, Options{BaseURL: base, AnalyzerVersion: "v1"})
		if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
			t.Fatalf("webpack reconstruction degraded: status=%q warnings=%q", result.Analysis.Status, result.Warnings)
		}
		want := []string{
			"https://app.example.com/app/static/js/admin.a1b2c3.chunk.js",
			"https://app.example.com/app/static/js/login.b2c3d4.chunk.js",
		}
		if strings.Join(result.Chunks, "|") != strings.Join(want, "|") {
			t.Fatalf("chunks=%v, want %v", result.Chunks, want)
		}
	})

	t.Run("vite", func(t *testing.T) {
		body := `__vitePreload(() => import("./Admin-DjH2x.js"), true, [["assets/chunk-Kd9f1.js"]]);`
		file := testFile("https://app.example.com/index.js", body)
		result := analyzeChecked(t, file, body, Options{BaseURL: base, AnalyzerVersion: "v1"})
		if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
			t.Fatalf("vite reconstruction degraded: status=%q warnings=%q", result.Analysis.Status, result.Warnings)
		}
		want := []string{
			"https://app.example.com/Admin-DjH2x.js",
			"https://app.example.com/assets/chunk-Kd9f1.js",
		}
		if strings.Join(result.Chunks, "|") != strings.Join(want, "|") {
			t.Fatalf("chunks=%v, want %v", result.Chunks, want)
		}
	})

	t.Run("next", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST = {"admin":["static/chunks/framework-abc.js","static/chunks/pages/admin-def.js"],"/":["static/chunks/webpack-123.js"]};
self.__BUILD_MANIFEST.cb && self.__BUILD_MANIFEST.cb();
self.__next_f.push([1,"static/chunks/pages/dash-3f2.js"]);
const page = {"buildId":"9d8e7f6a"};`
		file := testFile("https://app.example.com/main.js", body)
		result := analyzeChecked(t, file, body, Options{BaseURL: base, AnalyzerVersion: "v1"})
		if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
			t.Fatalf("next reconstruction degraded: status=%q warnings=%q", result.Analysis.Status, result.Warnings)
		}
		want := []string{
			"https://app.example.com/static/chunks/framework-abc.js",
			"https://app.example.com/static/chunks/pages/admin-def.js",
			"https://app.example.com/static/chunks/webpack-123.js",
			"https://app.example.com/static/chunks/pages/dash-3f2.js",
		}
		if strings.Join(result.Chunks, "|") != strings.Join(want, "|") {
			t.Fatalf("chunks=%v, want %v", result.Chunks, want)
		}
		if result.Analysis.Metadata["next_build_id"] != "9d8e7f6a" {
			t.Fatalf("next build id=%+v", result.Analysis.Metadata["next_build_id"])
		}
	})
}

func TestChunkReconstructionDetectsCyclesAndBoundsRetries(t *testing.T) {
	t.Run("hostile cycle terminates", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST = {"a":["a"],"b":["c","b"]};`
		file := testFile("https://app.example.com/hostile.js", body)
		started := time.Now()
		result := analyzeChecked(t, file, body, Options{AnalyzerVersion: "v1"})
		if elapsed := time.Since(started); elapsed > 5*time.Second {
			t.Fatalf("cycle detection did not terminate: %v", elapsed)
		}
		if lastError != "" {
			t.Fatal(lastError)
		}
		if len(result.Chunks) != 0 {
			t.Fatalf("hostile cycle produced chunk URLs: %v", result.Chunks)
		}
		joined := strings.Join(result.Warnings, " ")
		if !strings.Contains(joined, "cycle") {
			t.Fatalf("cycle produced no warning: %q", result.Warnings)
		}
		if result.Analysis.Status != db.JSStatusDegraded {
			t.Fatalf("hostile cycle was not degraded: %q", result.Analysis.Status)
		}
		assertEnglishWarnings(t, result.Warnings)
	})

	t.Run("truncated webpack template retries with a fallback", func(t *testing.T) {
		body := `__webpack_require__.p = "/app/";
__webpack_require__.u = e => "static/js/" + e + "." + {"admin":"a1b2
__webpack_require__.e("admin");`
		file := testFile("https://app.example.com/trunc.js", body)
		result := analyzeChecked(t, file, body, Options{AnalyzerVersion: "v1"})
		if lastError != "" {
			t.Fatal(lastError)
		}
		want := []string{"/app/static/js/admin.js"}
		if strings.Join(result.Chunks, "|") != strings.Join(want, "|") {
			t.Fatalf("chunks=%v, want %v", result.Chunks, want)
		}
		joined := strings.Join(result.Warnings, " ")
		if !strings.Contains(joined, "template") {
			t.Fatalf("bounded retry produced no template warning: %q", result.Warnings)
		}
		if result.Analysis.Status != db.JSStatusDegraded {
			t.Fatalf("truncated template was not degraded: %q", result.Analysis.Status)
		}
		assertEnglishWarnings(t, result.Warnings)
	})
}

func TestChunkManifestDAGExpansionIsBounded(t *testing.T) {
	// buildDAGManifest builds a shared-child layered manifest: every key of
	// layer i references both keys of layer i+1. It has no cycles, but the
	// number of root-to-leaf paths doubles per layer, so a path-only guard
	// enumerates 2^(layers-1) branches.
	buildDAGManifest := func(layers int) string {
		var builder strings.Builder
		builder.WriteString("self.__BUILD_MANIFEST = {")
		for i := 0; i < layers-1; i++ {
			for _, prefix := range []string{"a", "b"} {
				fmt.Fprintf(&builder, "%q:[%q,%q],", prefix+strconv.Itoa(i), "a"+strconv.Itoa(i+1), "b"+strconv.Itoa(i+1))
			}
		}
		for _, prefix := range []string{"a", "b"} {
			fmt.Fprintf(&builder, "%q:[%q],", prefix+strconv.Itoa(layers-1), fmt.Sprintf("static/chunks/leaf-%s.js", prefix))
		}
		builder.WriteString("};")
		return builder.String()
	}

	t.Run("layered dag finishes in bounded time", func(t *testing.T) {
		const layers = 28
		body := buildDAGManifest(layers) + "\n"
		file := testFile("https://app.example.com/dag.js", body)
		type outcome struct {
			result Result
			err    error
		}
		done := make(chan outcome, 1)
		go func() {
			result, err := Analyze(file, []byte(body), Options{AnalyzerVersion: "v1"})
			done <- outcome{result, err}
		}()
		select {
		case got := <-done:
			if got.err != nil {
				t.Fatal(got.err)
			}
			if got.result.Analysis.Status != db.JSStatusDegraded {
				t.Fatalf("hostile dag status=%q, want degraded", got.result.Analysis.Status)
			}
			joined := strings.Join(got.result.Warnings, " ")
			if !strings.Contains(joined, "manifest") {
				t.Fatalf("hostile dag produced no manifest warning: %q", got.result.Warnings)
			}
			if len(got.result.Chunks) != 2 {
				t.Fatalf("dag chunks=%v, want the two leaf chunks", got.result.Chunks)
			}
			assertEnglishWarnings(t, got.result.Warnings)
		case <-time.After(5 * time.Second):
			t.Fatal("a layered DAG manifest did not finish within the bounded time")
		}
	})

	t.Run("hybrid dag with back edges caps warnings", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST = {"k0":["k1","k2"],"k1":["k0","k3","k4"],"k2":["k0","k5","k6"],"k3":["k0"],"k4":["k0"],"k5":["k0"],"k6":["k0"]};`
		file := testFile("https://app.example.com/hybrid.js", body)
		started := time.Now()
		result := analyzeChecked(t, file, body, Options{AnalyzerVersion: "v1"})
		if elapsed := time.Since(started); elapsed > 5*time.Second {
			t.Fatalf("hybrid manifest did not finish within the bounded time: %v", elapsed)
		}
		if lastError != "" {
			t.Fatal(lastError)
		}
		cycleWarnings := 0
		for _, warning := range result.Warnings {
			if strings.Contains(warning, "cycle") {
				cycleWarnings++
			}
		}
		if cycleWarnings > 5 {
			t.Fatalf("cycle warnings were not capped: %d emitted (%q)", cycleWarnings, result.Warnings)
		}
		if len(result.Warnings) > 8 {
			t.Fatalf("total warnings were not bounded: %d (%q)", len(result.Warnings), result.Warnings)
		}
		if result.Analysis.Status != db.JSStatusDegraded {
			t.Fatalf("hybrid manifest status=%q, want degraded", result.Analysis.Status)
		}
		assertEnglishWarnings(t, result.Warnings)
	})
}

func TestAnalyzeHandlesMIMEGarbageAndDegradedInputs(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		wantInHit string
	}{
		{"empty", "", "empty"},
		{"binary", "\x00\x01\x02\xff\xfe binary \x00 payload", "binary"},
		{"html", "<html><body><h1>Not Found</h1></body></html>", "HTML"},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			file := testFile("https://app.example.com/"+item.name+".js", item.body)
			result := analyzeChecked(t, file, item.body, Options{AnalyzerVersion: "v1"})
			if lastError != "" {
				t.Fatalf("degraded input returned an error: %q", lastError)
			}
			if result.Analysis.Status != db.JSStatusDegraded {
				t.Fatalf("status=%q, want degraded (warnings=%q)", result.Analysis.Status, result.Warnings)
			}
			if !strings.Contains(strings.Join(result.Warnings, " "), item.wantInHit) {
				t.Fatalf("warning %q does not mention %q", result.Warnings, item.wantInHit)
			}
			if len(result.Candidates) != 0 || len(result.Chunks) != 0 || len(result.SecretFindings) != 0 || len(result.Sinks) != 0 {
				t.Fatalf("garbage input fabricated findings: %+v", result)
			}
			if result.Analysis.Counts["candidates"] != 0 || result.Analysis.Counts["bytes"] != len(item.body) {
				t.Fatalf("counts=%+v", result.Analysis.Counts)
			}
			assertEnglishWarnings(t, result.Warnings)
		})
	}

	t.Run("partial failures keep the rest of the coverage", func(t *testing.T) {
		body := `fetch("/api/partial", { method: "GET" });
//# sourceMappingURL=../../escape.map
__webpack_require__.p = "/app/";
__webpack_require__.u = e => "static/js/" + e + "." + {"admin":"a1b2
__webpack_require__.e("admin");`
		file := testFile("https://app.example.com/partial.js", body)
		result := analyzeChecked(t, file, body, Options{BaseURL: "https://app.example.com/", Workspace: t.TempDir(), AnalyzerVersion: "v1"})
		if lastError != "" {
			t.Fatal(lastError)
		}
		if result.Analysis.Status != db.JSStatusDegraded {
			t.Fatalf("partial failures were not degraded: %q", result.Analysis.Status)
		}
		partial := candidateByURL(t, result, "https://app.example.com/api/partial")
		if partial.Method != "GET" {
			t.Fatalf("partial candidate method=%q", partial.Method)
		}
		if strings.Join(result.Chunks, "|") != "https://app.example.com/app/static/js/admin.js" {
			t.Fatalf("partial chunks=%v", result.Chunks)
		}
		joined := strings.Join(result.Warnings, " ")
		if !strings.Contains(joined, "workspace") || !strings.Contains(joined, "template") {
			t.Fatalf("partial warnings=%q", result.Warnings)
		}
		assertEnglishWarnings(t, result.Warnings)
	})

	t.Run("clean body stays analyzed", func(t *testing.T) {
		body := "console.log('hi');\n"
		file := testFile("https://app.example.com/clean.js", body)
		result := analyzeChecked(t, file, body, Options{AnalyzerVersion: "v1"})
		if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed || len(result.Warnings) != 0 {
			t.Fatalf("clean body degraded: status=%q warnings=%q err=%q", result.Analysis.Status, result.Warnings, lastError)
		}
	})
}

func TestAnalyzeRecordsFileLevelFailuresHonestly(t *testing.T) {
	t.Run("hash mismatch", func(t *testing.T) {
		file := testFile("https://app.example.com/other.js", "different body entirely")
		body := "console.log('mismatch');\n"
		result, err := Analyze(file, []byte(body), Options{AnalyzerVersion: "v1"})
		lastResult, lastWarnings, lastError = result, strings.Join(result.Warnings, "\n"), ""
		if err != nil {
			lastError = err.Error()
		}
		if err == nil {
			t.Fatal("hash mismatch was reported as a successful analysis")
		}
		if result.Analysis.Status != db.JSStatusFailed {
			t.Fatalf("file failure status=%q, want failed", result.Analysis.Status)
		}
		if result.Analysis.Error == "" {
			t.Fatal("failed record carries no error text")
		}
		if len(result.Candidates) != 0 || len(result.Chunks) != 0 || len(result.SecretFindings) != 0 || len(result.Sinks) != 0 {
			t.Fatalf("failed analysis fabricated coverage: %+v", result)
		}
		if result.Analysis.Counts["candidates"] != 0 {
			t.Fatalf("failed counts=%+v", result.Analysis.Counts)
		}
		assertNotInOutput(t, body, "different body entirely")
	})

	t.Run("missing identity", func(t *testing.T) {
		file := File{URL: "https://app.example.com/no-hash.js", Bytes: 3}
		result, err := Analyze(file, []byte("var a = 1;\n"), Options{AnalyzerVersion: "v1"})
		if err == nil {
			t.Fatal("missing content hash was accepted")
		}
		if result.Analysis.Status != db.JSStatusFailed {
			t.Fatalf("missing identity status=%q, want failed", result.Analysis.Status)
		}
		if !strings.Contains(err.Error(), "hash") {
			t.Fatalf("missing identity error=%q", err)
		}
	})
}

func TestAnalyzeIsolatesPerFileFailures(t *testing.T) {
	files := []struct {
		name       string
		body       string
		shaOf      string
		wantStatus string
	}{
		{"clean", `fetch("/api/ok", { method: "GET" });`, `fetch("/api/ok", { method: "GET" });`, db.JSStatusAnalyzed},
		{"garbage", "\x00\x01\x02binary", "\x00\x01\x02binary", db.JSStatusDegraded},
		{"mismatch", "console.log('x');\n", "a totally different body", db.JSStatusFailed},
		{"hostile", `self.__BUILD_MANIFEST = {"a":["a"]};`, `self.__BUILD_MANIFEST = {"a":["a"]};`, db.JSStatusDegraded},
	}
	statuses := map[string]string{}
	for _, item := range files {
		file := testFile("https://app.example.com/"+item.name+".js", item.shaOf)
		result, err := Analyze(file, []byte(item.body), Options{AnalyzerVersion: "v1"})
		if item.wantStatus == db.JSStatusFailed {
			if err == nil {
				t.Fatalf("%s: expected a file-level failure", item.name)
			}
		} else if err != nil {
			t.Fatalf("%s: unexpected error %v", item.name, err)
		}
		statuses[item.name] = result.Analysis.Status
	}
	for _, item := range files {
		if statuses[item.name] != item.wantStatus {
			t.Fatalf("%s status=%q, want %q", item.name, statuses[item.name], item.wantStatus)
		}
	}
}

// =====================================================================
// Promotion (Task 5): proven candidates and selected observations become
// assets only through the shared ingestion gate, with explicit typed
// outcomes for everything that is deliberately not promoted.
// =====================================================================

// openPromotionDB opens the configured PostgreSQL for the promotion
// integration tests. The pure analysis tests above never need it.
func openPromotionDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func promotionTask(t *testing.T, d *db.DB, opts db.TaskCreateOptions) *db.Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions("promotion parity", "promote only proven observations", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })
	return task
}

func promotionIntent(t *testing.T, d *db.DB, task *db.Task) int64 {
	t.Helper()
	id, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "promotion parity owner"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func promotionObservation(t *testing.T, store *db.ReconStore, taskID *int64, canonical string) db.Observation {
	t.Helper()
	rows, err := store.ListObservations(taskID, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Canonical == canonical {
			return row
		}
	}
	t.Fatalf("observation %q not found", canonical)
	return db.Observation{}
}

func endpointAssetCount(t *testing.T, d *db.DB, rawURL string) int {
	t.Helper()
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='endpoint' AND url=$1`, rawURL).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func promotionTaskAssetLink(t *testing.T, d *db.DB, taskID, assetID int64) (source, summary string, node sql.NullInt64) {
	t.Helper()
	if err := d.QueryRow(`SELECT source, source_summary, source_node_id FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, taskID, assetID).
		Scan(&source, &summary, &node); err != nil {
		t.Fatal(err)
	}
	return source, summary, node
}

func unpromotedDetails(entries []Unpromoted) []string {
	details := make([]string, 0, len(entries))
	for _, entry := range entries {
		details = append(details, entry.Detail)
	}
	return details
}

func floatField(value any) int {
	number, _ := value.(float64)
	return int(number)
}

func mustListObservations(t *testing.T, store *db.ReconStore, taskID *int64) []db.Observation {
	t.Helper()
	rows, err := store.ListObservations(taskID, "")
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestPromoteRejectsUnusableRequests(t *testing.T) {
	t.Run("nil recon store", func(t *testing.T) {
		if _, err := PromoteCandidates(context.Background(), nil, Result{}, ingest.Request{}); err == nil ||
			!strings.Contains(err.Error(), "recon store") {
			t.Fatalf("nil recon store error=%v, want a recon store failure", err)
		}
		if _, err := PromoteObservations(context.Background(), nil, nil, ingest.Request{}, nil); err == nil ||
			!strings.Contains(err.Error(), "recon store") {
			t.Fatalf("nil recon store error=%v, want a recon store failure", err)
		}
	})

	t.Run("nil asset store", func(t *testing.T) {
		d := openPromotionDB(t)
		if _, err := PromoteCandidates(context.Background(), d.Recon(), Result{}, ingest.Request{}); err == nil ||
			!strings.Contains(err.Error(), "asset store") {
			t.Fatalf("nil asset store error=%v, want an asset store failure", err)
		}
		if _, err := PromoteObservations(context.Background(), d.Recon(), nil, ingest.Request{}, nil); err == nil ||
			!strings.Contains(err.Error(), "asset store") {
			t.Fatalf("nil asset store error=%v, want an asset store failure", err)
		}
	})

	t.Run("cancelled context", func(t *testing.T) {
		d := openPromotionDB(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := ingest.Request{Store: d.Assets()}
		if _, err := PromoteCandidates(ctx, d.Recon(), Result{}, req); err == nil {
			t.Fatal("a cancelled context was accepted")
		}
		if _, err := PromoteObservations(ctx, d.Recon(), nil, req, nil); err == nil {
			t.Fatal("a cancelled context was accepted")
		}
	})
}

func TestPromoteCandidatesInsertsOnlyProvenEligibleCandidates(t *testing.T) {
	d := openPromotionDB(t)
	task := promotionTask(t, d, db.TaskCreateOptions{})
	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("promote-%d.example", stamp)
	// Promotion auto-scopes only inside authorized scope (AddAutoScope gate);
	// authorize the root so the api.<host> candidate auto-scopes as asserted.
	if _, err := d.Assets().AddAgentScope(task.ID, "root_domain", host, "promotion parity seed", "agent"); err != nil {
		t.Fatal(err)
	}
	apiURL := "https://api." + host
	fileURL := "https://static." + host + "/app.js"
	result := Result{
		File: testFile(fileURL, "unused body"),
		Candidates: []Candidate{
			{URL: apiURL + "/v1/users", Method: "POST", Params: []map[string]any{{"name": "role", "value": "admin"}}, SourceFile: fileURL, Line: 12},
			{URL: apiURL + "/v1/items", Method: "", SourceFile: fileURL, Line: 30},
			{URL: "/api/plain", Method: "POST", SourceFile: fileURL, Line: 44},
			{URL: "wss://chat." + host + "/socket", Method: "GET", SourceFile: fileURL, Line: 58},
		},
	}

	var anchored []int64
	req := ingest.Request{
		Store:  d.Assets(),
		TaskID: task.ID,
		Worker: "agent",
		Anchor: func(assetID int64) error {
			anchored = append(anchored, assetID)
			return nil
		},
	}
	outcome, err := PromoteCandidates(context.Background(), d.Recon(), result, req)
	if err != nil {
		t.Fatal(err)
	}
	assertEnglishWarnings(t, outcome.Warnings)

	if len(outcome.Results) != 1 || outcome.Results[0].Type != "endpoint" || outcome.Results[0].ID <= 0 {
		t.Fatalf("results=%+v, want exactly one endpoint asset", outcome.Results)
	}
	assetID := outcome.Results[0].ID
	if len(outcome.Errors) != 0 {
		t.Fatalf("per-item errors=%+v, want none", outcome.Errors)
	}
	if len(anchored) != 1 || anchored[0] != assetID {
		t.Fatalf("anchor calls=%v, want exactly [%d]", anchored, assetID)
	}

	// The one promoted asset carries the proven method and literal params.
	assets, err := d.Assets().GetByIDs([]int64{assetID})
	if err != nil || len(assets) != 1 {
		t.Fatalf("asset %d lookup err=%v count=%d", assetID, err, len(assets))
	}
	if assets[0].Method != "POST" || assets[0].URL != apiURL+"/v1/users" || len(assets[0].Params) != 1 || assets[0].Params[0]["name"] != "role" {
		t.Fatalf("promoted asset fields were not preserved: %+v", assets[0])
	}

	// Everything else is an explicitly typed unpromoted entry, in candidate order.
	if len(outcome.Unpromoted) != 3 {
		t.Fatalf("unpromoted=%+v, want three entries", outcome.Unpromoted)
	}
	unproven := outcome.Unpromoted[0]
	if unproven.Kind != "candidate" || unproven.Index != 1 || unproven.URL != apiURL+"/v1/items" ||
		unproven.Method != "" || unproven.Reason != ReasonUnprovenMethod {
		t.Fatalf("unproven entry=%+v", unproven)
	}
	hostless := outcome.Unpromoted[1]
	if hostless.Index != 2 || hostless.URL != "/api/plain" || hostless.Reason != ReasonHostlessURL {
		t.Fatalf("hostless entry=%+v", hostless)
	}
	ineligible := outcome.Unpromoted[2]
	if ineligible.Index != 3 || ineligible.Reason != ReasonIneligibleURL {
		t.Fatalf("ineligible entry=%+v", ineligible)
	}
	assertEnglishWarnings(t, unpromotedDetails(outcome.Unpromoted))

	// No candidate without a proven verb or a resolvable HTTP(S) origin ever
	// reached ingestion: no endpoint asset exists for any of them.
	for _, url := range []string{apiURL + "/v1/items", "wss://chat." + host + "/socket"} {
		if count := endpointAssetCount(t, d, url); count != 0 {
			t.Fatalf("ineligible candidate %q created %d endpoint assets", url, count)
		}
	}

	// The unproven-but-hosted candidate stays an observation with an empty
	// method and no promoted asset.
	stays := promotionObservation(t, d.Recon(), &task.ID, apiURL+"/v1/items")
	if stays.Method != "" || stays.PromotedAssetID != nil || stays.SeenCount != 1 {
		t.Fatalf("unproven observation=%+v, want empty method and no link", stays)
	}

	// The hostless candidate has no observation either: without an origin it
	// has no observation identity, so it remains analysis-record-only.
	for _, row := range mustListObservations(t, d.Recon(), &task.ID) {
		if row.Canonical == "/api/plain" {
			t.Fatal("a hostless candidate became an observation")
		}
	}

	// The proven candidate is durably linked to its observation, which
	// carries the JavaScript provenance evidence.
	promoted := promotionObservation(t, d.Recon(), &task.ID, apiURL+"/v1/users")
	if promoted.Method != "POST" || promoted.PromotedAssetID == nil || *promoted.PromotedAssetID != assetID {
		t.Fatalf("promoted observation=%+v, want method POST and asset link %d", promoted, assetID)
	}
	if promoted.TaskID == nil || *promoted.TaskID != task.ID {
		t.Fatalf("observation task=%v, want the current task %d", promoted.TaskID, task.ID)
	}
	var evidence map[string]any
	for _, entry := range promoted.Sources {
		if entry["source"] == "jsanalysis" {
			evidence = entry
			break
		}
	}
	if evidence == nil {
		t.Fatalf("jsanalysis evidence not found among %+v", promoted.Sources)
	}
	if evidence["analyzer"] != AnalyzerName || evidence["version"] != DefaultAnalyzerVersion ||
		evidence["file_url"] != fileURL || floatField(evidence["line"]) != 12 {
		t.Fatalf("provenance evidence=%+v", evidence)
	}

	// The shared ingestion path recorded the task provenance.
	source, summary, node := promotionTaskAssetLink(t, d, task.ID, assetID)
	if source != "agent" || summary != "registered by Agent through insert_assets" || node.Valid {
		t.Fatalf("task provenance=(%q, %q, %v)", source, summary, node)
	}

	// Promotion auto-scopes the precise host, like every other insertion.
	scopes, err := d.Assets().ListTaskScope(task.ID)
	var autoScopes []db.TaskScope
	for _, s := range scopes {
		if s.Source == "auto" {
			autoScopes = append(autoScopes, s)
		}
	}
	if err != nil || len(autoScopes) != 1 || autoScopes[0].Domain != "api."+host {
		t.Fatalf("auto-scope=%+v err=%v", scopes, err)
	}
}

func TestPromoteCandidatesGateRejectsBeforeUpsertWithoutPartialLinks(t *testing.T) {
	d := openPromotionDB(t)
	stamp := time.Now().UnixNano()
	blockedHost := fmt.Sprintf("promote-blocked-%d.example", stamp)
	openHost := fmt.Sprintf("promote-open-%d.example", stamp)
	task := promotionTask(t, d, db.TaskCreateOptions{InterceptRules: []db.TaskInterceptRuleInput{
		{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: blockedHost, Note: "promotion gate parity"},
	}})
	blockedURL := "https://" + blockedHost + "/admin"
	openURL := "https://" + openHost + "/profile"
	file := testFile("https://static."+openHost+"/app.js", "unused body")
	result := Result{
		File: file,
		Candidates: []Candidate{
			{URL: blockedURL, Method: "GET", SourceFile: file.URL, Line: 3},
			{URL: openURL, Method: "GET", SourceFile: file.URL, Line: 9},
		},
	}

	var anchored []int64
	req := ingest.Request{
		Store:  d.Assets(),
		TaskID: task.ID,
		Worker: "agent",
		Anchor: func(assetID int64) error {
			anchored = append(anchored, assetID)
			return nil
		},
	}
	outcome, err := PromoteCandidates(context.Background(), d.Recon(), result, req)
	if err != nil {
		t.Fatal(err)
	}
	assertEnglishWarnings(t, outcome.Warnings)

	if len(outcome.Results) != 1 || outcome.Results[0].ID <= 0 {
		t.Fatalf("results=%+v, want the allowed candidate only", outcome.Results)
	}
	if len(anchored) != 1 || anchored[0] != outcome.Results[0].ID {
		t.Fatalf("anchor calls=%v, want only the allowed asset", anchored)
	}

	// The gate rejection is a typed unpromoted entry carrying the shared
	// gate's own reason, not a silent skip and not a false success.
	if len(outcome.Unpromoted) != 1 {
		t.Fatalf("unpromoted=%+v, want the blocked candidate", outcome.Unpromoted)
	}
	blocked := outcome.Unpromoted[0]
	if blocked.Kind != "candidate" || blocked.Index != 0 || blocked.URL != blockedURL ||
		blocked.Method != "GET" || blocked.Reason != ReasonAssetGate {
		t.Fatalf("gate entry=%+v", blocked)
	}
	if !strings.Contains(blocked.Detail, "insertion is forbidden") || !strings.Contains(blocked.Detail, "promotion gate parity") {
		t.Fatalf("gate detail=%q, want the shared gate reason", blocked.Detail)
	}
	assertEnglishWarnings(t, unpromotedDetails(outcome.Unpromoted))

	// Gate-before-upsert: the blocked URL never became an asset.
	if count := endpointAssetCount(t, d, blockedURL); count != 0 {
		t.Fatalf("gate-rejected candidate created %d assets", count)
	}

	// No partial link: the blocked candidate's observation keeps its exact
	// proven method and no promoted asset after the failed promotion.
	obs := promotionObservation(t, d.Recon(), &task.ID, blockedURL)
	if obs.Method != "GET" || obs.PromotedAssetID != nil {
		t.Fatalf("blocked observation=%+v, want method GET and no link", obs)
	}
	linked := promotionObservation(t, d.Recon(), &task.ID, openURL)
	if linked.PromotedAssetID == nil || *linked.PromotedAssetID != outcome.Results[0].ID {
		t.Fatalf("allowed observation=%+v, want a link to %d", linked, outcome.Results[0].ID)
	}
}

func TestPromoteCandidatesRecordsProvenanceAndAnchorFailures(t *testing.T) {
	d := openPromotionDB(t)
	task := promotionTask(t, d, db.TaskCreateOptions{})
	ownerNode := promotionIntent(t, d, task)
	stamp := time.Now().UnixNano()
	apiURL := fmt.Sprintf("https://api.promote-prov-%d.example/v1/session", stamp)
	fileURL := fmt.Sprintf("https://static.promote-prov-%d.example/app.js", stamp)
	result := Result{
		File:       testFile(fileURL, "unused body"),
		Candidates: []Candidate{{URL: apiURL, Method: "PUT", SourceFile: fileURL, Line: 21}},
	}

	t.Run("exploration anchor callback and owner provenance", func(t *testing.T) {
		exploration := d.Exploration(task.ExplorationID)
		req := ingest.Request{
			Store:     d.Assets(),
			TaskID:    task.ID,
			OwnerNode: ownerNode,
			Worker:    "agent",
			Anchor: func(assetID int64) error {
				return exploration.Anchor(ownerNode, assetID)
			},
		}
		outcome, err := PromoteCandidates(context.Background(), d.Recon(), result, req)
		if err != nil {
			t.Fatal(err)
		}
		if len(outcome.Results) != 1 || len(outcome.Unpromoted) != 0 || len(outcome.Warnings) != 0 {
			t.Fatalf("outcome=%+v unpromoted=%+v warnings=%+v", outcome.Results, outcome.Unpromoted, outcome.Warnings)
		}
		assetID := outcome.Results[0].ID

		// The exploration-store anchor callback the caller supplied ran and
		// recorded the lineage edge.
		var anchors int
		if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, ownerNode, assetID).Scan(&anchors); err != nil {
			t.Fatal(err)
		}
		if anchors != 1 {
			t.Fatalf("exploration anchors=%d, want 1", anchors)
		}

		// The shared ingestion path recorded the owner-node provenance.
		source, summary, node := promotionTaskAssetLink(t, d, task.ID, assetID)
		wantSummary := fmt.Sprintf("registered by Worker intent #%d through insert_assets", ownerNode)
		if source != "agent" || summary != wantSummary || !node.Valid || node.Int64 != ownerNode {
			t.Fatalf("task provenance=(%q, %q, %v), want agent/%q/%d", source, summary, node, wantSummary, ownerNode)
		}

		obs := promotionObservation(t, d.Recon(), &task.ID, apiURL)
		if obs.PromotedAssetID == nil || *obs.PromotedAssetID != assetID {
			t.Fatalf("observation=%+v, want a link to %d", obs, assetID)
		}
	})

	t.Run("anchor failure warns without undoing promotion", func(t *testing.T) {
		apiURL := fmt.Sprintf("https://api.promote-anch-%d.example/v1/session", stamp)
		failure := Result{
			File:       testFile(fileURL, "unused body"),
			Candidates: []Candidate{{URL: apiURL, Method: "PUT", SourceFile: fileURL, Line: 21}},
		}
		req := ingest.Request{
			Store:  d.Assets(),
			TaskID: task.ID,
			Worker: "agent",
			Anchor: func(int64) error { return fmt.Errorf("exploration store is offline") },
		}
		outcome, err := PromoteCandidates(context.Background(), d.Recon(), failure, req)
		if err != nil {
			t.Fatal(err)
		}
		// The asset was still promoted: an anchor failure is a warning, never
		// a false failure or a rolled-back promotion.
		if len(outcome.Results) != 1 || len(outcome.Unpromoted) != 0 {
			t.Fatalf("results=%+v unpromoted=%+v", outcome.Results, outcome.Unpromoted)
		}
		if len(outcome.Warnings) != 1 || !strings.Contains(outcome.Warnings[0], "anchor") {
			t.Fatalf("warnings=%+v, want one anchor warning", outcome.Warnings)
		}
		assertEnglishWarnings(t, outcome.Warnings)
		obs := promotionObservation(t, d.Recon(), &task.ID, apiURL)
		if obs.PromotedAssetID == nil || *obs.PromotedAssetID != outcome.Results[0].ID {
			t.Fatalf("observation=%+v, want the link despite the anchor warning", obs)
		}
	})
}

func TestPromoteCandidatesDuplicatePromotionIsIdempotent(t *testing.T) {
	d := openPromotionDB(t)
	task := promotionTask(t, d, db.TaskCreateOptions{})
	ownerNode := promotionIntent(t, d, task)
	stamp := time.Now().UnixNano()
	apiURL := fmt.Sprintf("https://api.promote-dup-%d.example/v1/orders", stamp)
	fileURL := fmt.Sprintf("https://static.promote-dup-%d.example/app.js", stamp)
	result := Result{
		File: testFile(fileURL, "unused body"),
		Candidates: []Candidate{
			{URL: apiURL, Method: "DELETE", SourceFile: fileURL, Line: 5},
			{URL: fmt.Sprintf("https://api.promote-dup-%d.example/v1/orders/pending", stamp), Method: "", SourceFile: fileURL, Line: 7},
		},
	}
	exploration := d.Exploration(task.ExplorationID)
	base := ingest.Request{
		Store:     d.Assets(),
		TaskID:    task.ID,
		OwnerNode: ownerNode,
		Worker:    "agent",
		Anchor: func(assetID int64) error {
			return exploration.Anchor(ownerNode, assetID)
		},
	}

	first, err := PromoteCandidates(context.Background(), d.Recon(), result, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Results) != 1 || len(first.Unpromoted) != 1 || first.Unpromoted[0].Reason != ReasonUnprovenMethod {
		t.Fatalf("first outcome=%+v unpromoted=%+v", first.Results, first.Unpromoted)
	}

	second, err := PromoteCandidates(context.Background(), d.Recon(), result, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Results) != 1 || second.Results[0].ID != first.Results[0].ID {
		t.Fatalf("second results=%+v, want the same asset %d", second.Results, first.Results[0].ID)
	}
	if len(second.Unpromoted) != 1 || second.Unpromoted[0].Reason != ReasonUnprovenMethod {
		t.Fatalf("second unpromoted=%+v", second.Unpromoted)
	}

	// One observation per identity; the replayed evidence did not inflate
	// seen_count, and the link still points at the same asset.
	rows := mustListObservations(t, d.Recon(), &task.ID)
	if len(rows) != 2 {
		t.Fatalf("observations=%d, want exactly two identities", len(rows))
	}
	for _, row := range rows {
		if row.SeenCount != 1 {
			t.Fatalf("observation %q seen_count=%d, want 1 after a replay", row.Canonical, row.SeenCount)
		}
		if row.PromotedAssetID != nil && *row.PromotedAssetID != first.Results[0].ID {
			t.Fatalf("observation %q linked to %d, want %d", row.Canonical, *row.PromotedAssetID, first.Results[0].ID)
		}
	}

	// The duplicate anchor is a no-op, exactly like the underlying stores.
	var anchors int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, ownerNode, first.Results[0].ID).Scan(&anchors); err != nil {
		t.Fatal(err)
	}
	if anchors != 1 {
		t.Fatalf("exploration anchors=%d, want 1 after two promotions", anchors)
	}
}

func TestPromoteCandidatesWithoutTaskContextRecordsGlobalObservations(t *testing.T) {
	d := openPromotionDB(t)
	stamp := time.Now().UnixNano()
	apiURL := fmt.Sprintf("https://api.promote-global-%d.example/v1/health", stamp)
	fileURL := fmt.Sprintf("https://static.promote-global-%d.example/app.js", stamp)
	result := Result{
		File:       testFile(fileURL, "unused body"),
		Candidates: []Candidate{{URL: apiURL, Method: "GET", SourceFile: fileURL, Line: 2}},
	}
	outcome, err := PromoteCandidates(context.Background(), d.Recon(), result, ingest.Request{Store: d.Assets(), Worker: "agent"})
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.Results) != 1 {
		t.Fatalf("results=%+v", outcome.Results)
	}
	assetID := outcome.Results[0].ID
	t.Cleanup(func() {
		_, _ = d.Assets().DeleteByIDs([]int64{assetID})
	})

	// Without task context the observation is global and the asset carries no
	// task association, exactly like the TaskID=0 insertion contract.
	obs := promotionObservation(t, d.Recon(), nil, apiURL)
	if obs.TaskID != nil || obs.PromotedAssetID == nil || *obs.PromotedAssetID != assetID {
		t.Fatalf("global observation=%+v, want nil task and asset link %d", obs, assetID)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM recon_observations WHERE id=$1`, obs.ID) })

	var links, taskCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_asset_links WHERE asset_id=$1`, assetID).Scan(&links); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT cardinality(task_ids) FROM assets WHERE id=$1`, assetID).Scan(&taskCount); err != nil {
		t.Fatal(err)
	}
	if links != 0 || taskCount != 0 {
		t.Fatalf("global promotion created task associations: links=%d task_ids=%d", links, taskCount)
	}
}

func TestPromoteObservationsPromotesSelectedRowsWithTypedRejections(t *testing.T) {
	d := openPromotionDB(t)
	task := promotionTask(t, d, db.TaskCreateOptions{})
	otherTask := promotionTask(t, d, db.TaskCreateOptions{})
	store := d.Recon()
	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("promote-obs-%d.example", stamp)

	seed := func(obs db.Observation) db.Observation {
		t.Helper()
		created, err := store.Upsert(obs)
		if err != nil {
			t.Fatal(err)
		}
		return created
	}
	provenURL := "https://api." + host + "/v1/tickets"
	proven := seed(db.Observation{
		TaskID: &task.ID, Kind: "endpoint", Canonical: provenURL, Method: "PATCH",
		Attributes: map[string]any{"url": provenURL, "params": []any{map[string]any{"name": "queue", "value": "urgent"}}},
		Sources:    []map[string]any{{"source": "seed", "note": "method proven by earlier evidence"}},
	})
	unprovenURL := "https://api." + host + "/v1/tickets/pending"
	unproven := seed(db.Observation{
		TaskID: &task.ID, Kind: "endpoint", Canonical: unprovenURL, Method: "",
		Attributes: map[string]any{"url": unprovenURL},
		Sources:    []map[string]any{{"source": "seed"}},
	})
	nonEndpoint := seed(db.Observation{
		TaskID: &task.ID, Kind: "subdomain", Canonical: "www." + host, Method: "",
		Sources: []map[string]any{{"source": "seed"}},
	})
	foreign := seed(db.Observation{
		TaskID: &otherTask.ID, Kind: "endpoint", Canonical: "https://api.other-" + host + "/v1/foreign", Method: "GET",
		Sources: []map[string]any{{"source": "seed"}},
	})

	var anchored []int64
	req := ingest.Request{
		Store:  d.Assets(),
		TaskID: task.ID,
		Worker: "agent",
		Anchor: func(assetID int64) error {
			anchored = append(anchored, assetID)
			return nil
		},
	}
	ids := []int64{proven.ID, unproven.ID, nonEndpoint.ID, foreign.ID, 999999999}
	outcome, err := PromoteObservations(context.Background(), store, &task.ID, req, ids)
	if err != nil {
		t.Fatal(err)
	}
	assertEnglishWarnings(t, outcome.Warnings)

	// Only the proven, hosted endpoint observation became an asset.
	if len(outcome.Results) != 1 || outcome.Results[0].Type != "endpoint" {
		t.Fatalf("results=%+v, want one endpoint asset", outcome.Results)
	}
	assetID := outcome.Results[0].ID
	if len(anchored) != 1 || anchored[0] != assetID {
		t.Fatalf("anchor calls=%v, want exactly [%d]", anchored, assetID)
	}
	assets, err := d.Assets().GetByIDs([]int64{assetID})
	if err != nil || len(assets) != 1 || assets[0].Method != "PATCH" || len(assets[0].Params) != 1 || assets[0].Params[0]["name"] != "queue" {
		t.Fatalf("promoted asset=%+v err=%v", assets, err)
	}

	// Every other selection is an explicitly typed rejection in selection order.
	if len(outcome.Unpromoted) != 4 {
		t.Fatalf("unpromoted=%+v, want four entries", outcome.Unpromoted)
	}
	wantReasons := []string{ReasonUnprovenMethod, ReasonUnknownKind, ReasonMissingObservation, ReasonMissingObservation}
	for i, entry := range outcome.Unpromoted {
		if entry.Kind != "observation" || entry.Index != i+1 || entry.Reason != wantReasons[i] {
			t.Fatalf("unpromoted[%d]=%+v, want reason %q", i, entry, wantReasons[i])
		}
	}
	if outcome.Unpromoted[0].URL != unprovenURL || outcome.Unpromoted[0].Method != "" {
		t.Fatalf("unproven entry=%+v", outcome.Unpromoted[0])
	}
	if outcome.Unpromoted[2].ID != foreign.ID {
		t.Fatalf("foreign-task entry=%+v, want observation %d reported missing", outcome.Unpromoted[2], foreign.ID)
	}
	assertEnglishWarnings(t, unpromotedDetails(outcome.Unpromoted))

	// No method was invented and nothing unproven was inserted.
	if count := endpointAssetCount(t, d, unprovenURL); count != 0 {
		t.Fatalf("unproven observation created %d assets", count)
	}
	after := promotionObservation(t, store, &task.ID, unprovenURL)
	if after.Method != "" || after.PromotedAssetID != nil {
		t.Fatalf("unproven observation=%+v, want empty method and no link", after)
	}

	// The promoted observation is durably linked to its asset.
	linked := promotionObservation(t, store, &task.ID, provenURL)
	if linked.PromotedAssetID == nil || *linked.PromotedAssetID != assetID {
		t.Fatalf("promoted observation=%+v, want link to %d", linked, assetID)
	}
	// The foreign-task observation is untouched.
	untouched := promotionObservation(t, store, &otherTask.ID, foreign.Canonical)
	if untouched.PromotedAssetID != nil {
		t.Fatalf("foreign observation=%+v, want no link", untouched)
	}

	// The shared ingestion path recorded the task provenance for the asset.
	source, _, _ := promotionTaskAssetLink(t, d, task.ID, assetID)
	if source != "agent" {
		t.Fatalf("asset source=%q, want agent", source)
	}
}

func TestPromoteObservationsLinkLifecycle(t *testing.T) {
	d := openPromotionDB(t)
	store := d.Recon()
	stamp := time.Now().UnixNano()

	newTask := func(rules []db.TaskInterceptRuleInput) (*db.Task, int64) {
		t.Helper()
		task := promotionTask(t, d, db.TaskCreateOptions{InterceptRules: rules})
		return task, promotionIntent(t, d, task)
	}

	t.Run("gate rejection leaves no partial link", func(t *testing.T) {
		blockedHost := fmt.Sprintf("promote-obs-blocked-%d.example", stamp)
		task, _ := newTask([]db.TaskInterceptRuleInput{
			{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: blockedHost, Note: "observation gate parity"},
		})
		blockedURL := "https://" + blockedHost + "/admin"
		created, err := store.Upsert(db.Observation{
			TaskID: &task.ID, Kind: "endpoint", Canonical: blockedURL, Method: "GET",
			Attributes: map[string]any{"url": blockedURL}, Sources: []map[string]any{{"source": "seed"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		outcome, err := PromoteObservations(context.Background(), store, &task.ID,
			ingest.Request{Store: d.Assets(), TaskID: task.ID, Worker: "agent"}, []int64{created.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(outcome.Results) != 0 || len(outcome.Unpromoted) != 1 ||
			outcome.Unpromoted[0].Reason != ReasonAssetGate || outcome.Unpromoted[0].ID != created.ID {
			t.Fatalf("outcome=%+v unpromoted=%+v", outcome.Results, outcome.Unpromoted)
		}
		if !strings.Contains(outcome.Unpromoted[0].Detail, "insertion is forbidden") {
			t.Fatalf("gate detail=%q", outcome.Unpromoted[0].Detail)
		}
		if count := endpointAssetCount(t, d, blockedURL); count != 0 {
			t.Fatalf("gate-rejected observation created %d assets", count)
		}
		obs := promotionObservation(t, store, &task.ID, blockedURL)
		if obs.Method != "GET" || obs.PromotedAssetID != nil {
			t.Fatalf("rejected observation=%+v, want method GET and no link", obs)
		}
	})

	t.Run("duplicate promotion is idempotent", func(t *testing.T) {
		task, ownerNode := newTask(nil)
		goodURL := fmt.Sprintf("https://api.promote-obs-dup-%d.example/v1/status", stamp)
		created, err := store.Upsert(db.Observation{
			TaskID: &task.ID, Kind: "endpoint", Canonical: goodURL, Method: "GET",
			Attributes: map[string]any{"url": goodURL}, Sources: []map[string]any{{"source": "seed"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		exploration := d.Exploration(task.ExplorationID)
		req := ingest.Request{
			Store: d.Assets(), TaskID: task.ID, OwnerNode: ownerNode, Worker: "agent",
			Anchor: func(assetID int64) error { return exploration.Anchor(ownerNode, assetID) },
		}
		first, err := PromoteObservations(context.Background(), store, &task.ID, req, []int64{created.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(first.Results) != 1 || len(first.Unpromoted) != 0 || len(first.Warnings) != 0 {
			t.Fatalf("first results=%+v unpromoted=%+v warnings=%+v", first.Results, first.Unpromoted, first.Warnings)
		}
		second, err := PromoteObservations(context.Background(), store, &task.ID, req, []int64{created.ID})
		if err != nil {
			t.Fatal(err)
		}
		if len(second.Results) != 1 || second.Results[0].ID != first.Results[0].ID ||
			len(second.Unpromoted) != 0 || len(second.Warnings) != 0 {
			t.Fatalf("second=%+v unpromoted=%+v warnings=%+v, want the same asset %d",
				second.Results, second.Unpromoted, second.Warnings, first.Results[0].ID)
		}
		obs := promotionObservation(t, store, &task.ID, goodURL)
		if obs.PromotedAssetID == nil || *obs.PromotedAssetID != first.Results[0].ID || obs.SeenCount != 1 {
			t.Fatalf("observation=%+v, want a stable link to %d", obs, first.Results[0].ID)
		}
		var anchors int
		if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`,
			ownerNode, first.Results[0].ID).Scan(&anchors); err != nil {
			t.Fatal(err)
		}
		if anchors != 1 {
			t.Fatalf("exploration anchors=%d, want 1 after two promotions", anchors)
		}
	})

	t.Run("hard asset delete clears the link honestly", func(t *testing.T) {
		task, _ := newTask(nil)
		goodURL := fmt.Sprintf("https://api.promote-obs-del-%d.example/v1/status", stamp)
		created, err := store.Upsert(db.Observation{
			TaskID: &task.ID, Kind: "endpoint", Canonical: goodURL, Method: "GET",
			Attributes: map[string]any{"url": goodURL}, Sources: []map[string]any{{"source": "seed"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		outcome, err := PromoteObservations(context.Background(), store, &task.ID,
			ingest.Request{Store: d.Assets(), TaskID: task.ID, Worker: "agent"}, []int64{created.ID})
		if err != nil || len(outcome.Results) != 1 {
			t.Fatalf("outcome=%+v err=%v", outcome.Results, err)
		}
		linked := promotionObservation(t, store, &task.ID, goodURL)
		if linked.PromotedAssetID == nil {
			t.Fatal("the promotion did not link the observation")
		}
		if _, err := d.Assets().DeleteByIDs([]int64{*linked.PromotedAssetID}); err != nil {
			t.Fatal(err)
		}
		after := promotionObservation(t, store, &task.ID, goodURL)
		if after.PromotedAssetID != nil {
			t.Fatalf("observation=%+v, want the link cleared after a hard asset delete", after)
		}
	})
}
