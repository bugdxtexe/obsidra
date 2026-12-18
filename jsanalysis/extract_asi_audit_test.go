package jsanalysis

import (
	"testing"

	db "obsidra/db"
)

// AF-13 regression: a newline-separated (ASI) call must not inherit the next
// statement's options. `fetch("/api/a")\nfetch("/api/b", {method:"POST",...})`
// used to attribute POST and the second call's body params to /api/a as well.
func TestAnalyzeStopsCallEvidenceAtASIStatementBoundary(t *testing.T) {
	body := "fetch(\"/api/a\")\nfetch(\"/api/b\", {method: \"POST\", body: JSON.stringify({role: \"admin\", verbose: \"true\"})})\n"
	file := testFile("https://app.example.com/app.js", body)
	result := analyzeChecked(t, file, body, Options{BaseURL: "https://app.example.com/", AnalyzerVersion: "v1"})
	if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
		t.Fatalf("analysis failed: err=%q status=%q", lastError, result.Analysis.Status)
	}

	first := candidateByURL(t, result, "https://app.example.com/api/a")
	if first.Method != "" {
		t.Fatalf("ASI first call /api/a method=%q, want empty: the POST belonged to the next fetch statement", first.Method)
	}
	for _, p := range first.Params {
		if name, _ := p["name"].(string); name == "role" || name == "verbose" {
			t.Fatalf("ASI first call /api/a inherited next statement's body param %q: %+v", name, first.Params)
		}
	}

	second := candidateByURL(t, result, "https://app.example.com/api/b")
	if second.Method != "POST" {
		t.Fatalf("second ASI call /api/b method=%q, want POST", second.Method)
	}
	if got := paramByName(t, second.Params, "role"); got["value"] != "admin" {
		t.Fatalf("/api/b role param=%+v, want admin", got)
	}
}

// The boundary fix must not break a legitimate multi-line call: options on a
// following line inside the same call expression still belong to that call.
func TestAnalyzePreservesMultilineCallOptions(t *testing.T) {
	body := "fetch(\n  \"/api/multi\",\n  { method: \"POST\", body: JSON.stringify({ role: \"admin\", flag: true }) }\n)\n"
	file := testFile("https://app.example.com/app.js", body)
	result := analyzeChecked(t, file, body, Options{BaseURL: "https://app.example.com/", AnalyzerVersion: "v1"})
	if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
		t.Fatalf("analysis failed: err=%q status=%q", lastError, result.Analysis.Status)
	}
	multi := candidateByURL(t, result, "https://app.example.com/api/multi")
	if multi.Method != "POST" {
		t.Fatalf("multi-line fetch method=%q, want POST", multi.Method)
	}
	if got := paramByName(t, multi.Params, "role"); got["value"] != "admin" {
		t.Fatalf("multi-line fetch role param=%+v, want admin", got)
	}
	if got := paramByName(t, multi.Params, "flag"); got["value"] != "true" {
		t.Fatalf("multi-line fetch flag param=%+v, want true", got)
	}
}

// A following statement that happens to carry an object with a method option
// must not leak across a newline even when the first call has arguments or a
// trailing member access.
func TestAnalyzeDoesNotBleedEvidenceAcrossSemicolonlessStatements(t *testing.T) {
	body := "fetch(\"/api/one\", {})\naxios({ method: \"DELETE\", url: \"/api/two\" })\nfetch(\"/api/three\", { method: \"PATCH\" })\n"
	file := testFile("https://app.example.com/app.js", body)
	result := analyzeChecked(t, file, body, Options{BaseURL: "https://app.example.com/", AnalyzerVersion: "v1"})
	if lastError != "" || result.Analysis.Status != db.JSStatusAnalyzed {
		t.Fatalf("analysis failed: err=%q status=%q", lastError, result.Analysis.Status)
	}
	one := candidateByURL(t, result, "https://app.example.com/api/one")
	if one.Method != "" {
		t.Fatalf("newline-separated /api/one method=%q, want empty", one.Method)
	}
	two := candidateByURL(t, result, "https://app.example.com/api/two")
	if two.Method != "DELETE" {
		t.Fatalf("object-style axios /api/two method=%q, want DELETE", two.Method)
	}
	three := candidateByURL(t, result, "https://app.example.com/api/three")
	if three.Method != "PATCH" {
		t.Fatalf("/api/three method=%q, want PATCH", three.Method)
	}
}
