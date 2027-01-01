package jsanalysis

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestInlineSourceMapPreservesPlusAndPercentEncodedBase64(t *testing.T) {
	t.Run("non-base64 keeps literal plus", func(t *testing.T) {
		payload := `{"version":3,"sources":["src/a.ts"],"sourcesContent":["const u='/x?token=abc+def';"],"mappings":"AAAA"}`
		body := "console.log(1);\n//# sourceMappingURL=data:application/json," + payload + "\n"
		result := analyzeBody(t, body)
		entry, ok := result.Analysis.Metadata["source_map"].(map[string]any)
		if !ok || entry["recovered"] != true {
			t.Fatalf("non-base64 inline map not recovered: %+v warnings=%v", entry, result.Warnings)
		}
		foundPlus := false
		for _, m := range UnpackModules([]byte(body), nil) {
			if strings.Contains(m.Code, "abc+def") {
				foundPlus = true
			}
			if strings.Contains(m.Code, "abc def") {
				t.Fatalf("literal plus was corrupted to space: %q", m.Code)
			}
		}
		if !foundPlus {
			t.Fatalf("recovered module missing literal plus")
		}
	})

	t.Run("percent-encoded unpadded base64", func(t *testing.T) {
		payload := `{"version":3,"sources":["src/b.ts"],"sourcesContent":["fetch('/api/from-encoded-map');"],"mappings":"AAAA"}`
		encoded := base64.StdEncoding.EncodeToString([]byte(payload))
		encoded = strings.TrimRight(encoded, "=")
		encoded = strings.ReplaceAll(encoded, "+", "%2B")
		encoded = strings.ReplaceAll(encoded, "/", "%2F")
		body := "console.log(1);\n//# sourceMappingURL=data:application/json;base64," + encoded + "\n"
		result := analyzeBody(t, body)
		entry, ok := result.Analysis.Metadata["source_map"].(map[string]any)
		if !ok || entry["recovered"] != true {
			t.Fatalf("percent-encoded/unpadded inline map not recovered: %+v warnings=%v", entry, result.Warnings)
		}
		found := false
		for _, c := range result.Candidates {
			if strings.Contains(c.URL, "/api/from-encoded-map") {
				found = true
			}
		}
		if !found {
			t.Fatalf("endpoint from encoded map missing: %+v", result.Candidates)
		}
	})

	t.Run("percent-encoded name helper", func(t *testing.T) {
		if got, err := url.PathUnescape("abc%2Bdef"); err != nil || got != "abc+def" {
			t.Fatalf("PathUnescape sanity check = %q err=%v", got, err)
		}
	})
}

func TestInlineSourceMapAboveOldTwoMiBLimitRecovers(t *testing.T) {
	big := strings.Repeat("a", 2<<20) + `fetch("/api/from-large-inline-map");`
	payload, err := json.Marshal(map[string]any{
		"version":        3,
		"sources":        []string{"src/large.ts"},
		"sourcesContent": []string{big},
		"mappings":       "AAAA",
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(payload)
	body := "console.log(1);\n//# sourceMappingURL=data:application/json;base64," + encoded + "\n"
	result := analyzeBody(t, body)
	entry, ok := result.Analysis.Metadata["source_map"].(map[string]any)
	if !ok || entry["recovered"] != true {
		t.Fatalf("large inline map not recovered: %+v warnings=%v", entry, result.Warnings)
	}
	if u, _ := entry["url"].(string); u != "inline-data-uri" {
		t.Fatalf("inline map metadata persisted full data URI: %q", u)
	}
	found := false
	for _, c := range result.Candidates {
		if strings.Contains(c.URL, "/api/from-large-inline-map") {
			found = true
		}
	}
	if !found {
		t.Fatalf("endpoint from large inline map missing")
	}
}

func TestJSObjectWithSourceMapStringsNotMisclassified(t *testing.T) {
	body := `{ let version = "version"; let sources = "sources"; let mappings = "mappings"; fetch("/api/real-object"); }`
	if looksLikeStandaloneSourceMap([]byte(body)) {
		t.Fatal("JS object literal with source-map-like strings misclassified as a source map")
	}
	result := analyzeBody(t, body)
	if result.Classification.Kind == BundleSourceMap {
		t.Fatalf("classification = sourcemap for JS object literal")
	}
}
