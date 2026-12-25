package jsanalysis

import (
	"encoding/json"
	"strings"
	"testing"
)

// Sink labels are public output. A captured WebSocket URL (or cloud storage
// URL) can carry a credential in its query string; the label must be redacted
// before it is emitted, while the finding itself stays useful.
func TestScanSinkLabelsRedactURLSecrets(t *testing.T) {
	body := `const ws = new WebSocket("wss://host.example/sock?token=SINKLEAKSECRET");` +
		`const bucket = "https://bucket.s3.amazonaws.com/objects?X-Amz-Signature=SIGLEAKSECRET";`
	result := analyzeBody(t, body)
	raw, err := json.Marshal(map[string]any{"sinks": result.Sinks, "warnings": result.Warnings})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SINKLEAKSECRET", "SIGLEAKSECRET"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("sink label leaked %s: %s", secret, raw)
		}
	}
	seen := map[string]bool{}
	for _, sink := range result.Sinks {
		kind, _ := sink["kind"].(string)
		label, _ := sink["label"].(string)
		switch kind {
		case "websocket-endpoint":
			seen[kind] = true
			if !strings.Contains(label, "host.example") || !strings.Contains(label, "token=") {
				t.Fatalf("websocket label lost its endpoint shape: %q", label)
			}
		case "cloud-storage":
			seen[kind] = true
			if !strings.Contains(label, "bucket.s3.amazonaws.com") {
				t.Fatalf("cloud-storage label lost its host: %q", label)
			}
		}
	}
	for _, kind := range []string{"websocket-endpoint", "cloud-storage"} {
		if !seen[kind] {
			t.Fatalf("missing sink %q in %+v", kind, result.Sinks)
		}
	}
}

func TestRedactCandidateURLUserinfoAndFragment(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		secrets  []string
		keep     []string
		redacted bool
	}{
		{
			name:     "userinfo only",
			raw:      "https://alice:SECRETPASS@api.example/v1/items?page=2",
			secrets:  []string{"SECRETPASS", "alice"},
			keep:     []string{"api.example", "/v1/items", "page=2"},
			redacted: true,
		},
		{
			name:     "fragment only",
			raw:      "https://api.example/v1/items#access_token=FRAGSECRET",
			secrets:  []string{"FRAGSECRET"},
			keep:     []string{"api.example", "/v1/items"},
			redacted: true,
		},
		{
			name:     "raw fragment secret",
			raw:      "wss://host.example/sock#SINKFRAGSECRET",
			secrets:  []string{"SINKFRAGSECRET"},
			keep:     []string{"host.example", "/sock"},
			redacted: true,
		},
		{
			name:     "query and fragment",
			raw:      "https://api.example/v1/items?x=1&token=QSECRET#id_token=FSECRET",
			secrets:  []string{"QSECRET", "FSECRET"},
			keep:     []string{"api.example", "/v1/items", "x=1"},
			redacted: true,
		},
		{
			name:     "ordinary URL unchanged",
			raw:      "https://api.example/v1/items?page=2&limit=50",
			keep:     []string{"https://api.example/v1/items?page=2&limit=50"},
			redacted: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, count := redactCandidateURL(tc.raw)
			for _, secret := range tc.secrets {
				if strings.Contains(got, secret) {
					t.Fatalf("redactCandidateURL(%q) leaked %q: %q", tc.raw, secret, got)
				}
			}
			for _, want := range tc.keep {
				if !strings.Contains(got, want) {
					t.Fatalf("redactCandidateURL(%q) lost %q: %q", tc.raw, want, got)
				}
			}
			if tc.redacted && count == 0 {
				t.Fatalf("redactCandidateURL(%q) reported 0 redactions", tc.raw)
			}
			if !tc.redacted && (got != tc.raw || count != 0) {
				t.Fatalf("ordinary URL changed: got %q count %d", got, count)
			}
		})
	}
}

func TestCandidatesRedactUserinfoAndFragmentSecrets(t *testing.T) {
	body := `fetch("https://alice:URLPASS@api.example/v1/me");` +
		`fetch("https://api.example/v1/me#access_token=URLFRAG");`
	result := analyzeBody(t, body)
	raw, err := json.Marshal(result.Candidates)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"URLPASS", "URLFRAG"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("candidate output leaked %s: %s", secret, raw)
		}
	}
	if len(result.Candidates) != 2 {
		t.Fatalf("candidates = %d, want 2: %+v", len(result.Candidates), result.Candidates)
	}
}

// Quoted URLs inside line or block comments are documentation, not endpoint
// references. The comment branches must win over the regex-literal branch.
func TestQuotedURLsInsideCommentsAreNotCandidates(t *testing.T) {
	body := "const a = 1; // \"https://comment.example/leak\"\n" +
		"/* \"https://block.example/leak\" */\n" +
		"const b = \"https://real.example/api\";\n" +
		"const c = 2; // trailing \"https://comment2.example/leak\"\n"
	result := analyzeBody(t, body)
	urls := candidateURLs(result)
	for _, url := range urls {
		for _, commentHost := range []string{"comment.example", "block.example", "comment2.example"} {
			if strings.Contains(url, commentHost) {
				t.Fatalf("comment URL %q extracted as candidate (all=%v)", url, urls)
			}
		}
	}
	found := false
	for _, url := range urls {
		if strings.Contains(url, "real.example/api") {
			found = true
		}
	}
	if !found {
		t.Fatalf("real endpoint after comments was lost: candidates=%v warnings=%v", urls, result.Warnings)
	}
}
