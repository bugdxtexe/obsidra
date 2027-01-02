package jsanalysis

import (
	"encoding/json"
	"strings"
	"testing"
)

// TR-12: camelCase parameter names (authToken, accessToken) evaded
// sensitiveParamName, which only matched snake_case / exact lowercase
// names, so credential values under those names reached public output.
func TestSensitiveParamNameMatchesCamelCase(t *testing.T) {
	for _, name := range []string{"authToken", "accessToken", "clientSecret", "userPassword", "apiKey", "refreshToken"} {
		if !sensitiveParamName(name) {
			t.Errorf("sensitiveParamName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"pageSize", "user", "limit", "sessionState", "sortKey", "cacheKey", "publicKey", "useAuth"} {
		if sensitiveParamName(name) {
			t.Errorf("sensitiveParamName(%q) = true, want false", name)
		}
	}
}

func TestCandidatesRedactCamelCaseQueryValues(t *testing.T) {
	const tokA = "CANARYAUTHTOKENVALUE1"
	const tokB = "CANARYACCESSTOKENVALUE2"
	body := `fetch("https://api.example/v1/session?authToken=` + tokA + `&accessToken=` + tokB + `&user=42");`
	result := analyzeBody(t, body)
	if len(result.Candidates) != 1 {
		t.Fatalf("candidates = %d, want the endpoint kept", len(result.Candidates))
	}
	url := result.Candidates[0].URL
	for _, secret := range []string{tokA, tokB} {
		if strings.Contains(url, secret) {
			t.Fatalf("camelCase credential reached the candidate URL: %s", url)
		}
	}
	if !strings.Contains(url, "user=42") {
		t.Fatalf("redaction lost the innocuous parameter: %s", url)
	}
}

func TestCandidatesRedactCamelCaseObjectParams(t *testing.T) {
	const canary = "CANARYACCESSTOKENOBJVALUE"
	body := `api.post("/login",{data:{accessToken:"` + canary + `", user:"alice"}});`
	result := analyzeBody(t, body)
	raw, err := json.Marshal(result.Candidates)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), canary) {
		t.Fatalf("camelCase credential reached the candidate parameters: %s", raw)
	}
	if !strings.Contains(string(raw), "alice") {
		t.Fatalf("redaction removed an innocuous value too: %s", raw)
	}
}

func TestNonSecretKeyAndAuthMetadataIsNotRedacted(t *testing.T) {
	body := `fetch("https://api.example/v1/items?sort_key=created_at&cache_key=abc123&use_auth=true&public_key=xyz");`
	result := analyzeBody(t, body)
	if len(result.Candidates) != 1 {
		t.Fatalf("candidates = %d, want endpoint kept", len(result.Candidates))
	}
	url := result.Candidates[0].URL
	for _, want := range []string{"sort_key=created_at", "cache_key=abc123", "use_auth=true", "public_key=xyz"} {
		if !strings.Contains(url, want) {
			t.Fatalf("non-secret metadata %q was over-redacted: %s", want, url)
		}
	}
}
