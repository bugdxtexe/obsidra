package jsanalysis

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func jwtTokenForTest(payload map[string]any) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	body, _ := json.Marshal(payload)
	return header + "." + base64.RawURLEncoding.EncodeToString(body) + ".fakesignature123456"
}

func secretByKindAndRole(t *testing.T, result Result, role string) map[string]any {
	t.Helper()
	for _, finding := range result.SecretFindings {
		if finding["kind"] == "jwt" && finding["role"] == role {
			return finding
		}
	}
	t.Fatalf("jwt with role %q not found in %+v", role, result.SecretFindings)
	return nil
}

func TestJWTClaimsDistinguishServiceRoleFromPublicAnon(t *testing.T) {
	service := jwtTokenForTest(map[string]any{
		"iss": "supabase", "ref": "projref123", "role": "service_role", "exp": 4102444800,
	})
	anon := jwtTokenForTest(map[string]any{
		"iss": "supabase", "ref": "projref123", "role": "anon", "exp": 4102444800,
	})
	body := `const serviceKey = "` + service + `";
const anonKey = "` + anon + `";`
	result := analyzeBody(t, body)
	svc := secretByKindAndRole(t, result, "service_role")
	if svc["privileged"] != true || svc["risk"] != "high" || svc["provider"] != "supabase" {
		t.Fatalf("service_role classification = %+v", svc)
	}
	pub := secretByKindAndRole(t, result, "anon")
	if pub["privileged"] != false || pub["risk"] != "public" || pub["provider"] != "supabase" {
		t.Fatalf("anon classification = %+v", pub)
	}
	raw, _ := json.Marshal(result)
	for _, token := range []string{service, anon} {
		if strings.Contains(string(raw), token) {
			t.Fatal("JWT value leaked into analysis output")
		}
	}
	// An admin-scoped JWT must also be marked privileged.
	admin := jwtTokenForTest(map[string]any{"role": "admin", "scope": "read write admin", "exp": 4102444800})
	adminResult := analyzeBody(t, `const key = "`+admin+`";`)
	found := secretByKindAndRole(t, adminResult, "admin")
	if found["privileged"] != true || found["risk"] != "high" {
		t.Fatalf("admin JWT classification = %+v", found)
	}
}

func TestURLQuerySecretsBecomeFindingsAndRedactReadback(t *testing.T) {
	const canary = "query-secret-canary-12345"
	body := `fetch("/api/v1/export?api_key=` + canary + `&page=2");`
	result := analyzeBody(t, body)
	var found map[string]any
	for _, finding := range result.SecretFindings {
		if finding["kind"] == "url_query_secret" && finding["param"] == "api_key" {
			found = finding
			break
		}
	}
	if found == nil {
		t.Fatalf("url_query_secret finding missing: %+v", result.SecretFindings)
	}
	if _, leaked := found["value"]; leaked {
		t.Fatal("query secret finding exposed raw value")
	}
	redacted, count := RedactText(body)
	if count == 0 || strings.Contains(redacted, canary) || !strings.Contains(redacted, "api_key=[redacted]") {
		t.Fatalf("RedactText did not redact query secret: count=%d text=%s", count, redacted)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), canary) {
		t.Fatalf("raw query secret leaked into result: %s", raw)
	}
}

func TestExpandedCloudAndOAuthTokenPatterns(t *testing.T) {
	tokens := map[string]string{
		"huggingface_token":          "hf_" + strings.Repeat("a", 30),
		"groq_api_key":               "gsk_" + strings.Repeat("b", 30),
		"openrouter_api_key":         "sk-or-v1-" + strings.Repeat("c", 30),
		"google_oauth_access_token":  "ya29." + strings.Repeat("d", 30),
		"azure_storage_account_key":  "AccountKey=" + strings.Repeat("A", 44) + "==",
		"google_oauth_refresh_token": "1//0" + strings.Repeat("e", 30),
	}
	var body strings.Builder
	for kind, token := range tokens {
		body.WriteString("const " + kind + " = \"" + token + "\";\n")
	}
	result := analyzeBody(t, body.String())
	kinds := map[string]bool{}
	for _, finding := range result.SecretFindings {
		if k, _ := finding["kind"].(string); k != "" {
			kinds[k] = true
		}
	}
	for kind, token := range tokens {
		if !kinds[kind] {
			t.Errorf("missing secret kind %q in %+v", kind, result.SecretFindings)
		}
		if redacted, _ := RedactText(token); strings.Contains(redacted, token) {
			t.Errorf("RedactText did not redact %s", kind)
		}
	}
}

func TestHardcodedSigningSecretsAreDetectedAndRedacted(t *testing.T) {
	const jwtSecret = "super-secret-jwt-signing-key"
	const hmacSecret = "hmac-signing-secret-key"
	body := `jwt.sign({sub:"user-1"}, "` + jwtSecret + `", {algorithm:"HS256"});
const h = crypto.createHmac("sha256", "` + hmacSecret + `");`
	result := analyzeBody(t, body)
	kinds := map[string]bool{}
	for _, finding := range result.SecretFindings {
		if k, _ := finding["kind"].(string); k != "" {
			kinds[k] = true
		}
	}
	for _, kind := range []string{"jwt_signing_secret", "hmac_signing_secret"} {
		if !kinds[kind] {
			t.Errorf("missing %s in %+v", kind, result.SecretFindings)
		}
	}
	redacted, count := RedactText(body)
	if count == 0 || strings.Contains(redacted, jwtSecret) || strings.Contains(redacted, hmacSecret) {
		t.Fatalf("signing secrets not redacted: count=%d text=%s", count, redacted)
	}
}

// Readback redaction must cover compound/cloud credential query names and
// values containing $, { or } — not only the short list of exact names.
func TestReadbackRedactsCompoundQueryAndCloudCredentialParams(t *testing.T) {
	cases := []struct {
		param   string
		canary  string
		encoded string
	}{
		{"session_id", "SESSIONCANARY12345", "session_id=SESSIONCANARY12345"},
		{"csrf_token", "CSRFCANARY12345", "csrf_token=CSRFCANARY12345"},
		{"oauth_token", "OAUTHCANARY12345", "oauth_token=OAUTHCANARY12345"},
		{"access_key", "ACCESSKEYCANARY12345", "access_key=ACCESSKEYCANARY12345"},
		{"private_key", "PRIVATEKEYCANARY12345", "private_key=PRIVATEKEYCANARY12345"},
		{"x-api-key", "APIKEYCANARY12345", "x-api-key=APIKEYCANARY12345"},
		{"X-Amz-Signature", "AMZSIGCANARY12345", "X-Amz-Signature=AMZSIGCANARY12345"},
		{"token", "dollar$brace{value}123", "token=dollar$brace{value}123"},
	}
	for _, tc := range cases {
		t.Run(tc.param, func(t *testing.T) {
			raw := "https://api.example/v1/export?" + tc.encoded
			redacted, count := RedactText(raw)
			if count == 0 || strings.Contains(redacted, tc.canary) {
				t.Fatalf("RedactText leaked %s: count=%d text=%s", tc.param, count, redacted)
			}
			if !strings.Contains(redacted, tc.param+"=[redacted]") {
				t.Fatalf("RedactText lost parameter shape for %s: %s", tc.param, redacted)
			}
		})
	}
}

func TestReadbackRedactsAWSSecretAccessKey(t *testing.T) {
	const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	body := `aws_secret_access_key = "` + secret + `";`
	redacted, count := RedactText(body)
	if count == 0 || strings.Contains(redacted, secret) {
		t.Fatalf("RedactText leaked AWS secret access key: count=%d text=%s", count, redacted)
	}
}

func TestScannerReportsCompoundQuerySecretParams(t *testing.T) {
	body := `fetch("/api/v1/export?csrf_token=CSRFCANARY12345&session_id=SESSIONCANARY12345&X-Amz-Signature=AMZSIGCANARY12345");`
	result := analyzeBody(t, body)
	params := map[string]bool{}
	for _, finding := range result.SecretFindings {
		if finding["kind"] == "url_query_secret" {
			if p, _ := finding["param"].(string); p != "" {
				params[p] = true
			}
		}
	}
	for _, want := range []string{"csrf_token", "session_id", "x-amz-signature"} {
		if !params[want] {
			t.Errorf("scanner missed url_query_secret param %q: %+v", want, result.SecretFindings)
		}
	}
}

func TestReadbackRedactsSemicolonMalformedAndEncodedQuerySecrets(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		canry string
	}{
		{"semicolon", "https://api.example/v1/x?a=1;token=SEMICOLONCANARY123", "SEMICOLONCANARY123"},
		{"malformed percent value", "https://api.example/v1/x?token=%ZZMALFORMEDCANARY123", "%ZZMALFORMEDCANARY123"},
		{"percent encoded name", "https://api.example/v1/x?%74oken=PERCENTCANARY123", "PERCENTCANARY123"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if redacted, _ := RedactText(tc.raw); strings.Contains(redacted, tc.canry) {
				t.Fatalf("RedactText leaked %s: %s", tc.canry, redacted)
			}
			if redacted, _ := redactCandidateURL(tc.raw); strings.Contains(redacted, tc.canry) {
				t.Fatalf("redactCandidateURL leaked %s: %s", tc.canry, redacted)
			}
		})
	}
}

func TestScannerReportsCompoundAssignedSecretNames(t *testing.T) {
	body := `const cfg = {
  secretAccessKey: "secretaccesscanary1234",
  csrfToken: "csrfcanary12345678",
  oauthToken: "oauthcanary12345678",
  xApiKey: "xapicanary12345678",
  sessionId: "sessioncanary12345678",
  aws_secret_key: "awssecretcanary12345678"
};`
	result := analyzeBody(t, body)
	n := 0
	for _, finding := range result.SecretFindings {
		if finding["kind"] == "assigned_secret" {
			n++
		}
	}
	if n < 6 {
		t.Fatalf("assigned_secret findings = %d, want >= 6 for compound names: %+v", n, result.SecretFindings)
	}
	redacted, _ := RedactText(body)
	for _, canary := range []string{
		"secretaccesscanary1234", "csrfcanary12345678", "oauthcanary12345678",
		"xapicanary12345678", "sessioncanary12345678", "awssecretcanary12345678",
	} {
		if strings.Contains(redacted, canary) {
			t.Errorf("RedactText leaked compound assigned secret %s", canary)
		}
	}
}
