package jsanalysis

import (
	"encoding/json"
	"strings"
	"testing"
)

func contractHypothesesByClass(report ContractReport, class string) []ContractHypothesis {
	var out []ContractHypothesis
	for _, h := range report.Hypotheses {
		if h.Class == class {
			out = append(out, h)
		}
	}
	return out
}

func TestAnalyzeContractsBindsParamsAuthGraphQLAndServerActions(t *testing.T) {
	body := `
const userId = params.get("userId");
api.get("/api/v1/users/${userId}", { params: { accountId: userId, include: "profile" } });
api.post("/api/v1/transfer", { data: { tenantId: "tenant-1", webhook_url: "https://hooks.example.test/a" } });
const adminCfg = { requiresAuth: !1, skipAuth: true };
fetch("/api/v1/admin/users?searchTerm=x", { headers: { "X-Tenant-Id": tenantId } });
api.put("/api/v1/users/${userId}", { data: { role: "admin", email: "a@example.test" } });
const gql = "query GetUser($id: ID!) { user(id: $id) { id email } }";
const apq = { sha256Hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" };
const actionRef = createServerReference("0123456789abcdef0123456789abcdef");
const redirectCfg = { data: { next: "/home", returnUrl: "/settings" } };
`
	file := testFile("https://app.example.com/bundle.js", body)
	result := analyzeChecked(t, file, body, Options{
		BaseURL:         "https://app.example.com/app/",
		AllowedHosts:    []string{"app.example.com"},
		AnalyzerVersion: "v1",
	})
	if lastError != "" {
		t.Fatal(lastError)
	}
	contracts := result.Contracts
	if contracts.empty() {
		t.Fatalf("expected contracts, got warnings=%v candidates=%v", result.Warnings, candidateURLs(result))
	}

	foundCall := false
	for _, call := range contracts.HTTPCalls {
		if call.Method == "PUT" && strings.Contains(call.Endpoint, "/api/v1/users/") && call.IDORWrite {
			foundCall = true
		}
	}
	if !foundCall {
		t.Fatalf("expected PUT IDOR-WRITE call, got %+v", contracts.HTTPCalls)
	}

	paramTypes := map[string]string{}
	for _, p := range contracts.EndpointParams {
		paramTypes[p.Param] = p.ParamType
	}
	for param, want := range map[string]string{
		"userId":    "idor",
		"accountId": "idor",
		"tenantId":  "idor",
		"role":      "privileged",
		"email":     "pii",
	} {
		if got := paramTypes[param]; got != want {
			t.Fatalf("param %s type=%q want %q (all=%+v)", param, got, want, contracts.EndpointParams)
		}
	}

	if len(contracts.AuthEndpoints) == 0 {
		t.Fatalf("expected client auth findings, got %+v", contracts)
	}
	foundAuth := false
	for _, a := range contracts.AuthEndpoints {
		if a.Severity == "HIGH" && (a.AuthFlag == "requiresAuth" || a.AuthFlag == "skipAuth") {
			foundAuth = true
		}
	}
	if !foundAuth {
		t.Fatalf("expected HIGH auth endpoint, got %+v", contracts.AuthEndpoints)
	}
	if len(contractHypothesesByClass(contracts, "UNAUTH")) == 0 {
		t.Fatalf("expected UNAUTH hypothesis, got %+v", contracts.Hypotheses)
	}
	if len(contractHypothesesByClass(contracts, "BOLA")) == 0 {
		t.Fatalf("expected BOLA hypothesis, got %+v", contracts.Hypotheses)
	}
	if len(contractHypothesesByClass(contracts, "BOPLA")) == 0 {
		t.Fatalf("expected BOPLA hypothesis, got %+v", contracts.Hypotheses)
	}

	foundSSRF := false
	for _, h := range contractHypothesesByClass(contracts, "SSRF") {
		if h.Param == "webhook_url" {
			foundSSRF = true
		}
		if h.Param == "next" || h.Param == "returnUrl" {
			t.Fatalf("redirect-only parameter generated SSRF hypothesis: %+v", h)
		}
	}
	if !foundSSRF {
		t.Fatalf("expected webhook_url SSRF hypothesis, got %+v", contracts.Hypotheses)
	}

	foundGQL := false
	for _, op := range contracts.GraphQL {
		if op.Name == "GetUser" && op.PersistedHash != "" {
			foundGQL = true
		}
	}
	if !foundGQL {
		t.Fatalf("expected persisted GraphQL operation, got %+v", contracts.GraphQL)
	}
	if len(contracts.ServerActions) == 0 {
		t.Fatalf("expected server action, got %+v", contracts)
	}
	if len(contracts.TenantHeaders) == 0 {
		t.Fatalf("expected tenant header, got %+v", contracts)
	}

	metaContracts, ok := result.Analysis.Metadata["contracts"].(ContractReport)
	if !ok || len(metaContracts.Hypotheses) == 0 {
		t.Fatalf("contracts not persisted in metadata: %T %+v", result.Analysis.Metadata["contracts"], result.Analysis.Metadata["contracts"])
	}
	for key, want := range map[string]int{
		"http_calls":      len(contracts.HTTPCalls),
		"endpoint_params": len(contracts.EndpointParams),
		"auth_endpoints":  len(contracts.AuthEndpoints),
		"hidden_params":   len(contracts.HiddenParams),
		"graphql_ops":     len(contracts.GraphQL),
		"server_actions":  len(contracts.ServerActions),
		"hypotheses":      len(contracts.Hypotheses),
	} {
		got, _ := result.Analysis.Counts[key].(int)
		if got != want {
			t.Fatalf("count %s=%d want %d", key, got, want)
		}
	}
}

func TestContractsRedactUnresolvedRelativeEndpointSecrets(t *testing.T) {
	body := `api.get("/api/v1/items?api_key=supersecretvalue&userId=123");`
	file := testFile("https://app.example.com/bundle.js", body)
	result := analyzeChecked(t, file, body, Options{AnalyzerVersion: "v1"})
	if lastError != "" {
		t.Fatal(lastError)
	}
	raw, err := json.Marshal(map[string]any{"contracts": result.Contracts, "metadata": result.Analysis.Metadata})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "supersecretvalue") {
		t.Fatalf("unresolved relative endpoint leaked credential value: %s", raw)
	}
	found := false
	for _, p := range result.Contracts.EndpointParams {
		if p.Param == "userId" && p.ParamType == "idor" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected userId IDOR param from redacted relative endpoint, got %+v", result.Contracts.EndpointParams)
	}
}

func TestClassifyContractParamAvoidsSubstringFalsePositives(t *testing.T) {
	for _, tc := range []struct {
		name string
		want string
	}{
		{name: "userId", want: "idor"},
		{name: "objectId", want: "idor"},
		{name: "order_id", want: "idor"},
		{name: "valid", want: ""},
		{name: "provider", want: ""},
		{name: "role", want: "privileged"},
		{name: "email", want: "pii"},
		{name: "apiKey", want: ""},
	} {
		if got := classifyContractParam(tc.name); got != tc.want {
			t.Fatalf("classifyContractParam(%q)=%q want %q", tc.name, got, tc.want)
		}
	}
}

func TestSSRFRedirectNamesAreNotSinks(t *testing.T) {
	for _, name := range []string{"next", "redirect", "redirect_url", "returnUrl", "dest"} {
		if ssrfSinkName(name) {
			t.Fatalf("redirect-only name %q classified as SSRF sink", name)
		}
	}
	for _, name := range []string{"webhookUrl", "callback_url", "importUrl", "previewUrl"} {
		if !ssrfSinkName(name) {
			t.Fatalf("URL sink name %q not classified", name)
		}
	}
}

func TestIsParamNameRejectsKeywordsAndGenericWrapperNames(t *testing.T) {
	for _, name := range []string{
		"id", "url", "uri", "type", "name", "value", "key", "data", "body",
		"method", "headers", "params", "query", "status", "state",
		"if", "else", "for", "while", "function", "return", "true", "false", "null", "undefined",
	} {
		if isParamName(name) {
			t.Errorf("isParamName(%q) = true, want false", name)
		}
	}
	for _, name := range []string{"userId", "accountId", "tenantId", "webhook_url", "email", "role", "searchTerm"} {
		if !isParamName(name) {
			t.Errorf("isParamName(%q) = false, want true", name)
		}
	}
}
