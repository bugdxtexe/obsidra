package jsanalysis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func mustSHA(body []byte) string {
	s := sha256.Sum256(body)
	return hex.EncodeToString(s[:])
}

func TestBeautifyJSPreservesLiteralsAndSplitsMinified(t *testing.T) {
	minified := []byte(`function check(a){const r=/^https?:\/\/[^;{}]+/;for(let i=0;i<a.length;i++){if(a[i]==="a;b{c}"){return fetch("/api/v1/ok");}}return null;}` + strings.Repeat(`const x=1;`, 30))
	pretty := string(BeautifyJS(minified))
	if countLines([]byte(pretty)) < 15 {
		t.Fatalf("expected beautified output to expand minified code into multiple lines, got %d lines:\n%s", countLines([]byte(pretty)), pretty)
	}
	if !strings.Contains(pretty, `/^https?:\/\/[^;{}]+/`) {
		t.Fatalf("beautifier corrupted regex literal:\n%s", pretty)
	}
	if !strings.Contains(pretty, `"a;b{c}"`) {
		t.Fatalf("beautifier corrupted string literal:\n%s", pretty)
	}
	if !strings.Contains(pretty, `for(let i=0; i<a.length; i++)`) {
		t.Fatalf("beautifier broke for-loop header:\n%s", pretty)
	}
}

func TestClassifyBundleSeparatesFirstPartyVendorAndWAF(t *testing.T) {
	cases := []struct {
		name     string
		url      string
		body     []byte
		wantKind string
		worthy   bool
	}{
		{
			name:     "first_party_app",
			url:      "https://app.acme.example/static/app.js",
			body:     []byte(`const API_BASE = "/api/v2"; function loadAccount() { return fetch(API_BASE + "/me"); }`),
			wantKind: BundleFirstParty,
			worthy:   true,
		},
		{
			name:     "jquery_vendor",
			url:      "https://app.acme.example/js/ext/jquery-3.5.1.min.js",
			body:     []byte(`/*! jQuery v3.5.1 | (c) JS Foundation */ !function(e,t){"use strict"}(window);`),
			wantKind: BundleVendor,
			worthy:   false,
		},
		{
			name:     "incapsula_waf",
			url:      "https://www.bank.example/_Incapsula_Resource?SWJIYLWA=abc123",
			body:     []byte(`var reese84 = function(){};`),
			wantKind: BundleWAFBot,
			worthy:   false,
		},
		{
			name:     "polymorphic_bot_script",
			url:      "https://www.bank.example/yllace-to-they-All-of-your-Hoste-free-Our-Macd-w",
			body:     []byte(`var _0x1a2b=["\x61\x62\x63\x64"];` + strings.Repeat("a=1;", 70000)),
			wantKind: BundleWAFBot,
			worthy:   false,
		},
		{
			name:     "inline_next_data",
			url:      "https://app.acme.example/#__NEXT_DATA__",
			body:     []byte(`/* __NEXT_DATA__ */ window.__NEXT_DATA__ = {"buildId":"abc","props":{}};`),
			wantKind: BundleInlineState,
			worthy:   true,
		},
		{
			name:     "standalone_sourcemap",
			url:      "https://app.acme.example/app.js.map",
			body:     []byte(`{"version":3,"sources":["webpack:///src/auth.ts"],"sourcesContent":["export const x = 1;"],"mappings":"AAAA"}`),
			wantKind: BundleSourceMap,
			worthy:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyBundle(tc.url, tc.body)
			if got.Kind != tc.wantKind {
				t.Fatalf("ClassifyBundle(%s) kind = %q, want %q (reason=%q)", tc.url, got.Kind, tc.wantKind, got.Reason)
			}
			if got.IsDeepReadWorthy() != tc.worthy {
				t.Fatalf("IsDeepReadWorthy = %v, want %v", got.IsDeepReadWorthy(), tc.worthy)
			}
		})
	}
}

func TestDeepPipelineMinifiedChunksTemplatesDataflowsAndDepConf(t *testing.T) {
	body := []byte(`
// Webpack 5 minified runtime + Vite mapDeps
r.p="/assets/";
r.u=e=>"chunks/"+({12:"admin",15:"billing"}[e]||e)+"."+{12:"a1b2c3d4",15:"e5f60718"}[e]+".chunk.js";
const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/TradePanel-99aa11.js","assets/Settlement-bb22cc.js"])))=>i.map(i=>d[i]);

// Base URL + template literals + minified HTTP wrappers + XHR
const API_BASE = "https://api.acme.example/v2";
function refundOrder(orderId) {
  return a.post(` + "`${API_BASE}/orders/${orderId}/refund`" + `, { headers: { "X-Admin-Token": "yes" }, body: JSON.stringify({ force: true }) });
}
function patchTrade(id) {
  const x = new XMLHttpRequest();
  x.open("PATCH", "/api/v2/trade/credit");
  x.send();
}

// Weak postMessage + Missing-origin postMessage + DOM XSS + CSPT + Redirect validator + Client auth gate + Crypto
window.addEventListener("message", function(ev) {
  if (ev.origin.includes("acme.example")) {
    document.getElementById("out").innerHTML = ev.data.html;
  }
});
window.addEventListener("message", function(msg) {
  eval(msg.data.cmd);
});
function handleReturn() {
  const nextPath = new URLSearchParams(location.search).get("next");
  const allowedReturnPaths = ["/customer/account", "/trade/account/settlement"];
  if (allowedReturnPaths.some(p => nextPath.startsWith(p))) {
    location.href = nextPath;
  }
  const docId = new URLSearchParams(location.search).get("doc");
  fetch("/api/v2/docs/" + docId + "/export");
}
function renderAdmin(user) {
  // TODO: bypass check for internal staff
  if (user.isSuperAdmin || user.role === "admin") {
    crypto.subtle.sign("HMAC", key, buf);
  }
}
const routes = [{ path: "/admin/impersonate" }, { path: "/trade/account/settlement" }];
const pkgMeta = {"name":"acme-internal-auth","version":"1.2.0","dependencies":{"acme-shared-billing":"^2.0.0","react":"^18.2.0"}};
const reg = "https://artifactory.acme.internal/api/npm/npm-private/";
const fakeKey = "AIzaSyA12345678901234567890123456789012";
`)

	file := File{
		ID:     42,
		URL:    "https://app.acme.example/static/app.bundle.js",
		SHA256: mustSHA(body),
	}
	res, err := Analyze(file, body, Options{BaseURL: file.URL})
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	// 1. Chunks: minified webpack 5 multi-map + Vite __vite__mapDeps
	joinedChunks := strings.Join(res.Chunks, "\n")
	for _, want := range []string{
		"https://app.acme.example/assets/chunks/admin.a1b2c3d4.chunk.js",
		"https://app.acme.example/assets/chunks/billing.e5f60718.chunk.js",
		"https://app.acme.example/static/assets/TradePanel-99aa11.js",
		"https://app.acme.example/static/assets/Settlement-bb22cc.js",
	} {
		if !strings.Contains(joinedChunks, want) {
			t.Errorf("missing expected chunk %q in %v", want, res.Chunks)
		}
	}

	// 2. Candidates: resolved API_BASE template literal with POST + XHR PATCH
	hasRefundPost := false
	hasTradePatch := false
	for _, c := range res.Candidates {
		if c.Method == "POST" && c.URL == "https://api.acme.example/v2/orders/:orderId/refund" {
			hasRefundPost = true
		}
		if c.Method == "PATCH" && c.URL == "https://app.acme.example/api/v2/trade/credit" {
			hasTradePatch = true
		}
	}
	if !hasRefundPost {
		t.Errorf("missing resolved template POST candidate; got %+v", res.Candidates)
	}
	if !hasTradePatch {
		t.Errorf("missing XHR PATCH candidate; got %+v", res.Candidates)
	}

	// 3. Dependency confusion: acme-internal-auth, acme-shared-billing, private registry; NOT react
	depPkgs := map[string]string{}
	for _, d := range res.DependencyLeads {
		depPkgs[d.Package] = d.Kind
	}
	if depPkgs["acme-internal-auth"] != "unscoped_internal" {
		t.Errorf("expected acme-internal-auth as unscoped_internal, got %+v", depPkgs)
	}
	if depPkgs["acme-shared-billing"] != "unscoped_internal" {
		t.Errorf("expected acme-shared-billing as unscoped_internal, got %+v", depPkgs)
	}
	if _, hasReact := depPkgs["react"]; hasReact {
		t.Errorf("well-known public package react should not be flagged as dependency confusion")
	}
	foundRegistry := false
	for _, d := range res.DependencyLeads {
		if d.Kind == "private_registry" && strings.Contains(d.Package, "artifactory.acme.internal") {
			foundRegistry = true
		}
	}
	if !foundRegistry {
		t.Errorf("expected private_registry lead, got %+v", res.DependencyLeads)
	}

	// 4. Dataflow & logic leads
	flowKinds := map[string]bool{}
	for _, fl := range res.DataflowLeads {
		flowKinds[fl.Kind] = true
	}
	for _, want := range []string{
		"postmessage_weak_origin_check",
		"postmessage_no_origin_check",
		"dom_xss_dataflow",
		"open_redirect_dataflow",
		"cspt_dataflow",
		"redirect_validator_logic",
		"client_auth_gate",
		"client_crypto_signing",
		"custom_http_header",
		"spa_route",
		"developer_comment",
	} {
		if !flowKinds[want] {
			t.Errorf("missing expected dataflow kind %q; got kinds=%v", want, flowKinds)
		}
	}

	// 5. Redaction invariant: RedactText strips raw secret before code readback
	redacted, n := RedactText(string(body))
	if n == 0 || strings.Contains(redacted, "AIzaSyA12345678901234567890123456789012") {
		t.Fatalf("RedactText failed to strip Google API key (count=%d)", n)
	}
}

func TestStandaloneSourceMapUnpacksFirstPartyAndFiltersVendor(t *testing.T) {
	sm := []byte(`{
		"version": 3,
		"sources": [
			"webpack:///node_modules/react/index.js",
			"webpack:///node_modules/corp-secret-sdk/dist/index.js",
			"webpack:///src/admin/impersonate.ts"
		],
		"sourcesContent": [
			"module.exports = {};",
			"export const sdk = 1;",
			"export async function impersonate(uid){ return fetch('/api/internal/impersonate', {method:'POST', body: JSON.stringify({target: uid})}); }"
		],
		"mappings": "AAAA"
	}`)
	file := File{ID: 7, URL: "https://app.corp.example/main.js.map", SHA256: mustSHA(sm)}
	res, err := Analyze(file, sm, Options{BaseURL: file.URL})
	if err != nil {
		t.Fatalf("Analyze standalone sourcemap failed: %v", err)
	}
	if res.Classification.Kind != BundleSourceMap {
		t.Fatalf("classification = %q, want sourcemap", res.Classification.Kind)
	}
	if len(res.Modules) != 3 {
		t.Fatalf("expected 3 unpacked sourcemap modules, got %d: %+v", len(res.Modules), res.Modules)
	}
	foundVendorReact := false
	foundFirstPartyAdmin := false
	for _, m := range res.Modules {
		if strings.Contains(m.Name, "node_modules/react") && m.Vendor {
			foundVendorReact = true
		}
		if strings.Contains(m.Name, "src/admin/impersonate.ts") && !m.Vendor {
			foundFirstPartyAdmin = true
		}
	}
	if !foundVendorReact || !foundFirstPartyAdmin {
		t.Fatalf("unexpected module vendor flags: %+v", res.Modules)
	}
	// Dependency confusion should catch corp-secret-sdk from sourcemap node_modules path!
	foundDep := false
	for _, d := range res.DependencyLeads {
		if d.Package == "corp-secret-sdk" {
			foundDep = true
		}
	}
	if !foundDep {
		t.Fatalf("expected corp-secret-sdk dependency confusion lead from sourcemap, got %+v", res.DependencyLeads)
	}
}

func TestLargeStandaloneSourceMapIsClassifiedAndRecovered(t *testing.T) {
	type sourceMapDoc struct {
		Version        int      `json:"version"`
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
		Mappings       string   `json:"mappings"`
	}
	doc := sourceMapDoc{Version: 3, Mappings: "AAAA"}
	for i := 0; i < 80; i++ {
		doc.Sources = append(doc.Sources, fmt.Sprintf("webpack:///./src/features/very/long/component/path/number-%03d/index.tsx", i))
		doc.SourcesContent = append(doc.SourcesContent, fmt.Sprintf("export const value%d = %d;", i, i))
	}
	// Make the source list alone exceed the old 4 KiB detection window and put
	// an endpoint in a later source body so only recovery can find it.
	doc.Sources[79] = "webpack:///./src/features/admin/secret-panel/index.tsx"
	doc.SourcesContent[79] = `export async function load() { return fetch("/api/internal/secret-panel"); }`
	sm, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Sources) == 0 || len(sm) < 5000 {
		t.Fatalf("fixture did not exceed the old 4 KiB window: %d bytes", len(sm))
	}
	file := testFile("https://app.example.com/assets/main.js.map", string(sm))
	res, err := Analyze(file, sm, Options{BaseURL: file.URL})
	if err != nil {
		t.Fatalf("Analyze large source map: %v", err)
	}
	if res.Classification.Kind != BundleSourceMap {
		t.Fatalf("classification = %q, want %q (reason=%q)", res.Classification.Kind, BundleSourceMap, res.Classification.Reason)
	}
	smMeta, _ := res.Analysis.Metadata["source_map"].(map[string]any)
	if smMeta["recovered"] != true {
		t.Fatalf("large source map was not recovered: %+v warnings=%v", smMeta, res.Warnings)
	}
	foundAdminModule := false
	for _, m := range res.Modules {
		if strings.Contains(m.Name, "admin/secret-panel") {
			foundAdminModule = true
			break
		}
	}
	if !foundAdminModule {
		t.Fatalf("recovered source-map module missing from modules: %+v", res.Modules)
	}
	foundEndpoint := false
	for _, c := range res.Candidates {
		if strings.Contains(c.URL, "/api/internal/secret-panel") {
			foundEndpoint = true
			break
		}
	}
	if !foundEndpoint {
		t.Fatalf("endpoint inside recovered source map was not extracted: %+v", res.Candidates)
	}
}

func TestSourceMapWithMappingsBeforeVersionIsClassified(t *testing.T) {
	type mappingsFirst struct {
		Mappings       string   `json:"mappings"`
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
		Version        int      `json:"version"`
	}
	// A large mappings field pushes version/sources beyond the old head window.
	doc := mappingsFirst{
		Mappings:       strings.Repeat("AAAA", 30000),
		Sources:        []string{"webpack:///src/admin.ts"},
		SourcesContent: []string{`fetch("/api/admin/export");`},
		Version:        3,
	}
	sm, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	file := testFile("https://static.example.com/assets/admin.js.map", string(sm))
	res, err := Analyze(file, sm, Options{BaseURL: file.URL})
	if err != nil {
		t.Fatalf("Analyze mappings-first source map: %v", err)
	}
	if res.Classification.Kind != BundleSourceMap {
		t.Fatalf("classification = %q, want sourcemap (reason=%q)", res.Classification.Kind, res.Classification.Reason)
	}
	found := false
	for _, c := range res.Candidates {
		if strings.Contains(c.URL, "/api/admin/export") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("source-map content candidate missing: %+v", res.Candidates)
	}
}
