package jsroute

import (
	"strings"
	"testing"
)

// TR-10: a route literal with no evidenced call-site verb must report an
// empty method, never an invented GET. (The agent consumer that defaults ""
// to GET is the agent lane's fix to make; jsroute must stop fabricating.)
func TestExtractRouteSpecsUnknownMethodStaysEmpty(t *testing.T) {
	js := []byte(`var a="/api/users"; var b="/api/orders"; track("/api/page");`)
	specs := ExtractRouteSpecs(js, "app.example.com", "/app.js")
	if len(specs) == 0 {
		t.Fatal("expected routes extracted")
	}
	for _, s := range specs {
		if s.Method != "" {
			t.Fatalf("route %s method=%q, want empty (no verb evidenced)", s.Path, s.Method)
		}
	}
}

// TR-10: a verb evidenced for one statement must not be attributed across a
// statement boundary to a later bare literal.
func TestExtractRouteSpecsMethodStopsAtStatementBoundary(t *testing.T) {
	js := []byte(`axios.post("/api/a"); run("/api/b"); fetch("/api/c",{method:"DELETE"});`)
	specs := ExtractRouteSpecs(js, "app.example.com", "/app.js")
	byPath := map[string]string{}
	for _, s := range specs {
		byPath[s.Path] = s.Method
	}
	if byPath["/api/a"] != "POST" {
		t.Fatalf("/api/a method=%q, want POST", byPath["/api/a"])
	}
	if m, ok := byPath["/api/b"]; ok && m != "" {
		t.Fatalf("/api/b method=%q, want empty (POST belongs to the previous statement)", m)
	}
	if byPath["/api/c"] != "DELETE" {
		t.Fatalf("/api/c method=%q, want DELETE", byPath["/api/c"])
	}
}

// TR-23: an OpenAPI document must not override the fetched origin host with
// an unrelated host taken from the untrusted body.
func TestOpenAPIHostOverrideGatedToOrigin(t *testing.T) {
	body := []byte(`{"openapi":"3.0.0","servers":[{"url":"https://evil.example.net/v1"}],
"paths":{"/items":{"get":{"parameters":[]}}}}`)
	specs := ExtractOpenAPIRouteSpecs(body, "app.example.com")
	if len(specs) != 1 {
		t.Fatalf("specs=%d, want 1", len(specs))
	}
	if specs[0].Host != "app.example.com" {
		t.Fatalf("host=%q, want fetched origin app.example.com (foreign server host rejected)", specs[0].Host)
	}

	// Same-origin subdomain server host is accepted.
	body2 := []byte(`{"openapi":"3.0.0","servers":[{"url":"https://api.example.com/v2"}],
"paths":{"/items":{"get":{"parameters":[]}}}}`)
	specs2 := ExtractOpenAPIRouteSpecs(body2, "example.com")
	if len(specs2) != 1 || specs2[0].Host != "api.example.com" {
		t.Fatalf("subdomain server host must be accepted: %+v", specs2)
	}
}

// A public suffix such as co.uk is not a registrable parent. Comparing only
// the last two labels accepted evil.co.uk as a "sibling" of
// app.example.co.uk, letting an untrusted spec redirect the surface.
func TestOpenAPIHostSiblingUsesRegistrableDomain(t *testing.T) {
	if openAPIHostAllowed("evil.co.uk", "app.example.co.uk") {
		t.Fatal("evil.co.uk accepted as sibling of app.example.co.uk")
	}
	if !openAPIHostAllowed("api.example.co.uk", "app.example.co.uk") {
		t.Fatal("same registrable domain api.example.co.uk rejected")
	}
	if !openAPIHostAllowed("api.example.com", "app.example.com") {
		t.Fatal("same registrable domain api.example.com rejected")
	}
	if openAPIHostAllowed("evil.com", "app.example.com") {
		t.Fatal("unrelated evil.com accepted")
	}

	body := []byte(`{"openapi":"3.0.0","servers":[{"url":"https://evil.co.uk/v1"}],
"paths":{"/items":{"get":{"parameters":[]}}}}`)
	specs := ExtractOpenAPIRouteSpecs(body, "app.example.co.uk")
	if len(specs) != 1 {
		t.Fatalf("specs=%d, want 1", len(specs))
	}
	if specs[0].Host != "app.example.co.uk" {
		t.Fatalf("host=%q, want fetched origin app.example.co.uk (evil.co.uk rejected)", specs[0].Host)
	}
}

// TR-23: local $ref parameter/schema references resolve (bounded, one level
// plus cycle guard) instead of silently dropping the parameters.
func TestOpenAPIRefParametersResolve(t *testing.T) {
	body := []byte(`{
"openapi":"3.0.0",
"components":{
  "parameters":{"Limit":{"name":"limit","in":"query"}},
  "schemas":{"Item":{"type":"object","properties":{"name":{"type":"string"},"qty":{"type":"integer"}}}}
},
"paths":{"/items":{"post":{
  "parameters":[{"$ref":"#/components/parameters/Limit"}],
  "requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Item"}}}}
}}}}`)
	specs := ExtractOpenAPIRouteSpecs(body, "app.example.com")
	if len(specs) != 1 {
		t.Fatalf("specs=%d, want 1 (%+v)", len(specs), specs)
	}
	names := map[string]bool{}
	for _, p := range specs[0].Params {
		names[p["name"].(string)] = true
	}
	for _, want := range []string{"limit", "name", "qty"} {
		if !names[want] {
			t.Fatalf("param %q missing after $ref resolution: %+v", want, specs[0].Params)
		}
	}
}

// TR-23: an oversized source map must be rejected before unmarshaling.
func TestSourceMapRawSizeCapBeforeUnmarshal(t *testing.T) {
	big := strings.Repeat("x", (8<<20)+1)
	raw := []byte(`{"version":3,"sources":["a.js"],"sourcesContent":["` + big + `"]}`)
	if got := ExtractSourceMapContentRoutes(raw, "app.example.com", "/app.js.map"); got != nil {
		t.Fatalf("oversized source map yielded %d specs, want nil (rejected pre-unmarshal)", len(got))
	}
}
