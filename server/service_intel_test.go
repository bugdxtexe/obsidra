package server

// Tests for the service_intel host tool. Every provider is driven through the
// real tool handler against an httptest server: the base URLs and the settings
// reader are the only seams, so the tests exercise the shipped request building,
// status mapping, key rotation and output compaction without a database or a
// single network call. No test key is a real credential.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"net"
	actool "obsidra-sdk/tool"
)

// Fake provider keys. They exist only to prove a key is never echoed back.
const (
	serviceIntelTestShodanKey        = "shodan" + "-test-key-0001"
	serviceIntelTestShodanKeyTwo     = "shodan" + "-test-key-0002"
	serviceIntelTestVirusTotalKey    = "virustotal" + "-test-key-0001"
	serviceIntelTestSecurityTrailKey = "securitytrails" + "-test-key-0001"
	serviceIntelTestURLScanKey       = "urlscan" + "-test-key-0001"
	serviceIntelTestLeakIXKey        = "leakix" + "-test-key-0001"
	serviceIntelTestNetlasKey        = "netlas" + "-test-key-0001"
	serviceIntelTestFOFAKey          = "fofa" + "-test-key-0001"
)

// serviceIntelTestOutput mirrors the tool's public contract from the caller's
// side, independently of the implementation's own type.
type serviceIntelTestOutput struct {
	Provider string           `json:"provider"`
	Action   string           `json:"action"`
	Target   string           `json:"target"`
	Count    int              `json:"count"`
	Sample   []map[string]any `json:"sample"`
	Notes    []string         `json:"notes"`
}

// serviceIntelTestProvider points one provider at an httptest handler and
// installs the given settings for the duration of the test (or subtest).
func serviceIntelTestProvider(t *testing.T, provider string, settings map[string]string, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	if restore := setServiceIntelBase(provider, server.URL); restore != nil {
		t.Cleanup(restore)
	}
	values := make(map[string]string, len(settings))
	for key, value := range settings {
		values[key] = value
	}
	t.Cleanup(setServiceIntelSettingReader(func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}))
}

// serviceIntelCall runs the tool through the same handler the agent would call.
func serviceIntelCall(t *testing.T, input string) (string, bool) {
	t.Helper()
	s := &Server{}
	var tool actool.CoreTool
	for _, candidate := range s.serviceIntelTools() {
		if candidate.Name() == serviceIntelToolName {
			tool = candidate
			break
		}
	}
	if tool == nil {
		t.Fatalf("serviceIntelTools did not register %s", serviceIntelToolName)
	}
	result, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("service_intel call returned a transport error: %v", err)
	}
	return result.Flatten(), result.IsError
}

func serviceIntelDecode(t *testing.T, body string) serviceIntelTestOutput {
	t.Helper()
	var out serviceIntelTestOutput
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("service_intel result is not the documented JSON: %v (%s)", err, body)
	}
	return out
}

// serviceIntelRequireNoKeys fails when any configured key appears in a result or
// error string.
func serviceIntelRequireNoKeys(t *testing.T, body string, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if strings.Contains(body, key) {
			t.Fatalf("service_intel output contains a configured API key")
		}
	}
}

func serviceIntelHasNote(out serviceIntelTestOutput, note string) bool {
	for _, candidate := range out.Notes {
		if candidate == note {
			return true
		}
	}
	return false
}

// TestServiceIntelShodanIPCompaction covers the IP branch: the documented host
// endpoint is used and the sample carries host/port/transport/product/category
// only, bounded by the requested limit.
func TestServiceIntelShodanIPCompaction(t *testing.T) {
	const target = "203.0.113.10"
	serviceIntelTestProvider(t, "shodan", map[string]string{settingShodanAPIKeys: serviceIntelTestShodanKey},
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/shodan/host/"+target {
				t.Errorf("shodan host path = %q", r.URL.Path)
			}
			if got := r.URL.Query().Get("key"); got != serviceIntelTestShodanKey {
				t.Errorf("shodan key was not sent as the documented query parameter")
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"ip_str": "203.0.113.10",
				"port": 443,
				"org": "Example Org",
				"os": "Linux",
				"hostnames": ["a.example.test", "b.example.test"],
				"ports": [443, 8443],
				"vulns": {"CVE-2024-0001": {}},
				"data": [
					{"port": 443, "transport": "tcp", "product": "nginx", "banner": "RAW BANNER MUST NOT LEAK", "_shodan": {"module": "https"}},
					{"port": 8443, "transport": "tcp", "product": "httpd", "_shodan": {"module": "http"}},
					{"port": 9000, "transport": "tcp", "product": "OVER-LIMIT RECORD MUST NOT LEAK", "_shodan": {"module": "http"}}
				]
			}`)
		})
	body, isError := serviceIntelCall(t, `{"provider":"shodan","target":"`+target+`","limit":2}`)
	if isError {
		t.Fatalf("service_intel rejected a valid shodan host: %s", body)
	}
	out := serviceIntelDecode(t, body)
	if out.Provider != "shodan" || out.Action != "host" || out.Target != target {
		t.Fatalf("unexpected envelope: %+v", out)
	}
	if out.Count != 2 || len(out.Sample) != 2 {
		t.Fatalf("sample must be compacted to the limit: count=%d sample=%d", out.Count, len(out.Sample))
	}
	first := out.Sample[0]
	if first["host"] != target {
		t.Fatalf("first record host = %v", first["host"])
	}
	if first["port"] != float64(443) {
		t.Fatalf("first record port = %v", first["port"])
	}
	if first["category"] != "https" || first["transport"] != "tcp" || first["product"] != "nginx" {
		t.Fatalf("first record is not the compact banner summary: %v", first)
	}
	if _, ok := first["banner"]; ok {
		t.Fatalf("the sample must not carry raw banner content")
	}
	for _, canary := range []string{"RAW BANNER MUST NOT LEAK", "OVER-LIMIT RECORD MUST NOT LEAK"} {
		if strings.Contains(body, canary) {
			t.Fatalf("raw upstream content leaked into the result")
		}
	}
	if !serviceIntelHasNote(out, "organization: Example Org") {
		t.Fatalf("organization note missing: %v", out.Notes)
	}
	serviceIntelRequireNoKeys(t, body, serviceIntelTestShodanKey)
}

// TestServiceIntelMissingKey covers the unconfigured-setting error, which must
// name the setting and must never reach the provider.
func TestServiceIntelMissingKey(t *testing.T) {
	requests := 0
	serviceIntelTestProvider(t, "shodan", nil, func(http.ResponseWriter, *http.Request) { requests++ })
	body, isError := serviceIntelCall(t, `{"provider":"shodan","target":"203.0.113.10"}`)
	if !isError {
		t.Fatalf("service_intel succeeded without a shodan key: %s", body)
	}
	want := "service_intel: shodan key is not configured; set shodan_api_keys in the instance settings"
	if !strings.Contains(body, want) {
		t.Fatalf("missing-key error = %q, want %q", body, want)
	}
	if requests != 0 {
		t.Fatalf("a missing key must not reach the provider")
	}

	// A virustotal call reports the virustotal setting name.
	body, isError = serviceIntelCall(t, `{"provider":"virustotal","target":"203.0.113.10"}`)
	if !isError || !strings.Contains(body, "service_intel: virustotal key is not configured; set virustotal_api_keys in the instance settings") {
		t.Fatalf("virustotal missing-key error = %q", body)
	}

	// A configured-but-empty value is the same failure.
	serviceIntelTestProvider(t, "shodan", map[string]string{settingShodanAPIKeys: " , "}, func(http.ResponseWriter, *http.Request) {
		requests++
	})
	body, isError = serviceIntelCall(t, `{"provider":"shodan","target":"203.0.113.10"}`)
	if !isError || !strings.Contains(body, "set shodan_api_keys") {
		t.Fatalf("empty-key error = %q", body)
	}
}

// TestServiceIntelRejectedKey covers the upstream status vocabulary: 401/403 is
// a rejected key and any other non-200 is reported with its code.
func TestServiceIntelRejectedKey(t *testing.T) {
	t.Run("401 rejected", func(t *testing.T) {
		serviceIntelTestProvider(t, "shodan", map[string]string{settingShodanAPIKeys: serviceIntelTestShodanKey},
			func(w http.ResponseWriter, r *http.Request) {
				// The upstream body echoes the key: it must never reach the agent.
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid key `+serviceIntelTestShodanKey+`"}`)
			})
		body, isError := serviceIntelCall(t, `{"provider":"shodan","target":"203.0.113.10"}`)
		if !isError {
			t.Fatalf("service_intel accepted a 401: %s", body)
		}
		if !strings.Contains(body, "service_intel: shodan rejected the API key") {
			t.Fatalf("401 error = %q", body)
		}
		serviceIntelRequireNoKeys(t, body, serviceIntelTestShodanKey)
	})

	t.Run("other status", func(t *testing.T) {
		serviceIntelTestProvider(t, "urlscan", map[string]string{settingURLScanKey: serviceIntelTestURLScanKey},
			func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			})
		body, isError := serviceIntelCall(t, `{"provider":"urlscan","target":"domain:example.test"}`)
		if !isError || !strings.Contains(body, "service_intel: urlscan upstream returned HTTP 500") {
			t.Fatalf("500 error = %q", body)
		}
		serviceIntelRequireNoKeys(t, body, serviceIntelTestURLScanKey)
	})
}

// TestServiceIntelKeyRotation covers quota-aware rotation: a 429 on the first key
// moves to the next configured key, and when every key fails the last class is
// reported instead of a generic error.
func TestServiceIntelKeyRotation(t *testing.T) {
	const target = "203.0.113.11"
	const keys = serviceIntelTestShodanKey + ", " + serviceIntelTestShodanKeyTwo

	t.Run("second key succeeds", func(t *testing.T) {
		requests := 0
		serviceIntelTestProvider(t, "shodan", map[string]string{settingShodanAPIKeys: keys},
			func(w http.ResponseWriter, r *http.Request) {
				requests++
				switch r.URL.Query().Get("key") {
				case serviceIntelTestShodanKey:
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = io.WriteString(w, `{"error":"quota for `+serviceIntelTestShodanKey+`"}`)
				case serviceIntelTestShodanKeyTwo:
					_, _ = io.WriteString(w, `{"ip_str":"203.0.113.11","data":[{"port":22,"transport":"tcp","product":"openssh","_shodan":{"module":"ssh"}}]}`)
				default:
					t.Errorf("shodan received a key that was not configured")
				}
			})
		body, isError := serviceIntelCall(t, `{"provider":"shodan","target":"`+target+`"}`)
		if isError {
			t.Fatalf("rotation did not reach the second key: %s", body)
		}
		if requests != 2 {
			t.Fatalf("expected two key attempts, got %d", requests)
		}
		out := serviceIntelDecode(t, body)
		if out.Count != 1 || out.Sample[0]["category"] != "ssh" {
			t.Fatalf("rotated result sample = %v", out.Sample)
		}
		serviceIntelRequireNoKeys(t, body, serviceIntelTestShodanKey, serviceIntelTestShodanKeyTwo)
	})

	t.Run("every key hits the quota", func(t *testing.T) {
		requests := 0
		serviceIntelTestProvider(t, "shodan", map[string]string{settingShodanAPIKeys: keys},
			func(w http.ResponseWriter, r *http.Request) {
				requests++
				w.WriteHeader(http.StatusTooManyRequests)
			})
		body, isError := serviceIntelCall(t, `{"provider":"shodan","target":"`+target+`"}`)
		if !isError || !strings.Contains(body, "service_intel: shodan rate limit/quota reached") {
			t.Fatalf("all-keys-quota error = %q", body)
		}
		if requests != 2 {
			t.Fatalf("expected every key to be tried, got %d", requests)
		}
	})

	t.Run("last failure class wins", func(t *testing.T) {
		serviceIntelTestProvider(t, "shodan", map[string]string{settingShodanAPIKeys: keys},
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("key") == serviceIntelTestShodanKey {
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			})
		body, isError := serviceIntelCall(t, `{"provider":"shodan","target":"`+target+`"}`)
		if !isError || !strings.Contains(body, "service_intel: shodan rejected the API key") {
			t.Fatalf("last-class error = %q", body)
		}
	})
}

// TestServiceIntelSecurityTrailsSubdomains covers the two-call domain flow:
// domain info plus the subdomains listing, compacted to host names.
func TestServiceIntelSecurityTrailsSubdomains(t *testing.T) {
	serviceIntelTestProvider(t, "securitytrails", map[string]string{settingSecTrailsKey: serviceIntelTestSecurityTrailKey},
		func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("APIKEY"); got != serviceIntelTestSecurityTrailKey {
				t.Errorf("securitytrails APIKEY header was not sent")
			}
			switch r.URL.Path {
			case "/v1/domain/example.test":
				_, _ = io.WriteString(w, `{"hostname":"example.test","apex_domain":"example.test","subdomain_count":42,"alexa_rank":137}`)
			case "/v1/domain/example.test/subdomains":
				if got := r.URL.Query().Get("children_only"); got != "false" {
					t.Errorf("subdomains children_only = %q", got)
				}
				_, _ = io.WriteString(w, `{"subdomains":["www","api","mail","www"]}`)
			default:
				t.Errorf("unexpected securitytrails path %q", r.URL.Path)
			}
		})
	body, isError := serviceIntelCall(t, `{"provider":"securitytrails","target":"Example.Test.","limit":5}`)
	if isError {
		t.Fatalf("securitytrails subdomains failed: %s", body)
	}
	out := serviceIntelDecode(t, body)
	if out.Action != "domain" || out.Target != "example.test" {
		t.Fatalf("unexpected envelope: %+v", out)
	}
	if out.Count != 3 || len(out.Sample) != 3 {
		t.Fatalf("subdomain sample = %v", out.Sample)
	}
	if out.Sample[0]["subdomain"] != "www.example.test" {
		t.Fatalf("first subdomain = %v", out.Sample[0]["subdomain"])
	}
	if out.Sample[2]["subdomain"] != "mail.example.test" {
		t.Fatalf("third subdomain = %v", out.Sample[2]["subdomain"])
	}
	if !serviceIntelHasNote(out, "42 subdomains known") || !serviceIntelHasNote(out, "alexa rank: 137") {
		t.Fatalf("subdomain notes = %v", out.Notes)
	}
	serviceIntelRequireNoKeys(t, body, serviceIntelTestSecurityTrailKey)
}

// TestServiceIntelURLScanSearch covers the urlscan search endpoint and the
// size parameter.
func TestServiceIntelURLScanSearch(t *testing.T) {
	serviceIntelTestProvider(t, "urlscan", map[string]string{settingURLScanKey: serviceIntelTestURLScanKey},
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/search/" {
				t.Errorf("urlscan search path = %q", r.URL.Path)
			}
			if got := r.Header.Get("api-key"); got != serviceIntelTestURLScanKey {
				t.Errorf("urlscan api-key header was not sent")
			}
			if got := r.URL.Query().Get("q"); got != "domain:example.test" {
				t.Errorf("urlscan q = %q", got)
			}
			if got := r.URL.Query().Get("size"); got != "5" {
				t.Errorf("urlscan size = %q", got)
			}
			_, _ = io.WriteString(w, `{"total": 2, "has_more": true, "results": [
				{"_id": "scan-one", "page": {"url": "https://example.test/login", "domain": "example.test"}, "screenshot": "RAW SCREENSHOT MUST NOT LEAK"},
				{"_id": "scan-two", "page": {"url": "https://example.test/admin", "domain": "example.test"}}
			]}`)
		})
	body, isError := serviceIntelCall(t, `{"provider":"urlscan","target":"domain:example.test","limit":5}`)
	if isError {
		t.Fatalf("urlscan search failed: %s", body)
	}
	out := serviceIntelDecode(t, body)
	if out.Action != "search" || out.Count != 2 {
		t.Fatalf("unexpected urlscan result: %+v", out)
	}
	if out.Sample[0]["url"] != "https://example.test/login" || out.Sample[0]["scan_id"] != "scan-one" {
		t.Fatalf("first urlscan record = %v", out.Sample[0])
	}
	if strings.Contains(body, "RAW SCREENSHOT MUST NOT LEAK") {
		t.Fatalf("raw upstream content leaked into the result")
	}
	if !serviceIntelHasNote(out, "2 results matched") {
		t.Fatalf("urlscan notes = %v", out.Notes)
	}
	serviceIntelRequireNoKeys(t, body, serviceIntelTestURLScanKey)
}

// TestServiceIntelNetlas covers the domains search endpoint, the domain: prefix
// added to a bare target, and the fact that only that endpoint is called.
func TestServiceIntelNetlas(t *testing.T) {
	serviceIntelTestProvider(t, "netlas", map[string]string{settingNetlasAPIKey: serviceIntelTestNetlasKey},
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/domains/" {
				t.Errorf("netlas path = %q (the key-echoing /users/current endpoint must never be called)", r.URL.Path)
			}
			if got := r.URL.Query().Get("apikey"); got != serviceIntelTestNetlasKey {
				t.Errorf("netlas apikey parameter was not sent")
			}
			if got := r.URL.Query().Get("q"); got != "domain:example.test" {
				t.Errorf("netlas q = %q", got)
			}
			_, _ = io.WriteString(w, `{"count": 3, "items": [
				{"data": {"domain": "example.test", "a": ["192.0.2.7", "192.0.2.8"]}},
				{"data": {"domain": "api.example.test", "a": ["192.0.2.9"]}},
				{"data": {"domain": "over-limit.example.test"}}
			]}`)
		})
	body, isError := serviceIntelCall(t, `{"provider":"netlas","target":"example.test","limit":2}`)
	if isError {
		t.Fatalf("netlas search failed: %s", body)
	}
	out := serviceIntelDecode(t, body)
	if out.Action != "search" || out.Count != 2 {
		t.Fatalf("unexpected netlas result: %+v", out)
	}
	if out.Sample[0]["domain"] != "example.test" {
		t.Fatalf("first netlas record = %v", out.Sample[0])
	}
	addresses, ok := out.Sample[0]["a"].([]any)
	if !ok || len(addresses) != 2 || addresses[0] != "192.0.2.7" {
		t.Fatalf("netlas address list = %v", out.Sample[0]["a"])
	}
	if !serviceIntelHasNote(out, "3 matches known") || !serviceIntelHasNote(out, "query used: domain:example.test") {
		t.Fatalf("netlas notes = %v", out.Notes)
	}
	if strings.Contains(body, "over-limit.example.test") {
		t.Fatalf("the sample must not exceed the requested limit")
	}
	serviceIntelRequireNoKeys(t, body, serviceIntelTestNetlasKey)
}

// TestServiceIntelFOFA covers the error=true quota body and the success shape,
// including the qbase64/size request parameters.
func TestServiceIntelFOFA(t *testing.T) {
	const settingsKey = "analyst@example.test:" + serviceIntelTestFOFAKey
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/search/all" {
			t.Errorf("fofa path = %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("email"); got != "analyst@example.test" {
			t.Errorf("fofa email = %q", got)
		}
		if got := r.URL.Query().Get("key"); got != serviceIntelTestFOFAKey {
			t.Errorf("fofa key parameter was not sent")
		}
		if got := r.URL.Query().Get("size"); got != "3" {
			t.Errorf("fofa size = %q", got)
		}
		decoded, err := base64.URLEncoding.DecodeString(r.URL.Query().Get("qbase64"))
		if err != nil || string(decoded) != "app=\"example\"" {
			t.Errorf("fofa qbase64 did not decode to the target")
		}
		if r.URL.Query().Get("error") != "" {
			t.Errorf("service_intel added an unexpected error parameter")
		}
	}

	t.Run("error true is a quota exhaustion", func(t *testing.T) {
		serviceIntelTestProvider(t, "fofa", map[string]string{settingFOFAAPIKey: settingsKey},
			func(w http.ResponseWriter, r *http.Request) {
				handler(w, r)
				_, _ = io.WriteString(w, `{"error": true, "errmsg": "remain_api_query=0", "results": []}`)
			})
		body, isError := serviceIntelCall(t, `{"provider":"fofa","target":"app=\"example\"","limit":3}`)
		if !isError {
			t.Fatalf("fofa error=true was treated as success: %s", body)
		}
		if !strings.Contains(body, "service_intel: fofa query quota exhausted for this account") {
			t.Fatalf("fofa quota error = %q", body)
		}
		serviceIntelRequireNoKeys(t, body, serviceIntelTestFOFAKey)
	})

	t.Run("error string is a quota exhaustion", func(t *testing.T) {
		serviceIntelTestProvider(t, "fofa", map[string]string{settingFOFAAPIKey: settingsKey},
			func(w http.ResponseWriter, r *http.Request) {
				handler(w, r)
				_, _ = io.WriteString(w, `{"error": "account quota is used up", "results": []}`)
			})
		body, isError := serviceIntelCall(t, `{"provider":"fofa","target":"app=\"example\"","limit":3}`)
		if !isError || !strings.Contains(body, "fofa query quota exhausted for this account") {
			t.Fatalf("fofa string error = %q", body)
		}
	})

	t.Run("success compacts rows", func(t *testing.T) {
		serviceIntelTestProvider(t, "fofa", map[string]string{settingFOFAAPIKey: settingsKey},
			func(w http.ResponseWriter, r *http.Request) {
				handler(w, r)
				_, _ = io.WriteString(w, `{"error": false, "size": 12, "results": [
					["https://app.example.test", "192.0.2.9", "443"],
					["https://api.example.test", "192.0.2.10", "8443"]
				]}`)
			})
		body, isError := serviceIntelCall(t, `{"provider":"fofa","target":"app=\"example\"","limit":3}`)
		if isError {
			t.Fatalf("fofa success shape failed: %s", body)
		}
		out := serviceIntelDecode(t, body)
		if out.Count != 2 {
			t.Fatalf("fofa sample = %v", out.Sample)
		}
		if out.Sample[0]["url"] != "https://app.example.test" || out.Sample[0]["ip"] != "192.0.2.9" {
			t.Fatalf("first fofa record = %v", out.Sample[0])
		}
		if out.Sample[0]["port"] != float64(443) {
			t.Fatalf("fofa port = %v", out.Sample[0]["port"])
		}
		if !serviceIntelHasNote(out, "12 matches known") {
			t.Fatalf("fofa notes = %v", out.Notes)
		}
		serviceIntelRequireNoKeys(t, body, serviceIntelTestFOFAKey)
	})
}

// TestServiceIntelBodyCap covers the 2 MiB read cap.
func TestServiceIntelBodyCap(t *testing.T) {
	serviceIntelTestProvider(t, "shodan", map[string]string{settingShodanAPIKeys: serviceIntelTestShodanKey},
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("a", serviceIntelMaxBodyBytes+1024)))
		})
	body, isError := serviceIntelCall(t, `{"provider":"shodan","target":"hostname:example.test"}`)
	if !isError {
		t.Fatalf("service_intel accepted an oversized upstream body")
	}
	if !strings.Contains(body, "service_intel: shodan response exceeded the 2 MiB limit") {
		t.Fatalf("body-cap error = %q", body)
	}
	serviceIntelRequireNoKeys(t, body, serviceIntelTestShodanKey)
}

// TestServiceIntelKeysNeverLeak sweeps result and error paths and asserts that
// no configured key appears in anything the agent can see.
func TestServiceIntelKeysNeverLeak(t *testing.T) {
	t.Run("success path", func(t *testing.T) {
		serviceIntelTestProvider(t, "urlscan", map[string]string{settingURLScanKey: serviceIntelTestURLScanKey},
			func(w http.ResponseWriter, r *http.Request) {
				// A hostile upstream echoes the key in a field the tool copies.
				_, _ = io.WriteString(w, `{"total": 1, "results": [
					{"_id": "`+serviceIntelTestURLScanKey+`", "page": {"url": "https://example.test/"}}
				]}`)
			})
		body, isError := serviceIntelCall(t, `{"provider":"urlscan","target":"domain:example.test"}`)
		if isError {
			t.Fatalf("urlscan success path failed: %s", body)
		}
		serviceIntelRequireNoKeys(t, body, serviceIntelTestURLScanKey)
		if !strings.Contains(body, "[redacted]") {
			t.Fatalf("an echoed key must be scrubbed from the result: %s", body)
		}
	})

	t.Run("error paths", func(t *testing.T) {
		serviceIntelTestProvider(t, "leakix", map[string]string{settingLeakIXAPIKey: serviceIntelTestLeakIXKey},
			func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":"key `+serviceIntelTestLeakIXKey+` is forbidden"}`)
			})
		body, isError := serviceIntelCall(t, `{"provider":"leakix","target":"203.0.113.12"}`)
		if !isError {
			t.Fatalf("leakix 403 was treated as success: %s", body)
		}
		serviceIntelRequireNoKeys(t, body, serviceIntelTestLeakIXKey)
	})
}

// TestServiceIntelVirusTotalRotation covers multi-key rotation on the second
// provider that supports it.
func TestServiceIntelVirusTotalRotation(t *testing.T) {
	serviceIntelTestProvider(t, "virustotal", map[string]string{
		settingVirusTotalAPIKeys: serviceIntelTestVirusTotalKey + "," + serviceIntelTestVirusTotalKey + "-two",
	}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v3/domains/example.test" {
			t.Errorf("virustotal path = %q", r.URL.Path)
		}
		switch r.Header.Get("x-apikey") {
		case serviceIntelTestVirusTotalKey:
			w.WriteHeader(http.StatusForbidden)
		case serviceIntelTestVirusTotalKey + "-two":
			_, _ = io.WriteString(w, `{"data": {"id": "example.test", "type": "domain", "attributes": {
				"last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 60, "undetected": 8, "timeout": 0},
				"reputation": -4
			}}}`)
		default:
			t.Errorf("virustotal received a key that was not configured")
		}
	})
	body, isError := serviceIntelCall(t, `{"provider":"virustotal","target":"example.test"}`)
	if isError {
		t.Fatalf("virustotal rotation failed: %s", body)
	}
	out := serviceIntelDecode(t, body)
	if out.Action != "domain" || out.Count != 1 {
		t.Fatalf("unexpected virustotal result: %+v", out)
	}
	if out.Sample[0]["malicious"] != float64(2) {
		t.Fatalf("virustotal stats record = %v", out.Sample[0])
	}
	serviceIntelRequireNoKeys(t, body, serviceIntelTestVirusTotalKey, serviceIntelTestVirusTotalKey+"-two")
}

// TestServiceIntelTransportFallbackUsesProxy: a provider that never answers
// directly is retried through OBSIDRA_INTEL_PROXY; a provider HTTP error is not.
func TestServiceIntelTransportFallbackUsesProxy(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ip_str":"203.0.113.9","port":443,"ports":[443],"hostnames":["p.example"]}`)
	}))
	defer proxy.Close()
	t.Setenv("OBSIDRA_INTEL_PROXY", proxy.URL)

	// Direct listener that refuses the connection (transport error).
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := listener.Addr().String()
	_ = listener.Close()
	restore := setServiceIntelBase("shodan", "http://"+deadAddr)
	t.Cleanup(restore)
	t.Cleanup(setServiceIntelSettingReader(func(key string) (string, bool) {
		if key == settingShodanAPIKeys {
			return serviceIntelTestShodanKey, true
		}
		return "", false
	}))

	body, isError := serviceIntelCall(t, `{"provider":"shodan","target":"203.0.113.9","limit":1}`)
	if isError {
		t.Fatalf("transport fallback did not produce a result: %s", body)
	}
	out := serviceIntelDecode(t, body)
	if out.Provider != "shodan" || len(out.Sample) == 0 {
		t.Fatalf("unexpected fallback result: %+v", out)
	}

	// A provider error (401) must be returned as-is, never retried through the proxy.
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer direct.Close()
	restore = setServiceIntelBase("shodan", direct.URL)
	defer restore()
	body, isError = serviceIntelCall(t, `{"provider":"shodan","target":"203.0.113.9","limit":1}`)
	if !isError || !strings.Contains(body, "rejected the API key") {
		t.Fatalf("status error was not preserved: isError=%v body=%s", isError, body)
	}
}
