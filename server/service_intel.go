package server

// The built-in service_intel host tool: a deferred, worker-bound, read-only
// gateway to external recon/intel services (Shodan, VirusTotal, SecurityTrails,
// urlscan.io, LeakIX, Netlas, FOFA). Every provider key lives in the instance
// settings and is read on each call, so a key is never part of the tool input,
// the tool schema, an agent prompt or a tool result. A call returns compact
// metadata only — subdomains, host/port pairs, URLs, banner categories and
// counts — never a raw upstream body and never a credential.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
)

const serviceIntelToolName = "service_intel"

// serviceIntelMaxBodyBytes caps one upstream body read. Nothing above it is
// parsed or returned, so a hostile or broken endpoint cannot stream unbounded
// JSON into memory.
const serviceIntelMaxBodyBytes = 2 << 20

// serviceIntelTimeout bounds one whole provider call, redirects included.
const serviceIntelTimeout = 15 * time.Second

const (
	serviceIntelDefaultLimit = 10
	serviceIntelMaxLimit     = 50
)

// serviceIntelProviders is the schema enum and the only accepted provider set.
var serviceIntelProviders = []string{"shodan", "virustotal", "securitytrails", "urlscan", "leakix", "netlas", "fofa"}

// Base URLs are package-level variables only so tests can point a provider at an
// httptest server. Production always uses the verified public endpoints.
var (
	serviceIntelShodanBase         = "https://api.shodan.io"
	serviceIntelVirusTotalBase     = "https://www.virustotal.com"
	serviceIntelSecurityTrailsBase = "https://api.securitytrails.com"
	serviceIntelURLScanBase        = "https://urlscan.io"
	serviceIntelLeakIXBase         = "https://leakix.net"
	serviceIntelNetlasBase         = "https://app.netlas.io"
	serviceIntelFOFABase           = "https://fofa.info"
)

// setServiceIntelBase overrides one provider base URL and returns the restore
// func a test registers with t.Cleanup. Unknown providers are left untouched.
func setServiceIntelBase(provider, base string) func() {
	var target *string
	switch provider {
	case "shodan":
		target = &serviceIntelShodanBase
	case "virustotal":
		target = &serviceIntelVirusTotalBase
	case "securitytrails":
		target = &serviceIntelSecurityTrailsBase
	case "urlscan":
		target = &serviceIntelURLScanBase
	case "leakix":
		target = &serviceIntelLeakIXBase
	case "netlas":
		target = &serviceIntelNetlasBase
	case "fofa":
		target = &serviceIntelFOFABase
	}
	if target == nil {
		return func() {}
	}
	previous := *target
	*target = strings.TrimSuffix(base, "/")
	return func() { *target = previous }
}

// serviceIntelSetting is how the tool reads one instance setting. Production
// reads the settings row on every call, so rotating a key takes effect on the
// next call without a restart; tests swap the reader out so they never need a
// database. A read error is reported as "not configured" — the tool has no
// useful fallback for a setting it cannot see.
var serviceIntelSetting = func(s *Server, key string) (string, bool) {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return "", false
	}
	value, ok, err := s.m.PG().GetSetting(key)
	if err != nil || !ok {
		return "", false
	}
	return value, true
}

// setServiceIntelSettingReader replaces the settings reader for one test and
// returns the restore func. The tool is built through the same helper production
// uses, so the test drives the real handler.
func setServiceIntelSettingReader(read func(key string) (string, bool)) func() {
	previous := serviceIntelSetting
	serviceIntelSetting = func(_ *Server, key string) (string, bool) { return read(key) }
	return func() { serviceIntelSetting = previous }
}

// Cross-host redirect guard: a redirect must never carry a provider key to a
// host the operator did not configure.
var (
	errServiceIntelCrossHostRedirect = errors.New("service_intel: cross-host redirect blocked")
	errServiceIntelTooManyRedirects  = errors.New("service_intel: redirect limit reached")
)

// serviceIntelClient is shared by every provider.
var serviceIntelClient = &http.Client{
	Timeout: serviceIntelTimeout,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errServiceIntelTooManyRedirects
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			return errServiceIntelCrossHostRedirect
		}
		return nil
	},
}

// serviceIntelTransportError marks a request that never received a provider
// response (DNS/TCP/TLS/timeout). Status errors (401/429/5xx) are deliberately a
// different type: retrying those through another egress IP would be wrong.
type serviceIntelTransportError struct {
	provider string
	err      error
}

func (e *serviceIntelTransportError) Error() string { return e.provider + " upstream request failed" }
func (e *serviceIntelTransportError) Unwrap() error { return e.err }

// serviceIntelGetViaProxy repeats one GET through an explicit proxy transport.
func serviceIntelGetViaProxy(ctx context.Context, proxy *url.URL, provider, endpoint string, headers map[string]string) ([]byte, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(proxy)
	client := &http.Client{Timeout: serviceIntelTimeout, CheckRedirect: serviceIntelClient.CheckRedirect, Transport: transport}
	return serviceIntelGetWithClient(client, ctx, provider, endpoint, headers)
}

// serviceIntelOut is the public result contract. The sample is bounded by the
// requested limit and every record carries a handful of string/number fields.
type serviceIntelOut struct {
	Provider string           `json:"provider"`
	Action   string           `json:"action"`
	Target   string           `json:"target"`
	Count    int              `json:"count"`
	Sample   []map[string]any `json:"sample"`
	Notes    []string         `json:"notes,omitempty"`
}

// serviceIntelTools builds the external service intel host tool.
func (s *Server) serviceIntelTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolServiceIntel()}
}

// seedServiceIntel keeps service_intel discoverable and deferred, bound to the
// worker by default so task runs can resolve it through the deferred tool path
// (its schema stays withheld from the prompt).
func (s *Server) seedServiceIntel() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	agents := json.RawMessage(`["worker"]`)
	for _, tool := range s.serviceIntelTools() {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := s.m.PG().SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
			continue
		}
		if _, err := s.m.PG().Exec(`UPDATE tools SET deferred=true WHERE key=$1 AND system=true`, tool.Name()); err != nil {
			log.Printf("[tools] %s: deferred=true update: %v", tool.Name(), err)
		}
	}
	const flag = "service_intel_worker_binding_v1"
	if v, _, _ := s.m.PG().GetSetting(flag); v != "true" {
		if err := s.m.PG().AddAgentToToolBinding("worker", []string{serviceIntelToolName}); err == nil {
			_ = s.m.PG().SetSetting(flag, "true")
		}
	}
}

func (s *Server) toolServiceIntel() actool.CoreTool {
	return wrTool(serviceIntelToolName,
		"Query an external recon/intel service server-side and return compact metadata: subdomains, host/port pairs, URLs and banner categories. Provider API keys stay in the instance settings and never reach the agent. Read-only: it queries the provider, never the instance or the target. Providers: shodan (IP -> host details, domain -> DNS records, anything else -> host search), virustotal and leakix (IP or domain), securitytrails (domain, including its subdomains), urlscan, netlas and fofa (search query).",
		objSchema(map[string]any{
			"provider": map[string]any{"type": "string", "enum": serviceIntelProviders, "description": "external service to query; each provider reads its own keylist from the instance settings"},
			"target":   strParam("IP address, domain, or provider search query: shodan accepts all three; virustotal and leakix need an IP or domain; securitytrails needs a domain; urlscan, netlas and fofa take a search query"),
			"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": serviceIntelMaxLimit, "default": serviceIntelDefaultLimit, "description": "maximum records to summarize"},
		}, "provider", "target"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				Provider string `json:"provider"`
				Target   string `json:"target"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(input, &args); err != nil {
				return actool.Errorf("invalid service_intel input"), nil
			}
			provider := strings.ToLower(strings.TrimSpace(args.Provider))
			target := strings.TrimSpace(args.Target)
			if serviceIntelSettingName(provider) == "" {
				return actool.Errorf("service_intel: provider must be one of " + strings.Join(serviceIntelProviders, ", ")), nil
			}
			if target == "" {
				return actool.Errorf("service_intel: target is required"), nil
			}
			limit := args.Limit
			if limit <= 0 {
				limit = serviceIntelDefaultLimit
			}
			if limit > serviceIntelMaxLimit {
				limit = serviceIntelMaxLimit
			}
			out, err := s.serviceIntelQuery(ctx, provider, target, limit)
			if err != nil {
				return actool.Errorf("service_intel: " + err.Error()), nil
			}
			return jsonResult(out)
		})
}

// serviceIntelSettingName maps a provider to the instance setting holding its
// key. Shodan and VirusTotal store comma-separated lists; every other provider
// stores one key (FOFA as "email:key"). Empty means the provider is unknown.
func serviceIntelSettingName(provider string) string {
	switch provider {
	case "shodan":
		return settingShodanAPIKeys
	case "virustotal":
		return settingVirusTotalAPIKeys
	case "securitytrails":
		return settingSecurityTrailsAPIKey
	case "urlscan":
		return settingURLScanKey
	case "leakix":
		return settingLeakIXAPIKey
	case "netlas":
		return settingNetlasAPIKey
	case "fofa":
		return settingFOFAAPIKey
	}
	return ""
}

// serviceIntelQuery resolves the provider's keys and runs the matching adapter.
// The output is scrubbed against the configured keys before it is returned, so
// even an upstream that echoes a credential cannot leak it.
func (s *Server) serviceIntelQuery(ctx context.Context, provider, target string, limit int) (serviceIntelOut, error) {
	keys, err := s.serviceIntelKeys(provider)
	if err != nil {
		return serviceIntelOut{}, err
	}
	var out serviceIntelOut
	switch provider {
	case "shodan":
		out, err = s.serviceIntelShodan(ctx, target, limit, keys)
	case "virustotal":
		out, err = s.serviceIntelVirusTotal(ctx, target, limit, keys)
	case "securitytrails":
		out, err = s.serviceIntelSecurityTrails(ctx, target, limit, keys)
	case "urlscan":
		out, err = s.serviceIntelURLScan(ctx, target, limit, keys)
	case "leakix":
		out, err = s.serviceIntelLeakIX(ctx, target, limit, keys)
	case "netlas":
		out, err = s.serviceIntelNetlas(ctx, target, limit, keys)
	case "fofa":
		out, err = s.serviceIntelFOFA(ctx, target, limit, keys)
	default:
		return serviceIntelOut{}, errors.New("provider must be one of " + strings.Join(serviceIntelProviders, ", "))
	}
	if err != nil {
		return serviceIntelOut{}, err
	}
	return serviceIntelScrubOut(out, keys), nil
}

// serviceIntelKeys reads the provider's key list. A missing key is reported by
// provider and setting name only — never by value.
func (s *Server) serviceIntelKeys(provider string) ([]string, error) {
	setting := serviceIntelSettingName(provider)
	if setting == "" {
		return nil, errors.New("provider must be one of " + strings.Join(serviceIntelProviders, ", "))
	}
	missing := fmt.Errorf("%s key is not configured; set %s in the instance settings", provider, setting)
	raw, ok := serviceIntelSetting(s, setting)
	if !ok {
		return nil, missing
	}
	keys := make([]string, 0, 4)
	for _, part := range strings.Split(raw, ",") {
		if key := strings.TrimSpace(part); key != "" {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, missing
	}
	return keys, nil
}

// serviceIntelRotateKeys runs attempt for each key and moves to the next key
// only while the failure is a credential/quota class (401/403/402/429). Any
// other failure — a network error, an upstream 5xx — is returned immediately,
// because another key would not change it. When every key fails, the last
// failure is reported so the caller sees the final class.
func serviceIntelRotateKeys(keys []string, attempt func(key string) error) error {
	var last error
	for _, key := range keys {
		err := attempt(key)
		if err == nil {
			return nil
		}
		last = err
		var status *serviceIntelStatusError
		if !errors.As(err, &status) || !status.rotatable() {
			return err
		}
	}
	return last
}

// serviceIntelStatusError maps a non-200 upstream status to the tool's fixed
// error vocabulary. The code is kept so rotation can decide whether another
// configured key is worth trying.
type serviceIntelStatusError struct {
	provider string
	code     int
}

func (e *serviceIntelStatusError) Error() string {
	switch e.code {
	case http.StatusUnauthorized, http.StatusForbidden:
		return e.provider + " rejected the API key"
	case http.StatusTooManyRequests, http.StatusPaymentRequired:
		return e.provider + " rate limit/quota reached"
	default:
		return fmt.Sprintf("%s upstream returned HTTP %d", e.provider, e.code)
	}
}

// rotatable reports whether another configured key could still succeed.
func (e *serviceIntelStatusError) rotatable() bool {
	switch e.code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusPaymentRequired, http.StatusTooManyRequests:
		return true
	}
	return false
}

// serviceIntelGet performs one authenticated GET and returns the body, capped at
// serviceIntelMaxBodyBytes. Errors are fixed messages: the request URL carries a
// key for the query-parameter providers, so a transport error is never mirrored.
func serviceIntelGet(ctx context.Context, provider, endpoint string, headers map[string]string) ([]byte, error) {
	return serviceIntelGetWithClient(serviceIntelClient, ctx, provider, endpoint, headers)
}

func serviceIntelGetWithClient(client *http.Client, ctx context.Context, provider, endpoint string, headers map[string]string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%s request could not be built", provider)
	}
	request.Header.Set("Accept", "application/json")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, errServiceIntelCrossHostRedirect) {
			return nil, fmt.Errorf("%s redirected to a different host, so the request was not followed", provider)
		}
		if errors.Is(err, errServiceIntelTooManyRedirects) {
			return nil, fmt.Errorf("%s redirected too many times", provider)
		}
		return nil, &serviceIntelTransportError{provider: provider, err: err}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return nil, &serviceIntelStatusError{provider: provider, code: response.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, serviceIntelMaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s returned an unreadable response", provider)
	}
	if len(body) > serviceIntelMaxBodyBytes {
		return nil, fmt.Errorf("%s response exceeded the %d MiB limit", provider, serviceIntelMaxBodyBytes>>20)
	}
	return body, nil
}

// serviceIntelDomainTarget reports whether target is a bare DNS name and returns
// it lowercased. Anything with a scheme, path, space or search operator is a
// query, not a domain.
func serviceIntelDomainTarget(target string) (string, bool) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(target), "."))
	if host == "" || len(host) > 253 {
		return "", false
	}
	if strings.ContainsAny(host, " /\\?#@:\"'()[]{}*|") {
		return "", false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			default:
				return "", false
			}
		}
	}
	return host, true
}

// serviceIntelText renders one decoded JSON scalar as a compact string.
func serviceIntelText(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case float64:
		if typed == float64(int64(typed)) {
			return strconv.FormatInt(int64(typed), 10)
		}
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(typed)
	default:
		return ""
	}
}

// serviceIntelPort renders a port as an int when the upstream encoded one, so
// the sample shape stays stable across providers.
func serviceIntelPort(value any) any {
	if number, ok := value.(float64); ok && number == float64(int64(number)) {
		return int(number)
	}
	if text := serviceIntelText(value); text != "" {
		if number, err := strconv.Atoi(text); err == nil {
			return number
		}
		return text
	}
	return nil
}

// serviceIntelTextList renders up to max string scalars from a decoded JSON
// array (Netlas address lists).
func serviceIntelTextList(value any, max int) []string {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, entry := range list {
		if len(out) >= max {
			break
		}
		if text := serviceIntelText(entry); text != "" {
			out = append(out, text)
		}
	}
	return out
}

// serviceIntelJSONItems decodes a body that is either one JSON object or an
// array of objects.
func serviceIntelJSONItems(body []byte) ([]map[string]any, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, errors.New("empty response")
	}
	if trimmed[0] == '[' {
		var list []map[string]any
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var single map[string]any
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, err
	}
	return []map[string]any{single}, nil
}

// serviceIntelScrubOut strips every configured key out of the upstream-derived
// strings, so an upstream that echoes a credential cannot leak it through a
// sample record or a note.
func serviceIntelScrubOut(out serviceIntelOut, keys []string) serviceIntelOut {
	scrub := func(value string) string {
		for _, key := range keys {
			if key != "" {
				value = strings.ReplaceAll(value, key, "[redacted]")
			}
		}
		return value
	}
	out.Target = scrub(out.Target)
	for index, record := range out.Sample {
		for field, raw := range record {
			switch typed := raw.(type) {
			case string:
				record[field] = scrub(typed)
			case []string:
				cleaned := make([]string, len(typed))
				for i, entry := range typed {
					cleaned[i] = scrub(entry)
				}
				record[field] = cleaned
			}
		}
		out.Sample[index] = record
	}
	for index, note := range out.Notes {
		out.Notes[index] = scrub(note)
	}
	return out
}

// --- shodan ---

type serviceIntelShodanHostResponse struct {
	IP        string         `json:"ip_str"`
	Port      int            `json:"port"`
	Org       string         `json:"org"`
	OS        string         `json:"os"`
	Hostnames []string       `json:"hostnames"`
	Ports     []int          `json:"ports"`
	Vulns     map[string]any `json:"vulns"`
	Data      []struct {
		Port      int    `json:"port"`
		Transport string `json:"transport"`
		Product   string `json:"product"`
		Shodan    struct {
			Module string `json:"module"`
		} `json:"_shodan"`
	} `json:"data"`
}

type serviceIntelShodanDomainResponse struct {
	Domain     string   `json:"domain"`
	Subdomains []string `json:"subdomains"`
	Tags       []string `json:"tags"`
}

type serviceIntelShodanSearchResponse struct {
	Total   int `json:"total"`
	Matches []struct {
		IP        string   `json:"ip_str"`
		Port      int      `json:"port"`
		Hostnames []string `json:"hostnames"`
		Shodan    struct {
			Module string `json:"module"`
		} `json:"_shodan"`
	} `json:"matches"`
}

// serviceIntelGet runs one provider request: direct first, then through the
// configured global egress proxy only when no provider response was received.
// Status errors are returned untouched (a 401/429 must not be retried elsewhere).
func (s *Server) serviceIntelGet(ctx context.Context, provider, endpoint string, headers map[string]string) ([]byte, error) {
	body, err := serviceIntelGet(ctx, provider, endpoint, headers)
	if err == nil {
		return body, nil
	}
	var transportErr *serviceIntelTransportError
	if !errors.As(err, &transportErr) {
		return nil, err
	}
	proxy := s.intelEgressProxy()
	if proxy == nil {
		return nil, err
	}
	retried, retryErr := serviceIntelGetViaProxy(ctx, proxy, provider, endpoint, headers)
	if retryErr == nil {
		log.Printf("[service_intel] %s direct request had no response; retried through the configured egress proxy", provider)
		return retried, nil
	}
	return nil, retryErr
}

// intelEgressProxy is the egress proxy the intel client may fall back to. It
// reuses the deployment's global proxy, if one is configured.
func (s *Server) intelEgressProxy() *url.URL {
	// A dedicated override helps when the intel client runs outside the container
	// network (tests/local tooling); production falls back to the global proxy.
	raw := strings.TrimSpace(os.Getenv("OBSIDRA_INTEL_PROXY"))
	if raw == "" && s != nil && s.m != nil {
		raw = strings.TrimSpace(s.m.GlobalProxy())
	}
	if raw == "" {
		return nil
	}
	proxy, err := url.Parse(raw)
	if err != nil || proxy.Host == "" {
		return nil
	}
	return proxy
}

func (s *Server) serviceIntelShodan(ctx context.Context, target string, limit int, keys []string) (serviceIntelOut, error) {
	home := strings.TrimSuffix(serviceIntelShodanBase, "/")
	action := "search"
	endpoint := func(key string) string {
		return home + "/shodan/host/search?" + url.Values{"query": {target}, "key": {key}}.Encode()
	}
	if ip := net.ParseIP(target); ip != nil {
		action = "host"
		endpoint = func(key string) string {
			return home + "/shodan/host/" + url.PathEscape(target) + "?" + url.Values{"key": {key}}.Encode()
		}
	} else if domain, ok := serviceIntelDomainTarget(target); ok {
		action = "dns"
		endpoint = func(key string) string {
			return home + "/dns/domain/" + url.PathEscape(domain) + "?" + url.Values{"key": {key}}.Encode()
		}
	}
	out := serviceIntelOut{Provider: "shodan", Action: action, Target: target, Sample: []map[string]any{}}
	err := serviceIntelRotateKeys(keys, func(key string) error {
		body, err := s.serviceIntelGet(ctx, "shodan", endpoint(key), nil)
		if err != nil {
			return err
		}
		parsed, err := serviceIntelParseShodan(action, target, body, limit)
		if err != nil {
			return err
		}
		out = parsed
		return nil
	})
	if err != nil {
		return serviceIntelOut{}, err
	}
	return out, nil
}

func serviceIntelParseShodan(action, target string, body []byte, limit int) (serviceIntelOut, error) {
	out := serviceIntelOut{Provider: "shodan", Action: action, Target: target, Sample: []map[string]any{}}
	switch action {
	case "host":
		var decoded serviceIntelShodanHostResponse
		if err := json.Unmarshal(body, &decoded); err != nil {
			return serviceIntelOut{}, errors.New("shodan returned a malformed response")
		}
		host := decoded.IP
		if host == "" {
			host = target
		}
		for _, entry := range decoded.Data {
			if len(out.Sample) >= limit {
				break
			}
			record := map[string]any{"host": host, "port": entry.Port}
			if entry.Transport != "" {
				record["transport"] = entry.Transport
			}
			if entry.Product != "" {
				record["product"] = entry.Product
			}
			if entry.Shodan.Module != "" {
				record["category"] = entry.Shodan.Module
			}
			out.Sample = append(out.Sample, record)
		}
		if len(decoded.Data) == 0 {
			// A host with no banner rows still reports its open ports.
			for _, port := range decoded.Ports {
				if len(out.Sample) >= limit {
					break
				}
				out.Sample = append(out.Sample, map[string]any{"host": host, "port": port})
			}
			if len(out.Sample) == 0 && decoded.Port > 0 {
				out.Sample = append(out.Sample, map[string]any{"host": host, "port": decoded.Port})
			}
		}
		if decoded.Org != "" {
			out.Notes = append(out.Notes, "organization: "+decoded.Org)
		}
		if decoded.OS != "" {
			out.Notes = append(out.Notes, "operating system: "+decoded.OS)
		}
		if len(decoded.Hostnames) > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("%d hostnames known", len(decoded.Hostnames)))
		}
		if len(decoded.Vulns) > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("%d known vulnerabilities reported", len(decoded.Vulns)))
		}
	case "dns":
		var decoded serviceIntelShodanDomainResponse
		if err := json.Unmarshal(body, &decoded); err != nil {
			return serviceIntelOut{}, errors.New("shodan returned a malformed response")
		}
		domain := decoded.Domain
		if domain == "" {
			domain = target
		}
		for _, subdomain := range decoded.Subdomains {
			if len(out.Sample) >= limit {
				break
			}
			subdomain = strings.TrimSpace(subdomain)
			if subdomain == "" {
				continue
			}
			name := subdomain
			if !strings.Contains(subdomain, ".") {
				name = subdomain + "." + domain
			}
			out.Sample = append(out.Sample, map[string]any{"subdomain": name})
		}
		if len(decoded.Subdomains) > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("%d subdomains known", len(decoded.Subdomains)))
		}
		if len(decoded.Tags) > 0 {
			out.Notes = append(out.Notes, "tags: "+strings.Join(decoded.Tags, ", "))
		}
	case "search":
		var decoded serviceIntelShodanSearchResponse
		if err := json.Unmarshal(body, &decoded); err != nil {
			return serviceIntelOut{}, errors.New("shodan returned a malformed response")
		}
		for _, match := range decoded.Matches {
			if len(out.Sample) >= limit {
				break
			}
			record := map[string]any{"host": match.IP, "port": match.Port}
			if match.Shodan.Module != "" {
				record["category"] = match.Shodan.Module
			}
			out.Sample = append(out.Sample, record)
		}
		if decoded.Total > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("%d matches known", decoded.Total))
		}
	}
	out.Count = len(out.Sample)
	return out, nil
}

// --- virustotal ---

type serviceIntelVirusTotalResponse struct {
	Data struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			LastAnalysisStats map[string]int    `json:"last_analysis_stats"`
			Categories        map[string]string `json:"categories"`
			Registrar         string            `json:"registrar"`
			Country           string            `json:"country"`
			ASOwner           string            `json:"as_owner"`
			Reputation        int               `json:"reputation"`
		} `json:"attributes"`
	} `json:"data"`
}

func (s *Server) serviceIntelVirusTotal(ctx context.Context, target string, limit int, keys []string) (serviceIntelOut, error) {
	home := strings.TrimSuffix(serviceIntelVirusTotalBase, "/")
	action := "ip"
	path := ""
	if net.ParseIP(target) != nil {
		path = "/api/v3/ip_addresses/" + url.PathEscape(target)
	} else if domain, ok := serviceIntelDomainTarget(target); ok {
		action = "domain"
		path = "/api/v3/domains/" + url.PathEscape(domain)
	} else {
		return serviceIntelOut{}, errors.New("virustotal needs an IP address or domain target")
	}
	out := serviceIntelOut{Provider: "virustotal", Action: action, Target: target, Sample: []map[string]any{}}
	err := serviceIntelRotateKeys(keys, func(key string) error {
		body, err := s.serviceIntelGet(ctx, "virustotal", home+path, map[string]string{"x-apikey": key})
		if err != nil {
			return err
		}
		parsed, err := serviceIntelParseVirusTotal(action, target, body, limit)
		if err != nil {
			return err
		}
		out = parsed
		return nil
	})
	if err != nil {
		return serviceIntelOut{}, err
	}
	return out, nil
}

func serviceIntelParseVirusTotal(action, target string, body []byte, limit int) (serviceIntelOut, error) {
	var decoded serviceIntelVirusTotalResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return serviceIntelOut{}, errors.New("virustotal returned a malformed response")
	}
	out := serviceIntelOut{Provider: "virustotal", Action: action, Target: target, Sample: []map[string]any{}}
	record := map[string]any{"record": "last_analysis_stats", "reputation": decoded.Data.Attributes.Reputation}
	for _, field := range []string{"malicious", "suspicious", "harmless", "undetected", "timeout"} {
		record[field] = decoded.Data.Attributes.LastAnalysisStats[field]
	}
	out.Sample = append(out.Sample, record)
	if decoded.Data.Type != "" && decoded.Data.ID != "" {
		out.Notes = append(out.Notes, "record: "+decoded.Data.Type+"/"+decoded.Data.ID)
	}
	if decoded.Data.Attributes.Registrar != "" {
		out.Notes = append(out.Notes, "registrar: "+decoded.Data.Attributes.Registrar)
	}
	if decoded.Data.Attributes.Country != "" {
		out.Notes = append(out.Notes, "country: "+decoded.Data.Attributes.Country)
	}
	if decoded.Data.Attributes.ASOwner != "" {
		out.Notes = append(out.Notes, "as owner: "+decoded.Data.Attributes.ASOwner)
	}
	for engine, category := range decoded.Data.Attributes.Categories {
		if len(out.Notes) >= limit+4 {
			break
		}
		out.Notes = append(out.Notes, "category: "+engine+"="+category)
	}
	out.Count = len(out.Sample)
	return out, nil
}

// --- securitytrails ---

type serviceIntelSecurityTrailsInfo struct {
	Hostname       string `json:"hostname"`
	ApexDomain     string `json:"apex_domain"`
	SubdomainCount int    `json:"subdomain_count"`
	AlexaRank      int    `json:"alexa_rank"`
}

type serviceIntelSecurityTrailsSubdomains struct {
	Subdomains []string `json:"subdomains"`
}

func (s *Server) serviceIntelSecurityTrails(ctx context.Context, target string, limit int, keys []string) (serviceIntelOut, error) {
	domain, ok := serviceIntelDomainTarget(target)
	if !ok {
		return serviceIntelOut{}, errors.New("securitytrails needs a domain target")
	}
	home := strings.TrimSuffix(serviceIntelSecurityTrailsBase, "/")
	infoEndpoint := home + "/v1/domain/" + url.PathEscape(domain)
	subdomainsEndpoint := infoEndpoint + "/subdomains?" + url.Values{"children_only": {"false"}}.Encode()
	out := serviceIntelOut{Provider: "securitytrails", Action: "domain", Target: target, Sample: []map[string]any{}}
	err := serviceIntelRotateKeys(keys, func(key string) error {
		headers := map[string]string{"APIKEY": key}
		infoBody, err := s.serviceIntelGet(ctx, "securitytrails", infoEndpoint, headers)
		if err != nil {
			return err
		}
		subdomainsBody, err := s.serviceIntelGet(ctx, "securitytrails", subdomainsEndpoint, headers)
		if err != nil {
			return err
		}
		parsed, err := serviceIntelParseSecurityTrails(domain, infoBody, subdomainsBody, limit)
		if err != nil {
			return err
		}
		out = parsed
		return nil
	})
	if err != nil {
		return serviceIntelOut{}, err
	}
	return out, nil
}

func serviceIntelParseSecurityTrails(domain string, infoBody, subdomainsBody []byte, limit int) (serviceIntelOut, error) {
	var info serviceIntelSecurityTrailsInfo
	if err := json.Unmarshal(infoBody, &info); err != nil {
		return serviceIntelOut{}, errors.New("securitytrails returned a malformed response")
	}
	var subdomains serviceIntelSecurityTrailsSubdomains
	if err := json.Unmarshal(subdomainsBody, &subdomains); err != nil {
		return serviceIntelOut{}, errors.New("securitytrails returned a malformed response")
	}
	base := info.Hostname
	if base == "" {
		base = info.ApexDomain
	}
	if base == "" {
		base = domain
	}
	out := serviceIntelOut{Provider: "securitytrails", Action: "domain", Target: domain, Sample: []map[string]any{}}
	seen := make(map[string]bool, len(subdomains.Subdomains))
	for _, subdomain := range subdomains.Subdomains {
		if len(out.Sample) >= limit {
			break
		}
		subdomain = strings.TrimSpace(subdomain)
		if subdomain == "" {
			continue
		}
		name := strings.ToLower(subdomain)
		if name != strings.ToLower(base) && !strings.HasSuffix(name, "."+strings.ToLower(base)) {
			name += "." + strings.ToLower(base)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		out.Sample = append(out.Sample, map[string]any{"subdomain": name})
	}
	if info.SubdomainCount > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("%d subdomains known", info.SubdomainCount))
	}
	if info.AlexaRank > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("alexa rank: %d", info.AlexaRank))
	}
	if info.ApexDomain != "" && !strings.EqualFold(info.ApexDomain, domain) {
		out.Notes = append(out.Notes, "apex domain: "+info.ApexDomain)
	}
	out.Count = len(out.Sample)
	return out, nil
}

// --- urlscan ---

type serviceIntelURLScanResponse struct {
	Total   int  `json:"total"`
	HasMore bool `json:"has_more"`
	Results []struct {
		ID   string `json:"_id"`
		Page struct {
			URL    string `json:"url"`
			Domain string `json:"domain"`
		} `json:"page"`
	} `json:"results"`
}

func (s *Server) serviceIntelURLScan(ctx context.Context, target string, limit int, keys []string) (serviceIntelOut, error) {
	home := strings.TrimSuffix(serviceIntelURLScanBase, "/")
	out := serviceIntelOut{Provider: "urlscan", Action: "search", Target: target, Sample: []map[string]any{}}
	err := serviceIntelRotateKeys(keys, func(key string) error {
		endpoint := home + "/api/v1/search/?" + url.Values{"q": {target}, "size": {strconv.Itoa(limit)}}.Encode()
		body, err := s.serviceIntelGet(ctx, "urlscan", endpoint, map[string]string{"api-key": key})
		if err != nil {
			return err
		}
		parsed, err := serviceIntelParseURLScan(target, body, limit)
		if err != nil {
			return err
		}
		out = parsed
		return nil
	})
	if err != nil {
		return serviceIntelOut{}, err
	}
	return out, nil
}

func serviceIntelParseURLScan(target string, body []byte, limit int) (serviceIntelOut, error) {
	var decoded serviceIntelURLScanResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return serviceIntelOut{}, errors.New("urlscan returned a malformed response")
	}
	out := serviceIntelOut{Provider: "urlscan", Action: "search", Target: target, Sample: []map[string]any{}}
	for _, result := range decoded.Results {
		if len(out.Sample) >= limit {
			break
		}
		pageURL := strings.TrimSpace(result.Page.URL)
		if pageURL == "" {
			continue
		}
		record := map[string]any{"url": pageURL}
		if result.ID != "" {
			record["scan_id"] = result.ID
		}
		out.Sample = append(out.Sample, record)
	}
	if decoded.Total > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("%d results matched", decoded.Total))
	}
	if decoded.HasMore {
		out.Notes = append(out.Notes, "more results are available than this sample shows")
	}
	out.Count = len(out.Sample)
	return out, nil
}

// --- leakix ---

func (s *Server) serviceIntelLeakIX(ctx context.Context, target string, limit int, keys []string) (serviceIntelOut, error) {
	home := strings.TrimSuffix(serviceIntelLeakIXBase, "/")
	action := "host"
	endpoint := ""
	if net.ParseIP(target) != nil {
		endpoint = home + "/host/" + url.PathEscape(target)
	} else if domain, ok := serviceIntelDomainTarget(target); ok {
		action = "domain"
		endpoint = home + "/domain/" + url.PathEscape(domain)
	} else {
		return serviceIntelOut{}, errors.New("leakix needs an IP address or domain target")
	}
	out := serviceIntelOut{Provider: "leakix", Action: action, Target: target, Sample: []map[string]any{}}
	err := serviceIntelRotateKeys(keys, func(key string) error {
		body, err := s.serviceIntelGet(ctx, "leakix", endpoint, map[string]string{"api-key": key, "accept": "application/json"})
		if err != nil {
			return err
		}
		parsed, err := serviceIntelParseLeakIX(action, target, body, limit)
		if err != nil {
			return err
		}
		out = parsed
		return nil
	})
	if err != nil {
		return serviceIntelOut{}, err
	}
	return out, nil
}

func serviceIntelParseLeakIX(action, target string, body []byte, limit int) (serviceIntelOut, error) {
	items, err := serviceIntelJSONItems(body)
	if err != nil {
		return serviceIntelOut{}, errors.New("leakix returned a malformed response")
	}
	out := serviceIntelOut{Provider: "leakix", Action: action, Target: target, Sample: []map[string]any{}}
	for _, item := range items {
		if len(out.Sample) >= limit {
			break
		}
		record := map[string]any{}
		if event := serviceIntelText(item["event_type"]); event != "" {
			record["event_type"] = event
		}
		if host := serviceIntelText(item["host"]); host != "" {
			record["host"] = host
		}
		if ip := serviceIntelText(item["ip"]); ip != "" {
			record["ip"] = ip
		}
		if port := serviceIntelPort(item["port"]); port != nil {
			record["port"] = port
		}
		if protocol := serviceIntelText(item["protocol"]); protocol != "" {
			record["protocol"] = protocol
		}
		if severity := serviceIntelText(item["severity"]); severity != "" {
			record["severity"] = severity
		}
		if len(record) == 0 {
			continue
		}
		out.Sample = append(out.Sample, record)
	}
	if len(out.Sample) == 0 {
		out.Notes = append(out.Notes, "the upstream response carried no compact leak records")
	}
	out.Count = len(out.Sample)
	return out, nil
}

// --- netlas ---

type serviceIntelNetlasResponse struct {
	Count int              `json:"count"`
	Items []map[string]any `json:"items"`
}

func (s *Server) serviceIntelNetlas(ctx context.Context, target string, limit int, keys []string) (serviceIntelOut, error) {
	home := strings.TrimSuffix(serviceIntelNetlasBase, "/")
	query := target
	prefixed := false
	if !strings.Contains(query, ":") {
		domain, ok := serviceIntelDomainTarget(query)
		if !ok {
			return serviceIntelOut{}, errors.New("netlas needs a search query such as domain:example.com")
		}
		query = "domain:" + domain
		prefixed = true
	}
	out := serviceIntelOut{Provider: "netlas", Action: "search", Target: target, Sample: []map[string]any{}}
	// Only the domains endpoint is called: Netlas' /users/current response echoes
	// the account key, so it must never be fetched into this process.
	err := serviceIntelRotateKeys(keys, func(key string) error {
		endpoint := home + "/api/domains/?" + url.Values{"q": {query}, "apikey": {key}}.Encode()
		body, err := s.serviceIntelGet(ctx, "netlas", endpoint, nil)
		if err != nil {
			return err
		}
		parsed, err := serviceIntelParseNetlas(target, body, limit)
		if err != nil {
			return err
		}
		if prefixed {
			parsed.Notes = append(parsed.Notes, "query used: "+query)
		}
		out = parsed
		return nil
	})
	if err != nil {
		return serviceIntelOut{}, err
	}
	return out, nil
}

func serviceIntelParseNetlas(target string, body []byte, limit int) (serviceIntelOut, error) {
	var decoded serviceIntelNetlasResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return serviceIntelOut{}, errors.New("netlas returned a malformed response")
	}
	out := serviceIntelOut{Provider: "netlas", Action: "search", Target: target, Sample: []map[string]any{}}
	for _, item := range decoded.Items {
		if len(out.Sample) >= limit {
			break
		}
		data := item
		if nested, ok := item["data"].(map[string]any); ok {
			data = nested
		} else if nested, ok := item["_source"].(map[string]any); ok {
			data = nested
		}
		domain := strings.ToLower(serviceIntelText(data["domain"]))
		if domain == "" {
			continue
		}
		record := map[string]any{"domain": domain}
		if addresses := serviceIntelTextList(data["a"], 3); len(addresses) > 0 {
			record["a"] = addresses
		}
		out.Sample = append(out.Sample, record)
	}
	if decoded.Count > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("%d matches known", decoded.Count))
	}
	out.Count = len(out.Sample)
	return out, nil
}

// --- fofa ---

type serviceIntelFOFAResponse struct {
	Error   json.RawMessage `json:"error"`
	Size    int             `json:"size"`
	Results [][]any         `json:"results"`
}

// serviceIntelFOFAFailed reports whether FOFA signaled a failure. The account
// quota response carries a non-empty "error" (a string, or true alongside
// errmsg), which the tool maps to its own quota message.
func serviceIntelFOFAFailed(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false
	}
	var flag bool
	if json.Unmarshal(trimmed, &flag) == nil {
		return flag
	}
	var text string
	if json.Unmarshal(trimmed, &text) == nil {
		return strings.TrimSpace(text) != ""
	}
	return false
}

func (s *Server) serviceIntelFOFA(ctx context.Context, target string, limit int, keys []string) (serviceIntelOut, error) {
	email, key, ok := strings.Cut(keys[0], ":")
	email, key = strings.TrimSpace(email), strings.TrimSpace(key)
	if !ok || email == "" || key == "" {
		return serviceIntelOut{}, errors.New("fofa key must be in email:key form; set fofa_api_key in the instance settings")
	}
	home := strings.TrimSuffix(serviceIntelFOFABase, "/")
	endpoint := home + "/api/v1/search/all?" + url.Values{
		"email":   {email},
		"key":     {key},
		"qbase64": {base64.URLEncoding.EncodeToString([]byte(target))},
		"size":    {strconv.Itoa(limit)},
	}.Encode()
	body, err := s.serviceIntelGet(ctx, "fofa", endpoint, nil)
	if err != nil {
		return serviceIntelOut{}, err
	}
	return serviceIntelParseFOFA(target, body, limit)
}

func serviceIntelParseFOFA(target string, body []byte, limit int) (serviceIntelOut, error) {
	var decoded serviceIntelFOFAResponse
	if err := json.Unmarshal(body, &decoded); err != nil {
		return serviceIntelOut{}, errors.New("fofa returned a malformed response")
	}
	if serviceIntelFOFAFailed(decoded.Error) {
		return serviceIntelOut{}, errors.New("fofa query quota exhausted for this account")
	}
	out := serviceIntelOut{Provider: "fofa", Action: "search", Target: target, Sample: []map[string]any{}}
	for _, row := range decoded.Results {
		if len(out.Sample) >= limit {
			break
		}
		record := map[string]any{}
		if len(row) > 0 {
			if host := serviceIntelText(row[0]); host != "" {
				record["url"] = host
			}
		}
		if len(row) > 1 {
			if ip := serviceIntelText(row[1]); ip != "" {
				record["ip"] = ip
			}
		}
		if len(row) > 2 {
			if port := serviceIntelPort(row[2]); port != nil {
				record["port"] = port
			}
		}
		if len(record) == 0 {
			continue
		}
		out.Sample = append(out.Sample, record)
	}
	if decoded.Size > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("%d matches known", decoded.Size))
	}
	out.Count = len(out.Sample)
	return out, nil
}
