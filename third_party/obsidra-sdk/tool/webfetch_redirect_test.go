package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// Review finding p0-ua-09: the WebFetch URL policy was consulted once, for the
// first URL only, while Go's default redirect policy followed up to ten hops
// unchecked. A hostile page that answered 302 could therefore send the fetch to
// cloud metadata or an internal service the policy refuses when asked directly -
// proven against the real tool before this fix.

// fetchToolFor builds the real WebFetch tool with the given policy.
func fetchToolFor(policy func(string) error) CoreTool {
	// GD-11: URLPolicy now also arms the validating dialer, which would refuse
	// the loopback fixture IPs before redirect policy is exercised. These
	// tests target redirect policy, so they dial plainly via the seam.
	return NewWebFetch(WebFetchConfig{URLPolicy: policy, DialContext: (&net.Dialer{}).DialContext})
}

func TestWebFetchRefusesARedirectToABlockedHost(t *testing.T) {
	var internalHits atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHits.Add(1)
		_, _ = w.Write([]byte("SECRET-INTERNAL-BODY"))
	}))
	defer internal.Close()

	// The policy refuses the internal fixture's port and allows everything else.
	internalURL, err := url.Parse(internal.URL)
	if err != nil {
		t.Fatal(err)
	}
	policy := func(raw string) error {
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("invalid URL")
		}
		if u.Port() == internalURL.Port() {
			return fmt.Errorf("private address")
		}
		return nil
	}

	// The public page redirects to the refused host.
	public := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/metadata", http.StatusFound)
	}))
	defer public.Close()

	tool := fetchToolFor(policy)
	input, _ := json.Marshal(map[string]any{"url": public.URL + "/page"})
	result, err := tool.Call(context.Background(), input, &ToolContext{})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	text := result.Flatten()
	if internalHits.Load() != 0 {
		t.Fatalf("the refused redirect target was contacted %d time(s); body=%q", internalHits.Load(), text)
	}
	if strings.Contains(text, "SECRET-INTERNAL-BODY") {
		t.Fatalf("the internal body leaked into the tool result: %q", text)
	}
	if !strings.Contains(strings.ToLower(text), "refused") && !strings.Contains(strings.ToLower(text), "private") {
		t.Fatalf("the refusal must explain itself, got %q", text)
	}
}

func TestWebFetchStripsCustomHeadersOnACrossHostRedirect(t *testing.T) {
	var seen atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(map[string]string{
			"api-key":    r.Header.Get("X-Api-Key"),
			"user-agent": r.Header.Get("User-Agent"),
		})
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/final", http.StatusFound)
	}))
	defer redirector.Close()

	// The tool sets its own User-Agent and no custom headers; the header hygiene
	// is what matters here, so drive the client directly.
	client := newFetchClient(WebFetchConfig{})
	req, err := http.NewRequest(http.MethodGet, redirector.URL+"/start", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Api-Key", "secret-operator-key")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	defer resp.Body.Close()
	got, _ := seen.Load().(map[string]string)
	if got == nil {
		t.Fatal("the redirect target was never reached")
	}
	if got["api-key"] != "" {
		t.Fatalf("an operator header reached a different host: X-Api-Key=%q", got["api-key"])
	}
}

// The redirect cap must survive the custom policy: a redirect loop still ends.
func TestWebFetchKeepsTheRedirectCap(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, server.URL+"/again", http.StatusFound)
	}))
	defer server.Close()

	tool := fetchToolFor(func(string) error { return nil })
	input, _ := json.Marshal(map[string]any{"url": server.URL + "/loop"})
	result, err := tool.Call(context.Background(), input, &ToolContext{})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if text := result.Flatten(); !strings.Contains(strings.ToLower(text), "redirect") {
		t.Fatalf("a redirect loop must end with a redirect error, got %q", text)
	}
}
