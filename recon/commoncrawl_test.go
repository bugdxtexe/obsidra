package recon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The Common Crawl collection changes regularly; selection must pick the
// newest CC-MAIN-YYYY-WW entry rather than trusting list order or a pinned
// 2025 collection.
func TestSelectCommonCrawlIndexPicksNewestCollection(t *testing.T) {
	root, _ := url.Parse("https://index.commoncrawl.org/")
	body := []byte(`[
		{"id":"CC-MAIN-2025-30","name":"CC-MAIN-2025-30","cdx-api":"https://index.commoncrawl.org/CC-MAIN-2025-30-index"},
		{"id":"CC-MAIN-2026-04","name":"CC-MAIN-2026-04","cdx-api":"https://index.commoncrawl.org/CC-MAIN-2026-04-index"},
		{"id":"CC-MAIN-2025-51","name":"CC-MAIN-2025-51","cdx-api":"https://index.commoncrawl.org/CC-MAIN-2025-51-index"},
		{"id":"not-a-collection","cdx-api":"https://index.commoncrawl.org/not-a-collection-index"}
	]`)
	got, err := selectCommonCrawlIndex(body, root)
	if err != nil {
		t.Fatal(err)
	}
	const want = "https://index.commoncrawl.org/CC-MAIN-2026-04-index"
	if got.String() != want {
		t.Fatalf("selected index = %q, want %q", got.String(), want)
	}
}

// A cdx-api field from the untrusted collinfo body must not move the query to
// another origin. The collection ID is validated and the URL is rebuilt from
// the configured root instead.
func TestSelectCommonCrawlIndexIgnoresForeignCDXAPI(t *testing.T) {
	root, _ := url.Parse("https://index.commoncrawl.org/")
	body := []byte(`[
		{"id":"CC-MAIN-2026-04","cdx-api":"https://evil.attacker.test/CC-MAIN-2026-04-index"},
		{"id":"CC-MAIN-2026-03","cdx-api":"http://index.commoncrawl.org/CC-MAIN-2026-03-index"}
	]`)
	got, err := selectCommonCrawlIndex(body, root)
	if err != nil {
		t.Fatal(err)
	}
	const want = "https://index.commoncrawl.org/CC-MAIN-2026-04-index"
	if got.String() != want {
		t.Fatalf("selected index = %q, want %q (foreign/scheme-mismatched cdx-api ignored)", got.String(), want)
	}
}

func TestResolveCommonCrawlIndexFetchesCollInfo(t *testing.T) {
	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if r.URL.Path != "/collinfo.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `[
			{"id":"CC-MAIN-2025-30","cdx-api":"`+serverURL(r)+`/CC-MAIN-2025-30-index"},
			{"id":"CC-MAIN-2026-07","cdx-api":"`+serverURL(r)+`/CC-MAIN-2026-07-index"}
		]`)
	}))
	defer server.Close()
	root, _ := url.Parse(server.URL + "/")
	got, err := resolveCommonCrawlIndex(context.Background(), server.Client(), root)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/collinfo.json" {
		t.Fatalf("collinfo path = %q, want /collinfo.json", gotPath)
	}
	want := server.URL + "/CC-MAIN-2026-07-index"
	if got.String() != want {
		t.Fatalf("resolved index = %q, want %q", got.String(), want)
	}
}

func TestResolveCommonCrawlIndexRejectsMalformedCollInfo(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"not":"an array"}`)
	}))
	defer server.Close()
	root, _ := url.Parse(server.URL + "/")
	if _, err := resolveCommonCrawlIndex(context.Background(), server.Client(), root); err == nil {
		t.Fatal("malformed collinfo must return an error so the caller can fall back")
	}
}

func TestFallbackCommonCrawlIndexURL(t *testing.T) {
	root, _ := url.Parse("https://index.commoncrawl.org/")
	got := fallbackCommonCrawlIndexURL(root)
	if got.Hostname() != "index.commoncrawl.org" || !strings.HasSuffix(got.Path, "-index") {
		t.Fatalf("fallback index = %q", got.String())
	}
	if !strings.Contains(got.Path, fallbackCommonCrawlCollection) {
		t.Fatalf("fallback index = %q, want collection %s", got.String(), fallbackCommonCrawlCollection)
	}
}

func serverURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}
