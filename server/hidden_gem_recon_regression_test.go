package server

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"obsidra/db"
)

// TestNaabuPortScanForcesTCPConnectInDocker reproduces the silent naabu failure
// in the unprivileged container: default SYN scans need CAP_NET_RAW, so the
// invocation must force a TCP connect scan.
func TestNaabuPortScanForcesTCPConnectInDocker(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell fixture")
	}
	dir := t.TempDir()
	naabu := filepath.Join(dir, "naabu")
	script := `#!/bin/sh
found=0
prev=""
for arg in "$@"; do
  if [ "$prev" = "-scan-type" ] && [ "$arg" = "c" ]; then found=1; fi
  prev="$arg"
done
if [ "$found" -ne 1 ]; then exit 2; fi
printf '127.0.0.1:8080\n'
`
	if err := os.WriteFile(naabu, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	// C: 3s was flaky under full-suite load (the call also dials TLS SAN
	// extraction for 127.0.0.1:443 under the same ctx, and PATH is
	// process-global while other tests exec subprocesses). The fake naabu
	// itself is instant; the budget only needs to stop host starvation from
	// looking like a scan failure. Standalone this runs in ~0.3s.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := (&Server{}).reconActionPortsAndTLS(ctx, 0, []string{"127.0.0.1"}, "8080")
	if err != nil {
		t.Fatal(err)
	}
	ports, _ := out["open_host_ports"].([]string)
	if len(ports) != 1 || ports[0] != "127.0.0.1:8080" {
		t.Fatalf("naabu connect scan result = %v, want [127.0.0.1:8080]", ports)
	}
}

// TestPermuteDoesNotPassWildcardDomainFlagToStdinDNSX pins the zero-result
// regression: dnsx -wd is wordlist-mode-only and silently returns nothing when
// candidates are streamed over stdin.
func TestPermuteDoesNotPassWildcardDomainFlagToStdinDNSX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX shell fixture")
	}
	dir := t.TempDir()
	dnsx := filepath.Join(dir, "dnsx")
	script := `#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "-wd" ]; then exit 0; fi
done
printf '%s\n' '{"host":"api.example.invalid","a":["203.0.113.10"]}'
`
	if err := os.WriteFile(dnsx, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := (&Server{}).reconActionPermute(ctx, 0, "example.invalid", nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	live, _ := out["novel_live_hosts"].([]dnsxRecord)
	if len(live) != 1 || live[0].Host != "api.example.invalid" {
		t.Fatalf("dnsx live hosts = %+v, want api.example.invalid", live)
	}
}

// TestVhostProbeClientAllowsBareIPCertificatesAndSetsPerHostSNI verifies the
// narrow TLS exception used only by authorized vhost probing. Normal workbench
// requests keep strict certificate verification.
func TestVhostProbeClientAllowsBareIPCertificatesAndSetsPerHostSNI(t *testing.T) {
	sni := make(chan string, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("vhost:" + r.Host))
	}))
	srv.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case sni <- hello.ServerName:
			default:
			}
			return nil, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()

	base := &http.Client{Transport: &http.Transport{}}
	client := newVhostProbeHTTPClient(base, "admin.example.test")
	fp, _, err := probeVhostOne(context.Background(), client, srv.URL, "admin.example.test", "")
	if err != nil {
		t.Fatalf("bare-IP vhost TLS probe must tolerate an origin certificate: %v", err)
	}
	if fp.Status != http.StatusOK {
		t.Fatalf("probe status = %d, want 200", fp.Status)
	}
	select {
	case got := <-sni:
		if got != "admin.example.test" {
			t.Fatalf("TLS SNI = %q, want admin.example.test", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TLS server did not observe ClientHello SNI")
	}
}

type fakeReconAssetStore struct {
	allowed map[string]bool
	subs    []db.UpsertSubdomainReq
	svcs    []db.UpsertHTTPServiceReq
}

func (f *fakeReconAssetStore) TaskAllowsHostAuthorized(_ int64, host string) (bool, error) {
	return f.allowed[host], nil
}

func (f *fakeReconAssetStore) UpsertSubdomain(req db.UpsertSubdomainReq) (int64, error) {
	f.subs = append(f.subs, req)
	return int64(len(f.subs)), nil
}

func (f *fakeReconAssetStore) UpsertHTTPService(req db.UpsertHTTPServiceReq) (int64, error) {
	f.svcs = append(f.svcs, req)
	return int64(len(f.svcs)), nil
}

func TestAutoPersistReconSubdomainsWritesAllUniqueAuthorizedHosts(t *testing.T) {
	store := &fakeReconAssetStore{allowed: map[string]bool{
		"api.example.test":      true,
		"admin.example.test":    true,
		"unrelated.example.net": false,
	}}
	n := autoPersistReconSubdomains(store, 42, []reconSubdomainObservation{
		{Host: "API.Example.Test.", RecordType: "A", RecordValue: []string{"203.0.113.10"}},
		{Host: "api.example.test", RecordType: "A", RecordValue: []string{"203.0.113.10"}},
		{Host: "admin.example.test", RecordType: "CNAME", RecordValue: []string{"edge.example.net"}},
		{Host: "unrelated.example.net", RecordType: "A", RecordValue: []string{"198.51.100.4"}},
		{Host: "198.51.100.4"},
	})
	if n != 2 || len(store.subs) != 2 {
		t.Fatalf("persisted = %d (%d writes), want 2", n, len(store.subs))
	}
	if got := store.subs[0]; got.Domain != "api.example.test" || got.TaskID != 42 || got.RecordType != "A" {
		t.Fatalf("first persisted subdomain = %+v", got)
	}
	if got := store.subs[1]; got.Domain != "admin.example.test" || got.RecordType != "CNAME" {
		t.Fatalf("second persisted subdomain = %+v", got)
	}
}

func TestAutoPersistReconServicesKeepsStatusMetadata(t *testing.T) {
	store := &fakeReconAssetStore{allowed: map[string]bool{"stg.example.test": true, "other.example.net": false}}
	status := 200
	length := int64(3400)
	n := autoPersistReconHTTPServices(store, 43, []reconServiceObservation{{
		URL:           "https://stg.example.test:8443",
		StatusCode:    &status,
		ContentLength: &length,
		PageTitle:     "Swagger UI - Internal B2B",
		Technologies:  []string{"Apache-Coyote/1.1"},
	}, {
		URL:        "https://other.example.net/",
		StatusCode: &status,
	}})
	if n != 1 || len(store.svcs) != 1 {
		t.Fatalf("persisted = %d (%d writes), want 1", n, len(store.svcs))
	}
	got := store.svcs[0]
	if got.URL != "https://stg.example.test:8443" || got.TaskID != 43 || got.PageTitle == "" || got.StatusCode == nil || *got.StatusCode != 200 {
		t.Fatalf("persisted service = %+v", got)
	}
}
