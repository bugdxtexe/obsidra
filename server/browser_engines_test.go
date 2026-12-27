package server

import (
	"strings"
	"testing"

	"obsidra/browser"
	pgdb "obsidra/db"
)

// A fresh deployment used to answer every browser_session open with "engine ...
// is not registered on this server". Configuration must change that: a
// deployment that names its engines registers them before any tool use, and a
// malformed configuration fails startup instead of surfacing later as a
// confusing launch error.

func TestBrowserEngineConfigParsesTheDeployment(t *testing.T) {
	t.Setenv(envBrowserEngines, "obscura-cdp, playwright-mcp")
	t.Setenv(envObscuraImage, "obscura@sha256:"+strings.Repeat("ab", 32))
	t.Setenv(envBrowserLeaseTTL, "45m")
	cfg, err := browserEngineConfigFromEnv("/data")
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if len(cfg.engines) != 2 || cfg.engines[0] != browser.ObscuraCDPEngine || cfg.engines[1] != browser.PlaywrightMCPEngine {
		t.Fatalf("engines = %v", cfg.engines)
	}
	if !cfg.docker {
		t.Fatal("an obscura-cdp engine runs as a container, so the deployment is docker-backed")
	}
	if cfg.leaseTTL.Minutes() != 45 {
		t.Fatalf("lease TTL = %s, want 45m", cfg.leaseTTL)
	}
	if !strings.HasSuffix(cfg.profilesRoot, "browser-profiles") {
		t.Fatalf("a profile root must be derived from the data dir, got %q", cfg.profilesRoot)
	}
}

func TestBrowserEngineConfigDefaultsToNoEngines(t *testing.T) {
	for _, key := range []string{envBrowserEngines, envObscuraImage, envObscuraEndpoint, envPlaywrightBinary, envBrowserNetwork, envBrowserProfiles, envBrowserLeaseTTL} {
		t.Setenv(key, "")
	}
	cfg, err := browserEngineConfigFromEnv("/data")
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if cfg.configured() {
		t.Fatalf("an unconfigured deployment must register no engine, got %v", cfg.engines)
	}
	if cfg.leaseTTL <= 0 {
		t.Fatal("an unconfigured deployment still bounds a lease's lifetime")
	}
}

func TestBrowserEngineConfigRejectsMalformedDeployments(t *testing.T) {
	digest := "obscura@sha256:" + strings.Repeat("ab", 32)
	cases := []struct {
		name    string
		engines string
		image   string
		ttl     string
		wantErr string
	}{
		{"unknown engine", "netscape", digest, "", envBrowserEngines},
		{"obscura without an image", "obscura-cdp", "", "", envObscuraImage},
		{"unpinned image", "obscura-cdp", "obscura:latest", "", envObscuraImage},
		{"bad ttl", "playwright-mcp", "", "soon", envBrowserLeaseTTL},
		{"negative ttl", "playwright-mcp", "", "-2h", envBrowserLeaseTTL},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envBrowserEngines, tc.engines)
			t.Setenv(envObscuraImage, tc.image)
			t.Setenv(envBrowserLeaseTTL, tc.ttl)
			t.Setenv(envPlaywrightBinary, "")
			_, err := browserEngineConfigFromEnv("/data")
			if err == nil {
				t.Fatalf("%s must be rejected", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("the error must name the offending field %q, got %v", tc.wantErr, err)
			}
		})
	}
}

// The end-to-end point: a configured deployment registers its engines, so the
// "not registered" error is gone for that engine and stays for any other.
func TestConfiguredDeploymentRegistersItsEngines(t *testing.T) {
	digest := "obscura@sha256:" + strings.Repeat("ab", 32)
	t.Setenv(envBrowserEngines, "obscura-cdp")
	t.Setenv(envObscuraImage, digest)
	t.Setenv(envBrowserNetwork, "")
	t.Setenv(envPlaywrightBinary, "")
	t.Setenv(envBrowserLeaseTTL, "")

	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	stack := m.browserSessionStackOf()
	if stack == nil {
		t.Fatal("the browser session stack must exist")
	}
	if _, registered := stack.engineNamed(browser.ObscuraCDPEngine); !registered {
		t.Fatal("a configured obscura-cdp deployment must register the engine")
	}
	if _, registered := stack.engineNamed(browser.PlaywrightMCPEngine); registered {
		t.Fatal("an engine the deployment did not name must not be registered")
	}
	// The unconfigured engine keeps the honest typed error.
	if _, registered := stack.engineNamed("playwright-mcp"); registered {
		t.Fatal("unexpected registration")
	}
}

func TestEngineEndpointLeavesLocalDockerDiscoveryToLauncher(t *testing.T) {
	lease := pgdb.BrowserLease{ID: 7}
	spec := browser.LaunchSpec{Port: 9222}
	if got := engineEndpoint("")(lease, spec); got != "" {
		t.Fatalf("engineEndpoint(no shared network) = %q, want empty so launcher-discovered endpoint is adopted", got)
	}
	if got := engineEndpoint("obsidra_default")(lease, spec); got != "http://obsidra-engine-7:9222" {
		t.Fatalf("engineEndpoint(shared network) = %q", got)
	}
}
