package server

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"obsidra/browser"
	pgdb "obsidra/db"
)

// Engine deployment configuration.
//
// Phase 3b makes the browser engines reachable from a real server start. The
// deployment states which engines exist, and the server registers them before
// the first browser_session use; without configuration the honest typed error
// ("engine ... is not registered on this server") remains, and it is now true.
//
// The keys are environment variables so a container deployment configures them
// declaratively:
//
//	OBSIDRA_BROWSER_ENGINES   comma list: obscura-cdp, playwright-mcp
//	OBSIDRA_OBSCURA_IMAGE     digest-pinned image (required for obscura-cdp)
//	OBSIDRA_OBSCURA_ENDPOINT  optional; the per-lease endpoint is derived
//	OBSIDRA_PLAYWRIGHT_MCP    binary path (default: playwright-mcp)
//	OBSIDRA_BROWSER_NETWORK   docker network to join (default: publish loopback)
//	OBSIDRA_BROWSER_PROFILES  host dir for per-lease engine profiles
//	OBSIDRA_BROWSER_LEASE_TTL lease lifetime (default 2h)
//
// No key carries a secret: the session bearers are minted per launch.
const (
	envBrowserEngines        = "OBSIDRA_BROWSER_ENGINES"
	envObscuraImage          = "OBSIDRA_OBSCURA_IMAGE"
	envObscuraEndpoint       = "OBSIDRA_OBSCURA_ENDPOINT"
	envPlaywrightBinary      = "OBSIDRA_PLAYWRIGHT_MCP"
	envBrowserNetwork        = "OBSIDRA_BROWSER_NETWORK"
	envBrowserProfiles       = "OBSIDRA_BROWSER_PROFILES"
	envBrowserLeaseTTL       = "OBSIDRA_BROWSER_LEASE_TTL"
	envBrowserProxy          = "OBSIDRA_BROWSER_PROXY"
	envBrowserCA             = "OBSIDRA_BROWSER_CA"
	envBrowserProfilesVolume = "OBSIDRA_BROWSER_PROFILE_VOLUME"
	envBrowserProfileSubdir  = "OBSIDRA_BROWSER_PROFILE_SUBDIR"
	envBrowserCAVolume       = "OBSIDRA_BROWSER_CA_VOLUME"
	envBrowserCASubPath      = "OBSIDRA_BROWSER_CA_SUBPATH"

	// defaultBrowserLeaseTTL bounds a lease unless the deployment says
	// otherwise; a lease that is never closed still expires and is reaped.
	defaultBrowserLeaseTTL = 2 * time.Hour
)

// browserEngineConfig is the validated deployment shape of the engines.
type browserEngineConfig struct {
	engines       []string
	obscuraImage  string
	obscuraURL    string
	playwrightBin string
	network       string
	profilesRoot  string
	// captureProxy overrides the capture-proxy URL handed to container engines:
	// inside the engine container 127.0.0.1 is not the Obsidra server, so the
	// deployment names the service address (e.g. http://obsidra:8788).
	captureProxy string
	// caCertPath is the capture CA path. With caVolume it is the server-side path
	// inside the named data volume; without it, a host path for a bind mount.
	caCertPath     string
	profilesVolume string
	profileSubdir  string
	caVolume       string
	caSubPath      string
	leaseTTL       time.Duration
	docker         bool
}

// configured reports whether any engine is configured.
func (c browserEngineConfig) configured() bool { return len(c.engines) > 0 }

// browserEngineConfigFromEnv reads and validates the deployment configuration.
// A malformed value fails startup with the field named, rather than surfacing
// later as a confusing launch error.
func browserEngineConfigFromEnv(dataDir string) (browserEngineConfig, error) {
	cfg := browserEngineConfig{
		obscuraImage:   strings.TrimSpace(os.Getenv(envObscuraImage)),
		obscuraURL:     strings.TrimSpace(os.Getenv(envObscuraEndpoint)),
		playwrightBin:  strings.TrimSpace(os.Getenv(envPlaywrightBinary)),
		network:        strings.TrimSpace(os.Getenv(envBrowserNetwork)),
		profilesRoot:   strings.TrimSpace(os.Getenv(envBrowserProfiles)),
		leaseTTL:       defaultBrowserLeaseTTL,
		captureProxy:   strings.TrimSpace(os.Getenv(envBrowserProxy)),
		caCertPath:     strings.TrimSpace(os.Getenv(envBrowserCA)),
		profilesVolume: strings.TrimSpace(os.Getenv(envBrowserProfilesVolume)),
		profileSubdir:  strings.TrimSpace(os.Getenv(envBrowserProfileSubdir)),
		caVolume:       strings.TrimSpace(os.Getenv(envBrowserCAVolume)),
		caSubPath:      strings.TrimSpace(os.Getenv(envBrowserCASubPath)),
	}
	for _, name := range strings.Split(os.Getenv(envBrowserEngines), ",") {
		if name = strings.TrimSpace(name); name != "" {
			cfg.engines = append(cfg.engines, name)
		}
	}
	if raw := strings.TrimSpace(os.Getenv(envBrowserLeaseTTL)); raw != "" {
		ttl, err := time.ParseDuration(raw)
		if err != nil || ttl <= 0 {
			return cfg, fmt.Errorf("%s must be a positive Go duration (for example 2h), got %q", envBrowserLeaseTTL, raw)
		}
		cfg.leaseTTL = ttl
	}
	for _, engine := range cfg.engines {
		switch engine {
		case browser.ObscuraCDPEngine:
			if cfg.obscuraImage == "" {
				return cfg, fmt.Errorf("%s lists %s but %s is not set", envBrowserEngines, engine, envObscuraImage)
			}
			if !browser.DigestPinned(cfg.obscuraImage) {
				return cfg, fmt.Errorf("%s must be pinned by sha256 digest (name@sha256:<64 hex>), got %q", envObscuraImage, cfg.obscuraImage)
			}
			cfg.docker = true
		case browser.PlaywrightMCPEngine:
			// A local process engine; no image needed.
		default:
			return cfg, fmt.Errorf("%s names unknown engine %q (known: %s, %s)",
				envBrowserEngines, engine, browser.ObscuraCDPEngine, browser.PlaywrightMCPEngine)
		}
	}
	if cfg.captureProxy != "" {
		u, err := url.Parse(cfg.captureProxy)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return cfg, fmt.Errorf("%s must be an http(s) URL, got %q", envBrowserProxy, cfg.captureProxy)
		}
	}
	if cfg.profilesRoot == "" && dataDir != "" {
		cfg.profilesRoot = filepath.Join(dataDir, "data", "protected", "browser-profiles")
	}
	return cfg, nil
}

// registerConfiguredEngines registers every configured engine on the manager,
// so browser_session open can plan and launch it. Called before the session
// stack starts; a later registration is refused by the manager.
func (m *Manager) registerConfiguredEngines(cfg browserEngineConfig) error {
	if !cfg.configured() {
		return nil
	}
	for _, engine := range cfg.engines {
		var backend browser.Backend
		var err error
		switch engine {
		case browser.ObscuraCDPEngine:
			// The CDP backend's own endpoint is a fallback only: the supervisor
			// derives the per-lease endpoint from the launch plan.
			endpoint := cfg.obscuraURL
			if endpoint == "" {
				endpoint = "http://127.0.0.1:9222"
			}
			backend, err = browser.NewObscuraCDPEngine(endpoint, browser.ObscuraCDPConfig{Image: cfg.obscuraImage})
		case browser.PlaywrightMCPEngine:
			backend, err = browser.NewPlaywrightMCPEngine("http://127.0.0.1:8931", cfg.profilesRoot, browser.PlaywrightMCPConfig{Command: cfg.playwrightBin})
		}
		if err != nil {
			return fmt.Errorf("register browser engine %s: %w", engine, err)
		}
		if err := m.registerBrowserEngine(backend); err != nil {
			return err
		}
	}
	return nil
}

// browserLauncherFor returns the launcher for the configured deployment: the
// docker CLI when a container engine is configured, else the local launcher.
func (m *Manager) browserLauncherFor(cfg browserEngineConfig) browser.Launcher {
	if cfg.docker {
		return browser.NewDockerCLILauncher(browser.DockerLaunchConfig{
			Network:             cfg.network,
			ProfilesRoot:        cfg.profilesRoot,
			ProfilesVolume:      cfg.profilesVolume,
			ProfileVolumeSubdir: cfg.profileSubdir,
			Memory:              "2g",
			CPUs:                "2",
			PidsLimit:           512,
			CACertPath:          cfg.caCertPath,
			CAVolume:            cfg.caVolume,
			CASubPath:           cfg.caSubPath,
		})
	}
	return browser.NewLocalProcessLauncher()
}

// engineEndpoint derives the per-lease control endpoint. With a shared docker
// network the server dials the engine container by name; a locally launched
// engine is reached on loopback. Both use the port the launch plan chose.
func engineEndpoint(network string) func(lease pgdb.BrowserLease, spec browser.LaunchSpec) string {
	return func(lease pgdb.BrowserLease, spec browser.LaunchSpec) string {
		port := spec.Port
		if port == 0 {
			return ""
		}
		if network != "" {
			return fmt.Sprintf("http://obsidra-engine-%d:%d", lease.ID, port)
		}
		// With no shared Docker network the container launcher publishes an
		// ephemeral loopback port and reports the real endpoint via
		// LiveProcess.Endpoint(); leave cfg.Endpoint empty so the supervisor
		// adopts that discovered endpoint instead of dialing the container's
		// internal default port on the host. Local process engines keep their
		// backend default endpoint when this is empty.
		return ""
	}
}

// leaseAllowsPrivateNetwork reports whether a lease may reach private
// networks. Only an explicit lab authorization qualifies; no agent-controlled
// input can grant it, so a hostile page cannot talk the engine into scanning
// the operator's network.
func leaseAllowsPrivateNetwork(lease pgdb.BrowserLease) bool {
	return strings.EqualFold(strings.TrimSpace(lease.ProxyPolicy), "lab")
}

// browserLeaseExpiry converts the configured TTL into the expiry a lease row
// stores, so an abandoned lease still expires and is reaped.
func browserLeaseExpiry(now time.Time, ttl time.Duration) *time.Time {
	expiry := now.Add(ttl)
	return &expiry
}

// browserLeaseTTL is the configured lease lifetime, defaulting when no engine
// configuration was supplied (a lease opened before engines exist still gets a
// bounded lifetime).
func (m *Manager) browserLeaseTTL() time.Duration {
	if m != nil && m.browserCfg.leaseTTL > 0 {
		return m.browserCfg.leaseTTL
	}
	return defaultBrowserLeaseTTL
}
