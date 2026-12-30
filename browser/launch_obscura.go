package browser

import (
	"fmt"
	"strconv"
)

// The Obscura CDP engine runs as a digest-pinned container serving the Chrome
// DevTools protocol (browser/engine_capabilities.md records the probed
// contract: `serve --host 0.0.0.0 --port N`, an OBSCURA_CDP_TOKEN of at least
// 32 bytes that is mandatory for any non-loopback bind, a bearer-authenticated
// GET /json/version whose webSocketDebuggerUrl echoes the host the client
// dialed, and --allow-private-network defaulting to deny).
//
// The planner produces only the launch shape. Which lease earns which engine,
// and the endpoint the supervisor dials afterwards, are the manager's
// decisions; the bearer is minted per launch by the supervisor.

// ObscuraCDPEngine is the lease engine identifier for the CDP backend.
const ObscuraCDPEngine = "obscura-cdp"

// obscuraCDPPort is Obscura's own default CDP port.
const obscuraCDPPort = 9222

// ObscuraCDPConfig is the deployment shape of the Obscura CDP engine.
type ObscuraCDPConfig struct {
	// Image is the digest-pinned container reference (tags are refused: the
	// spec requires digest pinning so a rebuild cannot silently change the
	// engine).
	Image string
	// Port is the container's CDP port; 0 uses Obscura's default 9222.
	Port int
}

// ObscuraCDPLaunchPlanner implements LaunchPlanner for the Obscura CDP engine.
type ObscuraCDPLaunchPlanner struct {
	image string
	port  int
}

// NewObscuraCDPLaunchPlanner validates the deployment shape. A tag (or any
// reference without a sha256 digest) is refused here rather than at launch
// time, so a misconfigured server fails at startup.
func NewObscuraCDPLaunchPlanner(cfg ObscuraCDPConfig) (*ObscuraCDPLaunchPlanner, error) {
	if !dockerImageDigest.MatchString(cfg.Image) {
		return nil, fmt.Errorf("%w: %q", ErrDockerImageNotPinned, cfg.Image)
	}
	port := cfg.Port
	if port == 0 {
		port = obscuraCDPPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: obscura cdp port %d is outside 1-65535", ErrLaunchSpecInvalid, port)
	}
	return &ObscuraCDPLaunchPlanner{image: cfg.Image, port: port}, nil
}

// LaunchPlan renders the launch spec for one lease. The identity and egress
// policy come from the session config, so the engine and the supervisor cannot
// disagree about the user agent or the proxy:
//
//   - --user-agent carries the lease's user-agent policy (the backend also
//     overrides it per page over CDP; the launch flag keeps the engine's own
//     process identity consistent);
//   - --proxy carries the explicit egress proxy. Obscura does not inherit
//     HTTP_PROXY, and the launcher never passes ambient proxy variables;
//   - --allow-private-network is passed for an explicitly authorized private
//     target or whenever an explicit proxy is configured: Obscura's SSRF guard
//     also checks the proxy host, and the capture proxy is a private Docker
//     service (obsidra:8788 resolves to an RFC1918/ULA address);
//   - --allow-file-access is never passed: a CDP client must not be able to
//     read local files;
//   - --storage-dir points at the mounted per-lease profile when the launcher
//     mounts one (containerProfileDir), so cookies and storage state live in
//     the lease's own directory.
func (p *ObscuraCDPLaunchPlanner) LaunchPlan(cfg SessionConfig) LaunchSpec {
	args := []string{"serve", "--host", "0.0.0.0", "--port", strconv.Itoa(p.port)}
	// --stealth is Obscura's own stealth mode: a consistent browser fingerprint
	// (realistic hardwareConcurrency/deviceMemory values instead of the
	// headless-looking defaults) and, in the stealth build, the wreq TLS
	// fingerprint plus tracker blocklist. It is the backend's posture, not a
	// fingerprint override — this package injects no UA/header spoofing (see
	// identity_guard_test.go). The stealth HTTP client still honours
	// SSL_CERT_FILE/SSL_CERT_DIR (obscura-net wreq_client.rs), so the
	// capture-proxy CA in the lease env stays trusted.
	args = append(args, "--stealth")
	if cfg.UA != "" {
		args = append(args, "--user-agent", cfg.UA)
	}
	if cfg.Proxy != nil {
		args = append(args, "--proxy", cfg.Proxy.String())
		// Obscura applies its SSRF guard to the configured proxy host too.
		// Without this, the capture proxy hostname resolves to a private
		// Docker address and every browser navigation fails before reaching it.
		args = append(args, "--allow-private-network")
	}
	if cfg.AllowPrivateNetwork && cfg.Proxy == nil {
		// Direct (proxy-less) private-network access still requires the
		// explicit lab authorization; a proxy lease already needed the flag
		// above for proxy connectivity.
		args = append(args, "--allow-private-network")
	}
	if cfg.ProfilePath != "" {
		args = append(args, "--storage-dir", containerProfileDir)
	}
	return LaunchSpec{
		Engine: ObscuraCDPEngine,
		Image:  p.image,
		Args:   args,
		// The CDP bearer is the only environment entry; the docker launcher
		// stages it in a 0600 env-file so it never appears in the docker argv.
		Env:  []string{"OBSCURA_CDP_TOKEN=" + cfg.BearerCDP},
		Port: p.port,
	}
}
