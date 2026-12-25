package browser

import (
	"fmt"
	"net"
	"strconv"
	"sync"
)

// The Playwright MCP engine is the compatibility fallback: a local
// playwright-mcp process (the Dockerfile pins it; the seeded browser MCP row
// commands the same binary) serving MCP over SSE on a port we choose per
// lease. Unlike Obscura's CDP server it has NO authentication token, so the
// binding is the boundary: it listens on 127.0.0.1 only and nothing outside
// this host may reach it (browser/engine_capabilities.md).
//
// The planner renders only the launch shape. Per-lease port allocation and the
// endpoint the supervisor dials are the manager's decisions; Task 3 of the
// deployment plan wires them.

// PlaywrightMCPEngine is the lease engine identifier for the local Playwright
// MCP backend.
const PlaywrightMCPEngine = "playwright-mcp"

// PlaywrightMCPConfig is the deployment shape of the Playwright MCP engine.
type PlaywrightMCPConfig struct {
	// Command is the binary to run; empty uses the pinned global
	// "playwright-mcp" the image installs.
	Command string
	// Port is the SSE port to bind. 0 lets the planner use its default; the
	// server allocates per-lease ports in production.
	Port int
}

// defaultPlaywrightMCPPort is the preferred starting port for a per-lease
// allocation. Every live lease gets a distinct port: a lease-derived offset
// (ID % 1000) collided for IDs a thousand apart, and a fixed custom port
// collided for every lease.
const defaultPlaywrightMCPPort = 8931

// playwrightPortAllocator reserves a free loopback port per lease for the
// lifetime of the supervised session. Ports are probed with a real bind
// before being handed out, and released when the supervisor drops the lease.
type playwrightPortAllocator struct {
	mu      sync.Mutex
	byLease map[int64]int
	used    map[int]bool
}

var playwrightPorts = &playwrightPortAllocator{byLease: map[int64]int{}, used: map[int]bool{}}

// reservePlaywrightPort returns the lease's already-allocated port or picks a
// free loopback port, preferring the configured base and probing upward
// before falling back to an OS-assigned ephemeral port.
func reservePlaywrightPort(leaseID int64, preferred int) int {
	playwrightPorts.mu.Lock()
	defer playwrightPorts.mu.Unlock()
	if port, ok := playwrightPorts.byLease[leaseID]; ok {
		return port
	}
	for offset := 0; offset < 1000; offset++ {
		port := preferred + offset
		if port < 1 || port > 65535 {
			break
		}
		if playwrightPorts.used[port] || !playwrightPortFree(port) {
			continue
		}
		playwrightPorts.byLease[leaseID] = port
		playwrightPorts.used[port] = true
		return port
	}
	for attempt := 0; attempt < 100; attempt++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := listener.Addr().(*net.TCPAddr).Port
		_ = listener.Close()
		if playwrightPorts.used[port] {
			continue
		}
		playwrightPorts.byLease[leaseID] = port
		playwrightPorts.used[port] = true
		return port
	}
	// No free port could be observed; keep the preferred port so the engine
	// start surfaces the bind failure honestly instead of silently sharing.
	playwrightPorts.byLease[leaseID] = preferred
	playwrightPorts.used[preferred] = true
	return preferred
}

func playwrightPortFree(port int) bool {
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = listener.Close()
	return true
}

// releasePlaywrightPort frees a closed lease's port reservation. It is
// idempotent so both the session close path and supervisor unregister can
// call it.
func releasePlaywrightPort(leaseID int64) {
	playwrightPorts.mu.Lock()
	defer playwrightPorts.mu.Unlock()
	if port, ok := playwrightPorts.byLease[leaseID]; ok {
		delete(playwrightPorts.byLease, leaseID)
		delete(playwrightPorts.used, port)
	}
}

// PlaywrightMCPLaunchPlanner implements LaunchPlanner for the local Playwright
// MCP engine.
type PlaywrightMCPLaunchPlanner struct {
	command string
	port    int
}

// NewPlaywrightMCPLaunchPlanner validates the deployment shape.
func NewPlaywrightMCPLaunchPlanner(cfg PlaywrightMCPConfig) (*PlaywrightMCPLaunchPlanner, error) {
	command := cfg.Command
	if command == "" {
		command = PlaywrightMCPEngine
	}
	port := cfg.Port
	if port == 0 {
		port = defaultPlaywrightMCPPort
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("%w: playwright-mcp port %d is outside 1-65535", ErrLaunchSpecInvalid, port)
	}
	return &PlaywrightMCPLaunchPlanner{command: command, port: port}, nil
}

// LaunchPlan renders the launch spec for one lease.
//
//   - --host 127.0.0.1 is mandatory: the SSE server has no token, so a
//     non-loopback bind would expose browser control to the network.
//   - --user-agent carries the lease's identity policy (without it Playwright's
//     default announces HeadlessChrome, which the UA policy bans);
//   - --user-data-dir gives the lease its own profile, and --proxy-server the
//     explicit egress proxy; both also arrive as launch args because the engine
//     does not inherit ambient proxy variables;
//   - --ignore-https-errors travels with --proxy-server: the proxy re-signs TLS,
//     and a browser that does not accept that certificate loads no HTTPS page;
//   - --allow-unrestricted-file-access is never passed (file:// stays blocked
//     and filesystem access stays confined to the workspace roots).
func (p *PlaywrightMCPLaunchPlanner) LaunchPlan(cfg SessionConfig) LaunchSpec {
	// Every lease gets its own SSE port from the allocator. The supervisor
	// keeps the LaunchSpec for restarts, so a restarted lease reuses its
	// allocated port; a closed lease releases its reservation.
	port := p.port
	if cfg.Lease.ID > 0 {
		port = reservePlaywrightPort(cfg.Lease.ID, p.port)
	}
	args := []string{
		"--host", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--headless",
		// The release container runs as root, where Chromium's sandbox cannot
		// initialize.
		"--no-sandbox",
	}
	if cfg.UA != "" {
		args = append(args, "--user-agent", cfg.UA)
	}
	if cfg.ProfilePath != "" {
		args = append(args, "--user-data-dir", cfg.ProfilePath)
	}
	if cfg.Proxy != nil {
		args = append(args, "--proxy-server", cfg.Proxy.String())
		// The egress proxy re-signs TLS with a CA of its own, and Chromium reads neither
		// NODE_EXTRA_CA_CERTS nor SSL_CERT_FILE for page requests. Measured against the pinned
		// Playwright: the same page fails with net::ERR_CERT_AUTHORITY_INVALID without this flag
		// and returns 200 with it. The proxy is ours and the traffic is the evidence, so accepting
		// its certificate is the point rather than a compromise.
		args = append(args, "--ignore-https-errors")
	}
	return LaunchSpec{
		Engine:  PlaywrightMCPEngine,
		Command: p.command,
		Args:    args,
		// No environment: the local launcher hands an engine only the
		// allowlisted process basics, and this engine needs nothing else.
		WorkDir: cfg.ProfilePath,
		Port:    port,
	}
}
