package server

import (
	"context"
	"log"
	"os"
	"strings"
	"sync"

	"obsidra/db"
)

// The adb server that owns the cloud-device SSH tunnels and local emulators is
// the one inside the device-agent, not the host's own adb server. The
// container-wide ADB_SERVER_SOCKET env is only a deployment default: when the
// device-agent's adb server is published on another host port (for example
// because the host's adb already owns :5037), the default points at a
// different adb server that does not know the tunnel serials. The device-agent
// advertises the endpoint it actually uses in /health and /ensure; Obsidra
// adopts it process-wide so every adb child (Obsidra's own commands and the
// mobile MCP server) targets the same adb server.
const defaultADBServerSocket = "tcp:host.docker.internal:5037"

var (
	adbServerMu       sync.RWMutex
	adbServerOverride string // canonical "tcp:host:port" advertised by the device-agent
)

// mcpConnectEnv is the env map one stdio MCP server is spawned with. The mobile
// MCP server's seeded row pins ADB_SERVER_SOCKET to the deployment default;
// once the device-agent advertises the adb server it actually uses, the spawned
// process must inherit that endpoint instead of the stale seed.
func mcpConnectEnv(m *db.MCPServer) map[string]string {
	env := jsonStrMap(m.Env)
	if m != nil && m.Name == mobileMCPName {
		if sock := effectiveADBServerSocket(); sock != "" {
			env["ADB_SERVER_SOCKET"] = sock
		}
	}
	return env
}

// normalizeADBServerSocket returns a canonical "tcp:host:port" adb socket, or
// "" when raw is empty.
func normalizeADBServerSocket(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "tcp:") {
		return s
	}
	return "tcp:" + s
}

// noteDeviceAgentADBServerSocket records the adb server endpoint advertised by
// the device-agent. It reports whether the effective endpoint changed.
func noteDeviceAgentADBServerSocket(raw string) bool {
	s := normalizeADBServerSocket(raw)
	if s == "" {
		return false
	}
	adbServerMu.Lock()
	changed := adbServerOverride != s
	adbServerOverride = s
	adbServerMu.Unlock()
	if !changed {
		return false
	}
	// Child adb processes inherit os.Environ() (exec.Command with a nil Env), and
	// parseADBServerAddr reads the env: both must see the advertised endpoint.
	_ = os.Setenv("ADB_SERVER_SOCKET", s)
	log.Printf("[mobile] device-agent advertised adb server %s; adb now targets it", s)
	return true
}

// effectiveADBServerSocket returns the adb server socket adb clients should
// use: the endpoint advertised by the device-agent when known, else the process
// ADB_SERVER_SOCKET env, else "".
func effectiveADBServerSocket() string {
	adbServerMu.RLock()
	o := adbServerOverride
	adbServerMu.RUnlock()
	if o != "" {
		return o
	}
	return normalizeADBServerSocket(os.Getenv("ADB_SERVER_SOCKET"))
}

// noteDeviceAgentADBServerSocketFromMap applies the adb endpoint advertised in
// a device-agent JSON response (health or ensure payload).
func noteDeviceAgentADBServerSocketFromMap(m map[string]any) {
	if m == nil {
		return
	}
	if v, ok := m["adb_server_socket"].(string); ok {
		noteDeviceAgentADBServerSocket(v)
	}
}

// syncDeviceAgentADBSocket learns the adb endpoint from the device-agent at
// startup so adb children (Obsidra tools and the spawned mobile MCP server)
// target the right adb server before the first mobile call.
func (s *Server) syncDeviceAgentADBSocket(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if v, _, err := s.m.pg.GetSetting(settingMobileADBServerSocket); err == nil && strings.TrimSpace(v) != "" {
		noteDeviceAgentADBServerSocket(v)
	}
	health, err := s.fetchMobileDeviceAgentHealth(ctx)
	if err != nil {
		return
	}
	if v, _ := health["adb_server_socket"].(string); strings.TrimSpace(v) != "" {
		s.rememberDeviceAgentADBSocket(v)
	}
}

// rememberDeviceAgentADBSocket adopts the advertised adb endpoint and persists
// it so a restart remembers it until the device-agent answers again.
func (s *Server) rememberDeviceAgentADBSocket(raw string) {
	sock := normalizeADBServerSocket(raw)
	if sock == "" {
		return
	}
	noteDeviceAgentADBServerSocket(sock)
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if cur, _, err := s.m.pg.GetSetting(settingMobileADBServerSocket); err == nil && strings.TrimSpace(cur) == sock {
		return
	}
	if err := s.m.pg.SetSetting(settingMobileADBServerSocket, sock); err != nil {
		log.Printf("[mobile] persist advertised adb server failed: %v", err)
	}
}
