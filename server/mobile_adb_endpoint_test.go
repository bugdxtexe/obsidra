package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"obsidra/db"
)

// resetADBServerOverride clears the process-wide device-agent adb endpoint
// override so one test's advertisement cannot leak into another.
func resetADBServerOverride(t *testing.T) {
	t.Helper()
	clear := func() {
		adbServerMu.Lock()
		adbServerOverride = ""
		adbServerMu.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

// TestNoteDeviceAgentADBServerSocketOverridesADBEnv: the device-agent runs the
// adb server that owns the cloud-device SSH tunnels. The container-wide
// ADB_SERVER_SOCKET is only a deployment default and can point at a different
// adb server (e.g. the host's own adb when the device-agent's adb server is
// published on another port). The advertised endpoint must win, and must reach
// the process environment so child adb processes (and the mobile MCP server)
// inherit it.
func TestNoteDeviceAgentADBServerSocketOverridesADBEnv(t *testing.T) {
	resetADBServerOverride(t)
	t.Setenv("ADB_SERVER_SOCKET", "tcp:host.docker.internal:5037")
	if got := parseADBServerAddr(); got != "host.docker.internal:5037" {
		t.Fatalf("baseline parseADBServerAddr = %q", got)
	}
	if !noteDeviceAgentADBServerSocket("host.docker.internal:15037") {
		t.Fatal("first advertisement should report a change")
	}
	if got := parseADBServerAddr(); got != "host.docker.internal:15037" {
		t.Fatalf("parseADBServerAddr after advertisement = %q, want host.docker.internal:15037", got)
	}
	if got := effectiveADBServerSocket(); got != "tcp:host.docker.internal:15037" {
		t.Fatalf("effectiveADBServerSocket = %q, want tcp:host.docker.internal:15037", got)
	}
	if got := os.Getenv("ADB_SERVER_SOCKET"); got != "tcp:host.docker.internal:15037" {
		t.Fatalf("ADB_SERVER_SOCKET env = %q, want the advertised socket (child adb processes inherit it)", got)
	}
	if noteDeviceAgentADBServerSocket("tcp:host.docker.internal:15037") {
		t.Fatal("re-advertising the same endpoint must not report a change")
	}
	if noteDeviceAgentADBServerSocket("") {
		t.Fatal("an empty advertisement must be ignored")
	}
	if got := parseADBServerAddr(); got != "host.docker.internal:15037" {
		t.Fatalf("empty advertisement must not reset the endpoint, got %q", got)
	}
}

// TestCallDeviceAgentEnsureLearnsADBServerSocket: the /ensure response carries
// the adb server endpoint the device-agent itself uses; Obsidra must adopt it
// before running any adb command against the serial it just got back.
func TestCallDeviceAgentEnsureLearnsADBServerSocket(t *testing.T) {
	resetADBServerOverride(t)
	t.Setenv("ADB_SERVER_SOCKET", "tcp:host.docker.internal:5037")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true,"serial":"localhost:57611","device_type":"cloud_real","device_id":"ACP6B19K21KOJ0C7","adb_server_socket":"tcp:host.docker.internal:15037"}`)
	}))
	defer srv.Close()
	out, status, _, err := callDeviceAgentEnsure(context.Background(), srv.URL, "tok", mobileDeviceRequest{Prefer: "cloud"})
	if err != nil || status != http.StatusOK || !out.OK {
		t.Fatalf("ensure: out=%+v status=%d err=%v", out, status, err)
	}
	if out.ADBServerSocket != "tcp:host.docker.internal:15037" {
		t.Fatalf("ensure response adb_server_socket = %q", out.ADBServerSocket)
	}
	if got := parseADBServerAddr(); got != "host.docker.internal:15037" {
		t.Fatalf("parseADBServerAddr after ensure = %q, want the advertised endpoint", got)
	}
}

// TestMCPConnectEnvPinsAdvertisedADBSocketForMobileServer: the seeded mobile
// MCP row pins ADB_SERVER_SOCKET=tcp:host.docker.internal:5037. When the
// device-agent advertises a different adb endpoint, the spawned mcp-server-mobile
// process must inherit the advertised one instead of the stale seed.
func TestMCPConnectEnvPinsAdvertisedADBSocketForMobileServer(t *testing.T) {
	resetADBServerOverride(t)
	t.Setenv("ADB_SERVER_SOCKET", "tcp:host.docker.internal:5037")
	noteDeviceAgentADBServerSocket("tcp:host.docker.internal:15037")
	mobile := &db.MCPServer{Name: mobileMCPName, Env: []byte(`{"ADB_SERVER_SOCKET":"tcp:host.docker.internal:5037","MOBILEMCP_LEGACY_ROBOT":"1"}`)}
	env := mcpConnectEnv(mobile)
	if env["ADB_SERVER_SOCKET"] != "tcp:host.docker.internal:15037" {
		t.Fatalf("mobile MCP env ADB_SERVER_SOCKET = %q, want the advertised endpoint", env["ADB_SERVER_SOCKET"])
	}
	if env["MOBILEMCP_LEGACY_ROBOT"] != "1" {
		t.Fatalf("other env vars must be preserved: %v", env)
	}
	other := &db.MCPServer{Name: "hexbrain", Env: []byte(`{"ADB_SERVER_SOCKET":"tcp:keep:1"}`)}
	if got := mcpConnectEnv(other)["ADB_SERVER_SOCKET"]; got != "tcp:keep:1" {
		t.Fatalf("non-mobile MCP env must be untouched, got %q", got)
	}
}

// TestMobileMCPEnvSeedsAdvertisedADBSocket: a newly seeded (or upgraded) mobile
// MCP row uses the endpoint the device-agent advertised, not a hardcoded 5037.
func TestMobileMCPEnvSeedsAdvertisedADBSocket(t *testing.T) {
	resetADBServerOverride(t)
	t.Setenv("ADB_SERVER_SOCKET", "tcp:host.docker.internal:5037")
	noteDeviceAgentADBServerSocket("tcp:host.docker.internal:15037")
	env := map[string]string{}
	if err := json.Unmarshal(mobileMCPEnv(), &env); err != nil {
		t.Fatal(err)
	}
	if env["ADB_SERVER_SOCKET"] != "tcp:host.docker.internal:15037" {
		t.Fatalf("mobileMCPEnv ADB_SERVER_SOCKET = %q, want the advertised endpoint", env["ADB_SERVER_SOCKET"])
	}
}
