package server

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Mobile capture path constants.
//
// The recorder listens on :8788 INSIDE the Obsidra container. Docker publishes
// it on the host as 127.0.0.1:9088 (docker-compose.yml:
// "127.0.0.1:9088:8788"), because host :8787 is already the console UI port.
//
// The adb server runs inside the obsidra-device-agent container (published as
// host 172.17.0.1:5037), so `adb reverse tcp:8788 tcp:<port>` targets
// 127.0.0.1:<port> in THAT container, not on the Docker host. The device-agent
// therefore runs a ProxyRelay on 9088 inside its container forwarding to the
// host docker-bridge-published recorder (172.17.0.1:9088 by default); Docker
// must publish the recorder on 172.17.0.1:9088 for the relay to reach it.
//
// Task 84 showed the old wiring used tcp:8788 as the reverse target as well:
// nothing listened there (not on the host, not in the adb-server container),
// so device proxy CONNECT failed with EOF and no app traffic reached the
// recorder. OBSIDRA_MOBILE_PROXY_HOST_PORT overrides the port for non-default
// deployments (server and device-agent / relay env must agree).
const (
	mobileProxyDevicePort   = 8788
	defaultMobileProxyHost  = 9088
	envMobileProxyHostPort  = "OBSIDRA_MOBILE_PROXY_HOST_PORT"
	mobileRecorderHostEnv   = envMobileProxyHostPort
	mobileCAInContainerPath = "/app/data/traffic/_ca/mitmproxy-ca-cert.cer"
)

func mobileRecorderHostPort() int {
	raw := strings.TrimSpace(os.Getenv(envMobileProxyHostPort))
	if raw == "" {
		return defaultMobileProxyHost
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 || n == mobileProxyDevicePort {
		// Reject invalid/self-loop values rather than silently wiring a broken
		// reverse; fall back to the compose default.
		return defaultMobileProxyHost
	}
	return n
}

// mobileCaptureDoctor is the deterministic capture-path block returned by
// mobile_doctor. It implements the checks Biaz's capture doctor surfaces
// (proxy target, reverse wiring, CA path) without an LLM call.
func mobileCaptureDoctor() map[string]any {
	hostPort := mobileRecorderHostPort()
	return map[string]any{
		"device_proxy":              fmt.Sprintf("127.0.0.1:%d", mobileProxyDevicePort),
		"device_port":               mobileProxyDevicePort,
		"recorder_host_port":        hostPort,
		"adb_reverse":               fmt.Sprintf("tcp:%d -> tcp:%d (device-agent container relay)", mobileProxyDevicePort, hostPort),
		"recorder_inside_container": fmt.Sprintf("127.0.0.1:%d", mobileProxyDevicePort),
		"device_agent_relay":        fmt.Sprintf("127.0.0.1:%d -> docker-bridge host :%d", hostPort, hostPort),
		"ca_path":                   mobileCAInContainerPath,
		"diagnosis": "If app traffic is missing: (1) docker must publish the container recorder 8788 on host 127.0.0.1:" +
			strconv.Itoa(hostPort) + " and on the docker bridge 172.17.0.1:" + strconv.Itoa(hostPort) +
			" (the device-agent relay's upstream; override with " + mobileRecorderHostEnv + "); " +
			"(2) on the device, `adb -s <serial> reverse --list` must show `tcp:8788 tcp:" + strconv.Itoa(hostPort) + "`, and device-agent /health.proxy_relay.running must be true; " +
			"(3) `adb -s <serial> shell settings get global http_proxy` must be `127.0.0.1:8788`; " +
			"(4) the app must trust the CA at " + mobileCAInContainerPath + " or be unpinned. " +
			"Note: host :9088 is the published recorder; the adb reverse target is the relay inside the device-agent container, not host :9088 directly.",
	}
}
