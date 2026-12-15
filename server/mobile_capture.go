package server

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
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

// mobileCaptureObservation is what the live adb surface actually reports for
// connected devices (best effort, bounded). It is intentionally separate from
// the expected wiring constants so mobile_doctor never presents configuration
// as if it were verified state.
type mobileCaptureObservation struct {
	ADB        bool                      `json:"adb"`
	Checked    int                       `json:"checked"`
	Devices    map[string]map[string]any `json:"devices"`
	Note       string                    `json:"note,omitempty"`
	ObservedAt string                    `json:"observed_at,omitempty"`
}

var mobileCaptureReverseMatch = func(serial string, line string, hostPort int) bool {
	return strings.Contains(line, fmt.Sprintf("tcp:%d", mobileProxyDevicePort)) && strings.Contains(line, fmt.Sprintf("tcp:%d", hostPort))
}

// observeMobileCapture runs bounded, best-effort `adb reverse --list` and
// `settings get global http_proxy` for up to three connected adb devices. A
// failed probe is recorded per device; it never changes expected constants.
func observeMobileCapture(ctx context.Context, adbAvailable bool, devices []string) mobileCaptureObservation {
	out := mobileCaptureObservation{ADB: adbAvailable, Devices: map[string]map[string]any{}}
	if !adbAvailable {
		out.Note = "adb binary unavailable; observed state could not be checked"
		return out
	}
	if len(devices) == 0 {
		out.Note = "no connected adb devices; expected wiring was not observed on a device"
		return out
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hostPort := mobileRecorderHostPort()
	out.ObservedAt = time.Now().UTC().Format(time.RFC3339)
	for _, serial := range devices {
		if out.Checked >= 3 {
			break
		}
		if !mobileADBSerialRe.MatchString(serial) {
			continue
		}
		out.Checked++
		rec := map[string]any{
			"serial":           serial,
			"reverse_list":     []string{},
			"expected_reverse": fmt.Sprintf("tcp:%d tcp:%d", mobileProxyDevicePort, hostPort),
			"expected_proxy":   fmt.Sprintf("127.0.0.1:%d", mobileProxyDevicePort),
		}
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		rout, rerr := exec.CommandContext(rctx, "adb", "-s", serial, "reverse", "--list").CombinedOutput()
		cancel()
		if rerr != nil {
			rec["reverse_error"] = strings.TrimSpace(string(rout))
		} else {
			lines := []string{}
			for _, line := range strings.Split(string(rout), "\n") {
				if line = strings.TrimSpace(line); line != "" {
					lines = append(lines, line)
				}
			}
			rec["reverse_list"] = lines
			reverseOK := false
			for _, line := range lines {
				if mobileCaptureReverseMatch(serial, line, hostPort) {
					reverseOK = true
					break
				}
			}
			rec["reverse_ok"] = reverseOK
		}
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		pout, perr := exec.CommandContext(pctx, "adb", "-s", serial, "shell", "settings", "get", "global", "http_proxy").CombinedOutput()
		cancel()
		if perr != nil {
			rec["http_proxy_error"] = strings.TrimSpace(string(pout))
		} else {
			proxy := strings.TrimSpace(string(pout))
			rec["http_proxy"] = proxy
			rec["http_proxy_ok"] = proxy == fmt.Sprintf("127.0.0.1:%d", mobileProxyDevicePort)
		}
		out.Devices[serial] = rec
	}
	if out.Checked == 0 {
		out.Note = "connected adb device serials failed validation; observed state was not checked"
	}
	return out
}

// mobileCaptureDoctor is the capture-path block returned by mobile_doctor. It
// keeps the deterministic wiring constants as `expected`, surfaces the
// device-agent's own relay report as `agent_reported`, and includes live adb
// observations for connected devices as `observed` (best effort). An expected
// value is never labelled as verified; only `observed` fields report what a
// device answered.
func mobileCaptureDoctor(agentHealth map[string]any, observed mobileCaptureObservation) map[string]any {
	hostPort := mobileRecorderHostPort()
	agentReported := map[string]any{}
	if agentHealth != nil {
		if v, ok := agentHealth["proxy_relay"]; ok {
			agentReported["proxy_relay"] = v
		}
		if v, ok := agentHealth["cloud_connected_count"]; ok {
			agentReported["cloud_connected_count"] = v
		}
	}
	expected := map[string]any{
		"device_proxy":              fmt.Sprintf("127.0.0.1:%d", mobileProxyDevicePort),
		"device_port":               mobileProxyDevicePort,
		"recorder_host_port":        hostPort,
		"adb_reverse":               fmt.Sprintf("tcp:%d -> tcp:%d (device-agent container relay)", mobileProxyDevicePort, hostPort),
		"recorder_inside_container": fmt.Sprintf("127.0.0.1:%d", mobileProxyDevicePort),
		"device_agent_relay":        fmt.Sprintf("127.0.0.1:%d -> host docker gateway :%d", hostPort, hostPort),
		"upstream_env":              "OBSIDRA_MOBILE_PROXY_UPSTREAM overrides the relay's upstream (default: the device-agent container's default-route gateway, usually 172.17.0.1 on a default Docker bridge)",
	}
	observedMap := map[string]any{
		"adb":         observed.ADB,
		"checked":     observed.Checked,
		"devices":     observed.Devices,
		"verified":    observed.Checked > 0 && allMobileCaptureObservedOK(observed),
		"observed_at": observed.ObservedAt,
		"note":        observed.Note,
		"source":      "live adb reverse --list + settings get global http_proxy (best effort, 2s/device)",
	}
	diagnosis := "An `expected` value is configuration, not a verified device state; `observed` is what adb actually answered (empty when no device is connected or adb is unavailable). " +
		"If app traffic is missing: (1) docker must publish the container recorder 8788 on host 127.0.0.1:" +
		strconv.Itoa(hostPort) + " and on a host address reachable from the device-agent container (default-route gateway, usually 172.17.0.1:" + strconv.Itoa(hostPort) +
		"; override the relay upstream with " + mobileRecorderHostEnv + " or OBSIDRA_MOBILE_PROXY_UPSTREAM); " +
		"(2) observed.devices[<serial>].reverse_ok must be true for `tcp:8788 tcp:" + strconv.Itoa(hostPort) + "` and agent_reported.proxy_relay.running must be true; " +
		"(3) observed.devices[<serial>].http_proxy_ok must be true for `127.0.0.1:8788`; " +
		"(4) the app must trust the CA at " + mobileCAInContainerPath + " or be unpinned. " +
		"Note: the adb reverse target is the relay inside the device-agent container, not the host-published recorder directly."
	return map[string]any{
		"device_proxy":              expected["device_proxy"],
		"device_port":               expected["device_port"],
		"recorder_host_port":        expected["recorder_host_port"],
		"adb_reverse":               expected["adb_reverse"],
		"recorder_inside_container": expected["recorder_inside_container"],
		"device_agent_relay":        expected["device_agent_relay"],
		"ca_path":                   mobileCAInContainerPath,
		"expected":                  expected,
		"agent_reported":            agentReported,
		"observed":                  observedMap,
		"diagnosis":                 diagnosis,
	}
}

func allMobileCaptureObservedOK(obs mobileCaptureObservation) bool {
	if obs.Checked == 0 || len(obs.Devices) == 0 {
		return false
	}
	for _, rec := range obs.Devices {
		if rec["reverse_ok"] != true || rec["http_proxy_ok"] != true {
			return false
		}
	}
	return true
}
