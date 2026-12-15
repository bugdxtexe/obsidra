package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMobileRecorderHostPortConfig(t *testing.T) {
	t.Setenv(envMobileProxyHostPort, "")
	if got := mobileRecorderHostPort(); got != defaultMobileProxyHost {
		t.Fatalf("default host recorder port = %d, want %d", got, defaultMobileProxyHost)
	}
	t.Setenv(envMobileProxyHostPort, "9123")
	if got := mobileRecorderHostPort(); got != 9123 {
		t.Fatalf("env host recorder port = %d, want 9123", got)
	}
	// An explicit self-loop (host 8788 is not published) or garbage must fall
	// back to the compose default rather than wire a broken reverse.
	for _, bad := range []string{"8788", "0", "70000", "nope"} {
		t.Setenv(envMobileProxyHostPort, bad)
		if got := mobileRecorderHostPort(); got != defaultMobileProxyHost {
			t.Fatalf("invalid env %q -> %d, want default %d", bad, got, defaultMobileProxyHost)
		}
	}
}

func TestMobileDoctorCaptureBlockShowsReverseTarget(t *testing.T) {
	t.Setenv(envMobileProxyHostPort, "9123")
	s := &Server{}
	status := s.checkMobileDoctor(context.Background())
	capture, ok := status["capture"].(map[string]any)
	if !ok {
		t.Fatalf("mobile_doctor missing capture block: %+v", status)
	}
	if got, _ := capture["adb_reverse"].(string); got != "tcp:8788 -> tcp:9123 (device-agent container relay)" {
		t.Fatalf("adb_reverse = %q, want tcp:8788 -> tcp:9123 relay", got)
	}
	if got, _ := capture["device_proxy"].(string); got != "127.0.0.1:8788" {
		t.Fatalf("device_proxy = %q", got)
	}
	diag, _ := capture["diagnosis"].(string)
	if !strings.Contains(diag, "9123") || !strings.Contains(diag, "172.17.0.1:9123") {
		t.Fatalf("diagnosis does not explain host publish target: %q", diag)
	}
}

// mobile_doctor.capture must label expected configuration separately from live
// observed adb state and from the device-agent's own relay report. An agent must
// not be able to read expected constants as verified wiring.
func TestMobileDoctorCaptureSeparatesObservedFromExpected(t *testing.T) {
	t.Setenv(envMobileProxyHostPort, "9123")
	dir := t.TempDir()
	script := `#!/bin/sh
case "$*" in
  "devices") printf 'List of devices attached\nemulator-5554\tdevice\n';;
  *"-s emulator-5554 reverse --list") printf 'emulator-5554 tcp:8788 tcp:9123\n';;
  *"-s emulator-5554 shell settings get global http_proxy") printf '127.0.0.1:8788\n';;
  *) echo "unexpected adb $*" >&2; exit 1;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "adb"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	s := &Server{}
	status := s.checkMobileDoctor(context.Background())
	capture, ok := status["capture"].(map[string]any)
	if !ok {
		t.Fatalf("missing capture block: %+v", status)
	}
	expected, _ := capture["expected"].(map[string]any)
	if got, _ := expected["adb_reverse"].(string); got != "tcp:8788 -> tcp:9123 (device-agent container relay)" {
		t.Fatalf("expected.adb_reverse = %q", got)
	}
	observed, _ := capture["observed"].(map[string]any)
	if observed["verified"] != true || observed["checked"] != 1 {
		t.Fatalf("observed = %+v, want verified with 1 checked device", observed)
	}
	devs, _ := observed["devices"].(map[string]map[string]any)
	rec := devs["emulator-5554"]
	if rec == nil || rec["reverse_ok"] != true || rec["http_proxy_ok"] != true {
		t.Fatalf("observed device = %+v, want reverse_ok/http_proxy_ok", rec)
	}
	// Agent-reported relay state comes from /health and is surfaced separately.
	block := mobileCaptureDoctor(map[string]any{"proxy_relay": map[string]any{"running": true, "listen": "127.0.0.1:9088"}}, observeMobileCapture(context.Background(), false, nil))
	reported, _ := block["agent_reported"].(map[string]any)
	relay, _ := reported["proxy_relay"].(map[string]any)
	if relay["running"] != true {
		t.Fatalf("agent_reported.proxy_relay missing: %+v", reported)
	}
	if verified, _ := block["observed"].(map[string]any)["verified"].(bool); verified {
		t.Fatalf("expected-only wiring was marked verified: %+v", block["observed"])
	}
	// No connected devices: expected stays present, observed says it could not verify.
	if got, _ := capture["observed"].(map[string]any)["verified"].(bool); !got {
		t.Fatalf("observed.verified false with observed ok: %+v", capture["observed"])
	}
}
