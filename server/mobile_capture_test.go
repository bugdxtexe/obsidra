package server

import (
	"context"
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
