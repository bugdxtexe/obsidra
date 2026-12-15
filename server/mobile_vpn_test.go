package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mobileVPNTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	bundle, err := MobileCompanionBundle()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	capture := filepath.Join(dir, "adb-args.txt")
	script := `#!/bin/sh
printf '%s\n' "$@" >> "` + capture + `"
args="$*"
case "$args" in
  *"pm path com.baiz.capture"*) echo "package:/data/app/obsidra-test/base.apk" ;;
  *"sha256sum /data/app/obsidra-test/base.apk"*) echo "` + bundle.SHA256 + `  /data/app/obsidra-test/base.apk" ;;
  *"pm install"*) echo "Success" ;;
  *"dumpsys window windows"*) echo "mCurrentFocus=Window{abc u0 com.android.vpndialogs/com.android.vpndialogs.ConfirmDialog}" ;;
  *"test -f"*) exit 1 ;;
  *) echo "Starting: Intent { cmp=com.baiz.capture/.ConfigActivity }" ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "adb"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("OBSIDRA_MOBILE_VPN_LISTEN", "127.0.0.1:0")
	t.Setenv("OBSIDRA_MOBILE_VPN_READY_TIMEOUT_MS", "250")
	t.Setenv("OBSIDRA_MOBILE_VPN_STOP_TIMEOUT_MS", "150")
	s, _, _ := trafficEvidenceServer(t)
	s.m.trafficOn = true
	t.Cleanup(func() { closeMobileVPNRuntimeForDir(s.m.dir) })
	return s, capture
}

func TestMobileVPNStartAwaitingConsentReverseAndStop(t *testing.T) {
	s, capture := mobileVPNTestServer(t)
	ctx := context.Background()
	const serial = "localhost:55127"
	const pkg = "com.example.app"
	st, err := s.startMobileVPN(ctx, serial, pkg, mobileVPNStartOptions{Mode: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	if st["state"] != "awaiting_consent" {
		t.Fatalf("state = %v (want awaiting_consent from fake VPN dialog); st=%v", st["state"], st)
	}
	if st["mitm"] != false || st["ca_installed"] != false {
		t.Fatalf("mitm/ca = %v/%v (CA not detected, auto must be opaque)", st["mitm"], st["ca_installed"])
	}
	if st["session_id"] == "" || st["package"] != pkg || st["serial"] != serial {
		t.Fatalf("session identity wrong: %v", st)
	}
	if _, leaked := st["token"]; leaked {
		t.Fatal("token leaked into public status")
	}
	raw, _ := os.ReadFile(capture)
	calls := string(raw)
	for _, want := range []string{"reverse", "--no-rebind", "tcp:9090", "cmd", "appops", "ACTIVATE_VPN", "am", "start", "-n", "com.baiz.capture/.ConfigActivity", "--es", "config"} {
		if !strings.Contains(calls, want) {
			t.Fatalf("adb calls missing %q:\n%s", want, calls)
		}
	}
	// A second start for the same live session is idempotent (no second VPN).
	st2, err := s.startMobileVPN(ctx, serial, pkg, mobileVPNStartOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if st2["session_id"] != st["session_id"] {
		t.Fatalf("second start created another session: %v -> %v", st["session_id"], st2["session_id"])
	}
	out, err := s.stopMobileVPN(ctx, serial, "")
	if err != nil {
		t.Fatal(err)
	}
	stopped, _ := out["stopped"].([]any)
	if len(stopped) != 1 {
		t.Fatalf("stopped sessions = %v", out)
	}
	raw, _ = os.ReadFile(capture)
	if !strings.Contains(string(raw), "reverse --remove tcp:9090") && !strings.Contains(string(raw), "reverse\n--remove\ntcp:9090") {
		t.Fatalf("reverse rule not removed:\n%s", string(raw))
	}
	if st := s.mobileVPNStatus(serial, ""); len(st["sessions"].([]any)) != 0 {
		t.Fatalf("session still registered after stop: %v", st)
	}
}

func TestMobileVPNToolRejectsBadInputAndCaptureOff(t *testing.T) {
	s, _ := mobileVPNTestServer(t)
	call := func(input map[string]any) (string, bool) {
		raw, _ := json.Marshal(input)
		res, err := s.toolMobileVPN().Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatalf("tool Go error: %v", err)
		}
		return res.Flatten(), res.IsError
	}
	if _, isErr := call(map[string]any{"action": "start", "serial": "bad serial", "package": "com.example.app"}); !isErr {
		t.Fatal("bad serial accepted")
	}
	if _, isErr := call(map[string]any{"action": "start", "serial": "localhost:55127", "package": "bad pkg"}); !isErr {
		t.Fatal("bad package accepted")
	}
	if _, isErr := call(map[string]any{"action": "start", "serial": "localhost:55127", "package": "com.example.app", "mode": "bogus"}); !isErr {
		t.Fatal("bad mode accepted")
	}
	if _, isErr := call(map[string]any{"action": "unknown"}); !isErr {
		t.Fatal("unknown action accepted")
	}
	// Capture off must refuse: the relay has nowhere to forward.
	s.m.trafficOn = false
	if _, isErr := call(map[string]any{"action": "start", "serial": "localhost:55127", "package": "com.example.app"}); !isErr {
		t.Fatal("start accepted with traffic capture off")
	}
	// Status is always available and reports the relay block.
	text, isErr := call(map[string]any{"action": "status"})
	if isErr || !strings.Contains(text, "\"relay\"") {
		t.Fatalf("status = %q isErr=%v", text, isErr)
	}
}

func TestMobileVPNModeNormalize(t *testing.T) {
	for in, want := range map[string]string{"": "auto", "auto": "auto", "MITM": "mitm", "opaque": "opaque"} {
		got, err := mobileVPNNormalizeMode(in)
		if err != nil || got != want {
			t.Fatalf("mode %q = %q, %v (want %q)", in, got, err, want)
		}
	}
	if _, err := mobileVPNNormalizeMode("nope"); err == nil {
		t.Fatal("invalid mode accepted")
	}
}
