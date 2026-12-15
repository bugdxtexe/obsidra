package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildMobileDeeplinkProbeQuotesTargetControlledValues(t *testing.T) {
	uri := `https://store.example.com/shop?a=1&b=2'; id; echo '`
	args, err := buildMobileDeeplinkProbe("localhost:63831", uri, "com.example/.SplashActivity", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 4 || args[0] != "-s" || args[1] != "localhost:63831" || args[2] != "shell" {
		t.Fatalf("args = %#v", args)
	}
	cmd := args[3]
	if !strings.HasPrefix(cmd, "am start -W -a 'android.intent.action.VIEW' -d ") || !strings.Contains(cmd, "-n 'com.example/.SplashActivity'") {
		t.Fatalf("device command = %q", cmd)
	}
	// The URI is single-quoted; its embedded quote is escaped, so the device
	// shell sees one literal argument instead of `id; echo`.
	if !strings.Contains(cmd, `b=2'\''; id; echo '\'''`) {
		t.Fatalf("uri not safely quoted in command: %q", cmd)
	}
	for _, bad := range []struct{ serial, uri, component string }{
		{"", "https://x/", ""},
		{"bad serial", "https://x/", ""},
		{"localhost:63831", "", ""},
		{"localhost:63831", "not-a-uri", ""},
		{"localhost:63831", "https://x/\nnext", ""},
		{"localhost:63831", "https://x/", "bad component"},
	} {
		if _, err := buildMobileDeeplinkProbe(bad.serial, bad.uri, bad.component, ""); err == nil {
			t.Fatalf("expected rejection for %+v", bad)
		}
	}
}

func TestMobileDeeplinkProbeRunsAdbAndReportsDelivery(t *testing.T) {
	dir := t.TempDir()
	capture := filepath.Join(dir, "adb-args.txt")
	fake := filepath.Join(dir, "adb")
	script := `#!/bin/sh
printf '%s\n' "$@" >> "` + capture + `"
case "$*" in
  *"dumpsys activity activities"*) echo 'topResumedActivity=ActivityRecord{abc123 u0 com.example/.SplashActivity t42}';;
  *) echo 'Starting: Intent { act=android.intent.action.VIEW dat=https://store.example.com/shop }'; echo 'Status: ok'; echo 'Activity: com.example/.SplashActivity';;
esac
`
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	s := &Server{}
	in, _ := json.Marshal(map[string]any{
		"serial": "localhost:63831", "uri": "https://store.example.com/shop",
		"component": "com.example/.SplashActivity",
	})
	res, err := s.toolMobileDeeplinkProbe().Call(context.Background(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("probe failed: err=%v res=%+v", err, res)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode probe output: %v; raw=%s", err, res.Flatten())
	}
	if out["delivery"] != "ok" || out["top_activity"] != "com.example/.SplashActivity" {
		t.Fatalf("probe result = %+v", out)
	}
	recorded, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(recorded), "-s\nlocalhost:63831\nshell\nam start -W") {
		t.Fatalf("adb invocation missing expected argv: %q", recorded)
	}
	if !strings.Contains(string(recorded), "com.example/.SplashActivity") {
		t.Fatalf("component not passed to adb: %q", recorded)
	}
}

// Tools must be returned by the runtime host-tool provider (orchestrationTools)
// or ToolAugment drops them even when seeded/bound in the DB. This caught
// mobile_deeplink_probe missing from the provider in the previous deploy.
func TestHostToolsProvidersIncludeMobileTools(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg, dir: t.TempDir()}}
	tools, _ := s.hostTools()
	names := map[string]bool{}
	for _, tool := range tools {
		names[tool.Name()] = true
	}
	for _, want := range []string{mobilePipelineToolName, mobileDoctorToolName, mobileDeeplinkProbeToolName, mobileReverseToolName, MobileUIObserveToolName, MobileUIActionToolName, mobileVPNToolName} {
		if !names[want] {
			t.Fatalf("hostTools() missing %q (would be dropped despite DB binding); got %v", want, names)
		}
	}
}
