package agent

import (
	"strings"
	"testing"
)

func TestBrowserModeGuidanceAndDetection(t *testing.T) {
	if browserModeActive(nil) || browserModeActive(map[string]any{"browser_mode": map[string]any{"active": false}}) {
		t.Fatal("browser mode must be inactive without SPA signals")
	}
	if !browserModeActive(map[string]any{"browser_mode": map[string]any{"active": true}}) {
		t.Fatal("browser mode must be active when overview reports active")
	}
	for _, want := range []string{"browser_session", "js_pipeline", "js_deep_analyze", "DOM XSS", "UI-only"} {
		if !strings.Contains(browserModeGuidance, want) {
			t.Errorf("browserModeGuidance missing %q", want)
		}
	}
	for _, want := range []string{"browser_session", "js_pipeline", "js_deep_analyze", "first-class"} {
		if !strings.Contains(jsGuidance, want) {
			t.Errorf("jsGuidance missing %q", want)
		}
	}
}
