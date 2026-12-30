package browser

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLiveObscuraCDPAgainstRealEngine proves the CDP backend against a REAL
// Obscura server instead of the scripted fake the unit tests use. It is opt-in
// because it needs a running engine:
//
//	docker run -d --name obsidra-live-engine --network obsidra_default \
//	  -e OBSCURA_CDP_TOKEN=<32+ bytes> obscure@sha256:... \
//	  serve --host 0.0.0.0 --port 9222 --allow-private-network
//	OBSIDRA_BROWSER_LIVE_ENDPOINT=http://obsidra-live-engine:9222 \
//	OBSIDRA_BROWSER_LIVE_TOKEN=<same token> \
//	OBSIDRA_BROWSER_LIVE_PAGE=http://<fixture>:8080/page.html \
//	/tmp/rr2-go.sh ... test ./browser -run TestLiveObscuraCDPAgainstRealEngine -v
//
// --allow-private-network is required because the fixture is reached over the
// docker network, which is exactly the authorized-lab-target path the planner
// models. Without the environment set, the test skips.
func TestLiveObscuraCDPAgainstRealEngine(t *testing.T) {
	endpoint := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_LIVE_ENDPOINT"))
	token := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_LIVE_TOKEN"))
	page := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_LIVE_PAGE"))
	if endpoint == "" || token == "" || page == "" {
		t.Skip("set OBSIDRA_BROWSER_LIVE_ENDPOINT, OBSIDRA_BROWSER_LIVE_TOKEN and OBSIDRA_BROWSER_LIVE_PAGE to run against a real engine")
	}
	backend, err := NewObscuraCDP(endpoint)
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	lease := newBrowserTestLease(t)
	cfg := SessionConfig{
		Lease:     lease,
		BearerCDP: token,
		UA:        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
	}
	session, err := backend.Start(ctx, cfg)
	if err != nil {
		t.Fatalf("start against the real engine: %v", err)
	}
	defer func() { _ = session.Close(context.Background()) }()

	if err := session.Navigate(ctx, page); err != nil {
		t.Fatalf("navigate to %s: %v", page, err)
	}
	// The engine must report the identity the policy configured, and the page
	// must actually have rendered (its own script ran).
	probe := map[string]any{}
	raw, err := session.Evaluate(ctx, identityProbeExpression)
	if err != nil {
		t.Fatalf("identity probe: %v", err)
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		t.Fatalf("decode probe %s: %v", raw, err)
	}
	ua, _ := probe["userAgent"].(string)
	if ua != cfg.UA {
		t.Fatalf("engine wire UA = %q, want the configured policy %q", ua, cfg.UA)
	}
	if webdriver, ok := probe["webdriver"].(bool); ok && webdriver {
		t.Fatalf("navigator.webdriver is true on the real engine: %v", probe)
	}
	// Prove the engine executed the page's own script, not just fetched bytes.
	rendered, err := session.Evaluate(ctx, `document.title + "|" + (document.body ? document.body.dataset.runtime : "")`)
	if err != nil {
		t.Fatalf("page render probe: %v", err)
	}
	if !strings.Contains(string(rendered), "rendered") {
		t.Fatalf("the page's own script did not run (probe %s): %v", rendered, probe)
	}

	shot, err := session.Screenshot(ctx, ScreenshotOptions{FullPage: true})
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if shot.SHA256 == "" || shot.MIME != "image/png" {
		t.Fatalf("screenshot artifact = %+v", shot)
	}

	streamer, ok := session.(LiveFrameStreamer)
	if !ok {
		t.Fatal("real Obscura CDP session does not implement LiveFrameStreamer")
	}
	streamCtx, stopStream := context.WithCancel(ctx)
	defer stopStream()
	frames := make(chan Frame, 1)
	streamErr := make(chan error, 1)
	go func() {
		streamErr <- streamer.StreamFrames(streamCtx, func(frame Frame) error {
			select {
			case frames <- frame:
			default:
			}
			return nil
		})
	}()
	select {
	case frame := <-frames:
		if frame.MIME != "image/jpeg" || frame.Width <= 0 || frame.Height <= 0 || len(frame.Data) == 0 {
			t.Fatalf("real screencast frame = %+v", frame)
		}
	case err := <-streamErr:
		t.Fatalf("real Page.startScreencast stream failed: %v", err)
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for a real Page.screencastFrame")
	}
	stopStream()
	select {
	case <-streamErr:
	case <-time.After(5 * time.Second):
		t.Fatal("real Page.startScreencast stream did not stop")
	}
}
