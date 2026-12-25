package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/db"
)

// GD-16: export rendering redacts by default — an Authorization token must
// not appear in the HTML at all, blur spans included.
func TestRenderDefaultRedactsAndBlurHasNoPlaintext(t *testing.T) {
	in := ScreenshotInput{
		Method: "GET", URL: "https://target.example/x", Status: 200,
		ReqHead:  "GET /x HTTP/1.1\r\nHost: target.example\r\nAuthorization: Bearer topsecret_token_9911",
		RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json",
		RespBody: `{"password":"hunter2secret","note":"visible-ok"}`,
	}
	doc, _ := RenderEvidenceHTML(in, ScreenshotOptions{})
	if strings.Contains(doc, "topsecret_token_9911") {
		t.Fatalf("default render leaked Authorization token into HTML:\n%s", doc)
	}
	if strings.Contains(doc, "hunter2secret") {
		t.Fatalf("default render leaked JSON password from body:\n%s", doc)
	}
	if !strings.Contains(doc, "visible-ok") {
		t.Fatal("non-sensitive body content must remain visible")
	}
	if !strings.Contains(doc, "Bearer") {
		t.Fatal("auth scheme word should remain for triage")
	}
}

// GD-16: URL pill redacts userinfo and sensitive query params.
func TestRenderRedactsURLPill(t *testing.T) {
	in := ScreenshotInput{
		Method:  "GET",
		URL:     "https://user:passw0rd99@target.example/x?token=abc123secret&ok=1",
		Status:  200,
		ReqHead: "GET /x HTTP/1.1\r\nHost: target.example",
	}
	doc, _ := RenderEvidenceHTML(in, ScreenshotOptions{})
	if strings.Contains(doc, "passw0rd99") || strings.Contains(doc, "abc123secret") {
		t.Fatalf("URL pill leaked userinfo/token:\n%s", doc)
	}
	if !strings.Contains(doc, "target.example") {
		t.Fatal("URL host must remain in pill")
	}
}

// The Screenshot Mode dialog always sends a redact_mode style (default
// "blur"), even with its Auto-redact toggle off. Normalize must treat the
// style as a style only: an explicit redact=false wins. Only a fully
// omitted mode keeps the GD-16 secure default (redact on).
func TestNormalizeScreenshotRedactToggleHonoured(t *testing.T) {
	cases := []struct {
		name     string
		opts     ScreenshotOptions
		wantOn   bool
		wantMode string
	}{
		{"omitted mode defaults on", ScreenshotOptions{}, true, "blur"},
		{"explicit off with omitted mode", ScreenshotOptions{Redact: false}, false, "off"},
		{"explicit on with omitted mode", ScreenshotOptions{Redact: true}, true, "blur"},
		{"explicit off with blur style", ScreenshotOptions{Redact: false, RedactMode: "blur"}, false, "blur"},
		{"explicit off with replace style", ScreenshotOptions{Redact: false, RedactMode: "replace"}, false, "replace"},
		{"explicit off with opaque style", ScreenshotOptions{Redact: false, RedactMode: "opaque"}, false, "opaque"},
		{"explicit on with blur style", ScreenshotOptions{Redact: true, RedactMode: "blur"}, true, "blur"},
		{"mode off overrides on", ScreenshotOptions{Redact: true, RedactMode: "off"}, false, "off"},
	}
	for _, tc := range cases {
		got := NormalizeScreenshotOptions(tc.opts)
		if got.Redact != tc.wantOn || got.RedactMode != tc.wantMode {
			t.Fatalf("%s: got redact=%v mode=%q, want redact=%v mode=%q", tc.name, got.Redact, got.RedactMode, tc.wantOn, tc.wantMode)
		}
	}

	in := ScreenshotInput{
		Method: "GET", URL: "https://target.example/x", Status: 200,
		ReqHead:  "GET /x HTTP/1.1\r\nHost: target.example\r\nAuthorization: Basic dXNlcjpwYXNzd29yZA==",
		RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json",
	}
	doc, _ := RenderEvidenceHTML(in, ScreenshotOptions{Redact: false, RedactMode: "blur"})
	if !strings.Contains(doc, "dXNlcjpwYXNzd29yZA==") {
		t.Fatalf("toggle-off render must show the Authorization value:\n%s", doc)
	}
}

// The omitted-mode secure default must not override an explicit false. The
// Redact field is tri-state so absent (nil), explicit false and explicit true
// are distinguishable, including across JSON round-trips.
func TestNormalizeScreenshotExplicitFalseSurvivesOmittedMode(t *testing.T) {
	in := ScreenshotInput{
		Method: "GET", URL: "https://target.example/x", Status: 200,
		ReqHead:  "GET /x HTTP/1.1\r\nHost: target.example\r\nAuthorization: Basic dXNlcjpwYXNzd29yZA==",
		RespHead: "HTTP/1.1 200 OK\r\nContent-Type: application/json",
	}
	// Explicit false with no style: must render the Authorization value.
	doc, _ := RenderEvidenceHTML(in, ScreenshotOptions{Redact: false})
	if !strings.Contains(doc, "dXNlcjpwYXNzd29yZA==") {
		t.Fatalf("explicit Redact:false was overridden by the omitted-mode default:\n%s", doc)
	}
	// Truly absent: secure default still redacts.
	defaultDoc, _ := RenderEvidenceHTML(in, ScreenshotOptions{})
	if strings.Contains(defaultDoc, "dXNlcjpwYXNzd29yZA==") {
		t.Fatalf("omitted Redact switch must keep the secure default:\n%s", defaultDoc)
	}

	var absent, explicitFalse, explicitTrue ScreenshotOptions
	if err := json.Unmarshal([]byte(`{}`), &absent); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"redact":false}`), &explicitFalse); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"redact":true}`), &explicitTrue); err != nil {
		t.Fatal(err)
	}
	if got := NormalizeScreenshotOptions(absent); got.Redact != true {
		t.Fatalf("absent JSON switch: Redact=%v, want true", got.Redact)
	}
	if got := NormalizeScreenshotOptions(explicitFalse); got.Redact != false {
		t.Fatalf("explicit false JSON switch: Redact=%v, want false", got.Redact)
	}
	if got := NormalizeScreenshotOptions(explicitTrue); got.Redact != true {
		t.Fatalf("explicit true JSON switch: Redact=%v, want true", got.Redact)
	}
	// Pointer form is accepted too.
	off := false
	if got := NormalizeScreenshotOptions(ScreenshotOptions{Redact: &off}); got.Redact != false {
		t.Fatalf("pointer false: Redact=%v, want false", got.Redact)
	}
}

// GD-22: OpenBody verifies the opened file (hash+length) and returns that
// same file; a corrupted blob is refused before any bytes are handed out.
func TestOpenBodyVerifiesOpenedFile(t *testing.T) {
	dir := t.TempDir()
	s := New(nil, nil, dir)
	body := []byte("evidence-bytes")
	sum := sha256.Sum256(body)
	hash := hex.EncodeToString(sum[:])
	path, err := hashPath(dir, hash)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	snap := db.TrafficEvidenceSnapshot{ReqHash: hash, ReqLen: int64(len(body))}
	f, n, err := s.OpenBody(snap, "request")
	if err != nil {
		t.Fatalf("OpenBody: %v", err)
	}
	defer f.Close()
	if n != int64(len(body)) {
		t.Fatalf("len = %d", n)
	}
	// Corrupt the blob; a fresh open must now fail verification.
	os.WriteFile(path, []byte("tampered!!"), 0o600)
	if _, _, err := s.OpenBody(snap, "request"); err == nil {
		t.Fatal("OpenBody must refuse a checksum-mismatched blob")
	}
}
