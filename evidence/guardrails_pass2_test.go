package evidence

import (
	"crypto/sha256"
	"encoding/hex"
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
		Method: "GET",
		URL:    "https://user:passw0rd99@target.example/x?token=abc123secret&ok=1",
		Status: 200,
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
