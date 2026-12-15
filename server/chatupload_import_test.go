package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/netguard"
)

func TestCopyAttachmentFromPath(t *testing.T) {
	dataDir := t.TempDir()
	uploadDir := filepath.Join(dataDir, "drafts", "d1", "uploads")
	imports := filepath.Join(dataDir, "imports")
	if err := os.MkdirAll(imports, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(imports, "app.apk")
	if err := os.WriteFile(src, []byte("apk-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	dest, size, err := copyAttachmentFromPath(dataDir, uploadDir, src, 1<<20)
	if err != nil {
		t.Fatalf("copyAttachmentFromPath: %v", err)
	}
	if size != 9 || filepath.Base(dest) != "app.apk" {
		t.Fatalf("dest=%q size=%d", dest, size)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != "apk-bytes" {
		t.Fatalf("dest content = %q err=%v", got, err)
	}

	if _, _, err := copyAttachmentFromPath(dataDir, uploadDir, "relative.apk", 1<<20); err == nil {
		t.Fatal("relative path accepted")
	}
	outside := filepath.Join(t.TempDir(), "outside.apk")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := copyAttachmentFromPath(dataDir, uploadDir, outside, 1<<20); err == nil {
		t.Fatal("path outside data dir accepted")
	}
	if _, _, err := copyAttachmentFromPath(dataDir, uploadDir, src, 4); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversize copy error = %v", err)
	}

	// .keys is outside the import allowlist even though it lives under dataDir.
	keysDir := filepath.Join(dataDir, ".keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keysDir, "jwt.key")
	if err := os.WriteFile(keyPath, []byte("secret-signing-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := copyAttachmentFromPath(dataDir, uploadDir, keyPath, 1<<20); err == nil || !strings.Contains(err.Error(), "import directory") {
		t.Fatalf("data-dir secret path accepted: %v", err)
	}
	// A symlink inside imports pointing outside the allowlist must be rejected
	// after EvalSymlinks resolves its real target.
	link := filepath.Join(imports, "leak.apk")
	if err := os.Symlink(keyPath, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := copyAttachmentFromPath(dataDir, uploadDir, link, 1<<20); err == nil || !strings.Contains(err.Error(), "import directory") {
		t.Fatalf("symlink escape accepted: %v", err)
	}
	// A symlink to another file inside imports resolves inside the allowlist and
	// is copied under its real filename.
	realSrc := filepath.Join(imports, "real.apk")
	if err := os.WriteFile(realSrc, []byte("real-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	insideLink := filepath.Join(imports, "alias.apk")
	if err := os.Symlink(realSrc, insideLink); err != nil {
		t.Fatal(err)
	}
	dest, size, err = copyAttachmentFromPath(dataDir, uploadDir, insideLink, 1<<20)
	if err != nil || size != 10 || filepath.Base(dest) != "real.apk" {
		t.Fatalf("inside-imports symlink copy = dest=%q size=%d err=%v", dest, size, err)
	}
}

func TestDownloadAttachmentFromURL(t *testing.T) {
	// Reach a loopback httptest server: override the netguard seams for this
	// test only; production defaults stay netguard.CheckURL / validating dialer.
	prevCheck, prevDial := chatUploadCheckURL, chatUploadDialContext
	t.Cleanup(func() { chatUploadCheckURL, chatUploadDialContext = prevCheck, prevDial })
	chatUploadCheckURL = func(string) error { return nil }
	chatUploadDialContext = (&net.Dialer{Timeout: 5 * time.Second}).DialContext

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/files/app.apk":
			_, _ = w.Write([]byte("remote-apk"))
		case "/big.bin":
			_, _ = w.Write([]byte("0123456789"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	uploadDir := filepath.Join(t.TempDir(), "uploads")

	dest, size, err := downloadAttachmentFromURL(context.Background(), uploadDir, srv.URL+"/files/app.apk", 1<<20)
	if err != nil {
		t.Fatalf("downloadAttachmentFromURL: %v", err)
	}
	if size != 10 || filepath.Base(dest) != "app.apk" {
		t.Fatalf("dest=%q size=%d", dest, size)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != "remote-apk" {
		t.Fatalf("dest content = %q err=%v", got, err)
	}

	if _, _, err := downloadAttachmentFromURL(context.Background(), uploadDir, srv.URL+"/missing", 1<<20); err == nil {
		t.Fatal("404 downloaded")
	}
	if _, _, err := downloadAttachmentFromURL(context.Background(), uploadDir, srv.URL+"/big.bin", 4); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize download error = %v", err)
	}
	if _, _, err := downloadAttachmentFromURL(context.Background(), uploadDir, "ftp://example.com/a.apk", 1<<20); err == nil {
		t.Fatal("non-http URL accepted")
	}
}

func TestDownloadAttachmentFromURLBlocksInternalAndRedirect(t *testing.T) {
	ctx := context.Background()
	uploadDir := filepath.Join(t.TempDir(), "uploads")

	// Production guard: loopback, metadata/link-local, and private addresses are
	// refused before any dial/request.
	for _, raw := range []string{
		"http://127.0.0.1:1/app.apk",
		"http://localhost:8080/app.apk",
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://10.0.0.1/internal.apk",
	} {
		if _, _, err := downloadAttachmentFromURL(ctx, uploadDir, raw, 1<<20); err == nil {
			t.Fatalf("internal URL %q was not refused", raw)
		}
	}

	// Redirect hop revalidation: allow only the public httptest URL through the
	// check seam, then redirect to a loopback URL; the redirect target must be
	// refused and never contacted.
	var internalHit bool
	internalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHit = true
		_, _ = w.Write([]byte("internal"))
	}))
	defer internalSrv.Close()
	pubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internalSrv.URL+"/meta", http.StatusFound)
	}))
	defer pubSrv.Close()

	prevCheck, prevDial := chatUploadCheckURL, chatUploadDialContext
	t.Cleanup(func() { chatUploadCheckURL, chatUploadDialContext = prevCheck, prevDial })
	chatUploadCheckURL = func(raw string) error {
		if strings.HasPrefix(raw, pubSrv.URL) {
			return nil
		}
		return netguard.CheckURL(raw)
	}
	chatUploadDialContext = (&net.Dialer{Timeout: 5 * time.Second}).DialContext

	if _, _, err := downloadAttachmentFromURL(ctx, uploadDir, pubSrv.URL+"/start", 1<<20); err == nil {
		t.Fatal("redirect to loopback target was not refused")
	}
	if internalHit {
		t.Fatal("internal redirect target was contacted despite redirect check")
	}
}
