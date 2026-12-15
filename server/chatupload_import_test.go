package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
}

func TestDownloadAttachmentFromURL(t *testing.T) {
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
