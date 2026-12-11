package archivestore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// GD-22: Download requires confirmed server-side encryption, exactly like
// the post-upload verify — an object without SSE must not be accepted.
func TestS3DownloadRejectsUnencrypted(t *testing.T) {
	data := []byte("private archive")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "HEAD":
			w.Header().Set("ETag", `"test-etag"`)
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			// No X-Amz-Server-Side-Encryption header: unencrypted object.
		default:
			t.Errorf("GET must not happen before encryption is confirmed: %s", r.Method)
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	store, err := New(Config{Endpoint: srv.URL, Bucket: "test", Prefix: "tasks", AccessKey: "test", SecretKey: "test", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	checksum := hex.EncodeToString(sum[:])
	dest := filepath.Join(t.TempDir(), "out.tar.zst")
	err = store.Download(context.Background(), store.URI(1, 2, checksum), dest, checksum, int64(len(data)))
	if err == nil || !strings.Contains(err.Error(), "encryption") {
		t.Fatalf("Download of unencrypted object: err = %v, want encryption refusal", err)
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatalf("partial download left behind (stat err=%v)", statErr)
	}
}
