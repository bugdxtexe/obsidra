package traffic

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TR-6: the recorder stores full plaintext capture (Authorization/Cookie
// headers and bodies) but created its tree at 0755/0644 while the JS
// exporter hardens its own layout to 0700/0600. Open must create the
// index/blob trees owner-only and spilled blobs must be 0600.
func TestOpenCreatesOwnerOnlyTree(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes do not apply on Windows")
	}
	dir := filepath.Join(t.TempDir(), "traffic")
	tr, err := Open(dir, ":0")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer tr.Close()

	for _, sub := range []string{"_index", "_blobs"} {
		info, err := os.Stat(filepath.Join(dir, sub))
		if err != nil {
			t.Fatalf("stat %s: %v", sub, err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Errorf("%s mode = %o, want 700", sub, got)
		}
	}
	// The CA tree must stay traversable for the per-task agent sandbox uids
	// (agents fetch SSL_CERT_FILE from it), with only the public cert readable.
	if info, err := os.Stat(dir); err != nil {
		t.Fatalf("stat traffic dir: %v", err)
	} else if got := info.Mode().Perm(); got != 0o711 {
		t.Errorf("traffic dir mode = %o, want 711", got)
	}
	if info, err := os.Stat(filepath.Join(dir, "_ca")); err != nil {
		t.Fatalf("stat _ca: %v", err)
	} else if got := info.Mode().Perm(); got != 0o711 {
		t.Errorf("_ca mode = %o, want 711", got)
	}
	for name, want := range map[string]os.FileMode{
		"mitmproxy-ca-cert.pem": 0o644,
		"mitmproxy-ca-cert.cer": 0o644,
		"mitmproxy-ca.pem":      0o600,
	} {
		info, err := os.Stat(filepath.Join(dir, "_ca", name))
		if err != nil {
			t.Fatalf("stat _ca/%s: %v", name, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("_ca/%s mode = %o, want %o", name, got, want)
		}
	}

	// A body above the inline cutoff spills to the blob store.
	body := make([]byte, maxInlineBody+1)
	for i := range body {
		body[i] = 'a'
	}
	stored := tr.spill(body, "text/plain")
	if stored.hash == "" {
		t.Fatalf("expected a spilled blob, got %+v", stored)
	}
	p, err := tr.blobPath(stored.hash)
	if err != nil {
		t.Fatalf("blobPath: %v", err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat blob: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("blob mode = %o, want 600", got)
	}
	bucket := filepath.Join(dir, "_blobs", "sha256", stored.hash[:2])
	binfo, err := os.Stat(bucket)
	if err != nil {
		t.Fatalf("stat blob bucket: %v", err)
	}
	if got := binfo.Mode().Perm(); got != 0o700 {
		t.Errorf("blob bucket mode = %o, want 700", got)
	}
}
