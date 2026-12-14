package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ulikunitz/xz"
)

// fakeELF builds a minimal ELF64-LE header with the given e_machine, padded
// to a few KiB of deterministic filler — enough for fridaFileHash.
func fakeELF(t *testing.T, machine uint16) []byte {
	t.Helper()
	data := make([]byte, 8192)
	copy(data, "\x7fELF")
	data[4] = 2 // ELFCLASS64
	data[5] = 1 // ELFDATA2LSB
	binary.LittleEndian.PutUint16(data[18:20], machine)
	for i := 64; i < len(data); i++ {
		data[i] = byte(i % 251)
	}
	return data
}

func xzBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type fakeGitHub struct {
	srv          *httptest.Server
	mu           sync.Mutex
	counts       map[string]int
	apiStatus    int
	apiDigest    string // "" = omit digest field value (null-like)
	apiURL       string // "" = official download URL on this server
	scrapeStatus int
	scrapeDigest string
	xzPayload    []byte
}

func (f *fakeGitHub) downloadURL(name string) string {
	if f.apiURL != "" {
		return f.apiURL
	}
	return f.srv.URL + "/frida/frida/releases/download/9.9.9/" + name
}

func (f *fakeGitHub) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.counts[r.URL.Path]++
	f.mu.Unlock()
	switch {
	case strings.HasPrefix(r.URL.Path, "/repos/frida/frida/releases/tags/"):
		if f.apiStatus != 0 && f.apiStatus != 200 {
			w.WriteHeader(f.apiStatus)
			return
		}
		name := "frida-server-9.9.9-android-arm64.xz"
		payload := map[string]any{"assets": []map[string]any{{
			"name":                 name,
			"browser_download_url": f.downloadURL(name),
			"digest":               "sha256:" + f.apiDigest,
		}}}
		_ = json.NewEncoder(w).Encode(payload)
	case strings.HasPrefix(r.URL.Path, "/frida/frida/releases/expanded_assets/"):
		if f.scrapeStatus != 0 && f.scrapeStatus != 200 {
			w.WriteHeader(f.scrapeStatus)
			return
		}
		name := "frida-server-9.9.9-android-arm64.xz"
		fmt.Fprintf(w, `<clipboard-copy aria-label="Copy to clipboard digest for %s" value="sha256:%s"></clipboard-copy>`, name, f.scrapeDigest)
	case strings.HasPrefix(r.URL.Path, "/frida/frida/releases/download/"):
		_, _ = w.Write(f.xzPayload)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeGitHub) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for p, c := range f.counts {
		if strings.HasPrefix(p, prefix) {
			n += c
		}
	}
	return n
}

// withFakeGitHub points the release-base package vars at a httptest server
// for the duration of the test.
func withFakeGitHub(t *testing.T, f *fakeGitHub) {
	t.Helper()
	f.counts = map[string]int{}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(f.srv.Close)
	oldAPI, oldRel := fridaAPIBase, fridaReleaseBase
	fridaAPIBase, fridaReleaseBase = f.srv.URL, f.srv.URL
	t.Cleanup(func() { fridaAPIBase, fridaReleaseBase = oldAPI, oldRel })
}

func TestFridaDownloadViaGitHubAPIAndCacheHit(t *testing.T) {
	bin := fakeELF(t, 183)
	xzPayload := xzBytes(t, bin)
	f := &fakeGitHub{xzPayload: xzPayload, apiDigest: sha256Hex(xzPayload)}
	withFakeGitHub(t, f)

	root := t.TempDir()
	path, sha, err := resolveFridaBinary(context.Background(), root, "9.9.9", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if sha != sha256Hex(bin) {
		t.Fatalf("binary sha = %s, want %s", sha, sha256Hex(bin))
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(root, "frida", "9.9.9", "arm64", "manifest.json"))
	if err != nil || !strings.Contains(string(manifest), sha256Hex(bin)) {
		t.Fatalf("manifest %q err=%v", manifest, err)
	}
	// Second call must be served from the verified cache: no new requests.
	before := f.count("/repos/") + f.count("/frida/")
	path2, sha2, err := resolveFridaBinary(context.Background(), root, "9.9.9", "arm64")
	if err != nil || path2 != path || sha2 != sha {
		t.Fatalf("cache hit = %q %q %v", path2, sha2, err)
	}
	if after := f.count("/repos/") + f.count("/frida/"); after != before {
		t.Fatalf("cache hit made HTTP requests: before=%d after=%d", before, after)
	}
}

func TestFridaDownloadViaExpandedAssetsScrape(t *testing.T) {
	bin := fakeELF(t, 183)
	xzPayload := xzBytes(t, bin)
	f := &fakeGitHub{xzPayload: xzPayload, apiDigest: "", scrapeDigest: sha256Hex(xzPayload)}
	withFakeGitHub(t, f)

	_, sha, err := resolveFridaBinary(context.Background(), t.TempDir(), "9.9.9", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if sha != sha256Hex(bin) {
		t.Fatalf("sha = %s", sha)
	}
}

func TestFridaDownloadPinnedFallback(t *testing.T) {
	bin := fakeELF(t, 183)
	xzPayload := xzBytes(t, bin)
	f := &fakeGitHub{xzPayload: xzPayload, apiStatus: 500, scrapeStatus: 404}
	withFakeGitHub(t, f)

	old := fridaPinnedDigests
	t.Cleanup(func() { fridaPinnedDigests = old })
	fridaPinnedDigests = map[string]string{"9.9.9/arm64": sha256Hex(xzPayload)}

	if _, sha, err := resolveFridaBinary(context.Background(), t.TempDir(), "9.9.9", "arm64"); err != nil || sha != sha256Hex(bin) {
		t.Fatalf("pinned fallback sha=%q err=%v", sha, err)
	}
}

func TestFridaDownloadDigestMismatchRejected(t *testing.T) {
	bin := fakeELF(t, 183)
	xzPayload := xzBytes(t, bin)
	f := &fakeGitHub{xzPayload: xzPayload, apiDigest: sha256Hex([]byte("not the asset"))}
	withFakeGitHub(t, f)

	root := t.TempDir()
	_, _, err := resolveFridaBinary(context.Background(), root, "9.9.9", "arm64")
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("err = %v, want digest mismatch", err)
	}
	if _, serr := os.Stat(filepath.Join(root, "frida", "9.9.9", "arm64", "frida-server")); serr == nil {
		t.Fatal("mismatched binary was deployed to cache")
	}
}

func TestFridaDownloadPinnedConflictFailsClosed(t *testing.T) {
	bin := fakeELF(t, 183)
	xzPayload := xzBytes(t, bin)
	f := &fakeGitHub{xzPayload: xzPayload, apiDigest: sha256Hex(xzPayload)}
	withFakeGitHub(t, f)

	old := fridaPinnedDigests
	t.Cleanup(func() { fridaPinnedDigests = old })
	fridaPinnedDigests = map[string]string{"9.9.9/arm64": sha256Hex([]byte("something else entirely"))}

	_, _, err := resolveFridaBinary(context.Background(), t.TempDir(), "9.9.9", "arm64")
	if err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("err = %v, want pinned-conflict failure", err)
	}
	if n := f.count("/frida/frida/releases/download/"); n != 0 {
		t.Fatalf("download attempted despite pin conflict (%d requests)", n)
	}
}

func TestFridaDownloadELFArchMismatchRejected(t *testing.T) {
	bin := fakeELF(t, 62) // x86_64 ELF, requesting arm64
	xzPayload := xzBytes(t, bin)
	f := &fakeGitHub{xzPayload: xzPayload, apiDigest: sha256Hex(xzPayload)}
	withFakeGitHub(t, f)

	root := t.TempDir()
	_, _, err := resolveFridaBinary(context.Background(), root, "9.9.9", "arm64")
	if err == nil || !strings.Contains(err.Error(), "architecture") {
		t.Fatalf("err = %v, want ELF arch mismatch", err)
	}
	if _, serr := os.Stat(filepath.Join(root, "frida", "9.9.9", "arm64", "frida-server")); serr == nil {
		t.Fatal("wrong-arch binary was deployed to cache")
	}
}

func TestFridaPlanLeaseValidation(t *testing.T) {
	sha := strings.Repeat("a", 64)
	lease, err := planFridaLease("17.31.1", sha, 41001)
	if err != nil {
		t.Fatal(err)
	}
	if !fridaDirRe.MatchString(lease.Directory) || len(lease.Owner) != 32 {
		t.Fatalf("lease dir/owner = %q/%q", lease.Directory, lease.Owner)
	}
	if lease.DevicePort < 30000 || lease.DevicePort >= 50000 {
		t.Fatalf("device port %d outside 30000-49999", lease.DevicePort)
	}
	if !validFridaLease(lease) {
		t.Fatal("planned lease should validate")
	}
	for _, tc := range []struct {
		version, sha string
		port         int
	}{
		{"17.31", sha, 41001},
		{"17.31.1", strings.Repeat("z", 64), 41001},
		{"17.31.1", sha[:63], 41001},
		{"17.31.1", sha, 80},
		{"17.31.1", sha, 70000},
	} {
		if _, err := planFridaLease(tc.version, tc.sha, tc.port); err == nil {
			t.Errorf("planFridaLease(%q,%q,%d) unexpectedly ok", tc.version, tc.sha, tc.port)
		}
	}
	tampered := *lease
	tampered.Directory = "/data/local/tmp/frida-server"
	if validFridaLease(&tampered) {
		t.Error("default-path lease must not validate")
	}
}

func TestFridaArchitectureMapping(t *testing.T) {
	for abi, want := range map[string]string{
		"arm64-v8a": "arm64", "armeabi-v7a": "arm", "armeabi": "arm", "x86_64": "x86_64", "x86": "x86",
	} {
		if got, err := fridaArchitecture(abi); err != nil || got != want {
			t.Errorf("fridaArchitecture(%q) = %q,%v want %q", abi, got, err, want)
		}
	}
	for _, bad := range []string{"", "mips", "arm64"} {
		if _, err := fridaArchitecture(bad); err == nil {
			t.Errorf("fridaArchitecture(%q) unexpectedly ok", bad)
		}
	}
}

func TestFridaClientVersionResolution(t *testing.T) {
	oldProbers := fridaClientProbers
	t.Cleanup(func() { fridaClientProbers = oldProbers })
	t.Setenv("OBSIDRA_FRIDA_CLIENT_VERSION", "")

	// Prober success path.
	fridaClientProbers = []fridaVersionProber{
		func(ctx context.Context) (string, string) { return "", "" },
		func(ctx context.Context) (string, string) { return "17.31.1", "test-probe" },
	}
	if v, src := resolveFridaClientVersion(context.Background()); v != "17.31.1" || src != "test-probe" {
		t.Fatalf("prober path = %q,%q", v, src)
	}
	// All probers fail -> pinned fallback (docker/pip-requirements.txt).
	fridaClientProbers = []fridaVersionProber{
		func(ctx context.Context) (string, string) { return "", "" },
	}
	if v, src := resolveFridaClientVersion(context.Background()); v != fridaPinnedClientVersion || !strings.HasPrefix(src, "pinned-fallback") {
		t.Fatalf("fallback = %q,%q", v, src)
	}
	// Env override wins over probers.
	t.Setenv("OBSIDRA_FRIDA_CLIENT_VERSION", "16.7.19")
	fridaClientProbers = []fridaVersionProber{
		func(ctx context.Context) (string, string) { return "17.31.1", "test-probe" },
	}
	if v, _ := resolveFridaClientVersion(context.Background()); v != "16.7.19" {
		t.Fatalf("env override = %q, want 16.7.19", v)
	}
	// Output parsing: bare version lines only.
	for out, want := range map[string]string{
		"17.31.1\n": "17.31.1", "garbage\n16.7.19\n": "16.7.19", "": "", "no version here": "", "17.31": "",
	} {
		if got := parseFridaVersionOutput(out); got != want {
			t.Errorf("parseFridaVersionOutput(%q) = %q want %q", out, got, want)
		}
	}
}

func TestFridaLegacyServerVerification(t *testing.T) {
	old := fridaPinnedBinaryDigests
	t.Cleanup(func() { fridaPinnedBinaryDigests = old })

	writeLegacy := func(t *testing.T, name string, bin []byte) (root string, sha string) {
		t.Helper()
		root = t.TempDir()
		if err := os.WriteFile(filepath.Join(root, name), bin, 0o755); err != nil {
			t.Fatal(err)
		}
		return root, sha256Hex(bin)
	}

	bin := fakeELF(t, 183)
	// Accept: filename version matches, ELF arch matches, sha256 pinned.
	root, sha := writeLegacy(t, "frida-server-17.31.1-android-arm64", bin)
	fridaPinnedBinaryDigests = map[string]string{"17.31.1/arm64": sha}
	if p, got, ok := legacyFridaServer(root, "17.31.1", "arm64"); !ok || p == "" || got != sha {
		t.Fatalf("verified legacy rejected: %q %q %v", p, got, ok)
	}
	// Reject: sha256 not pinned to the known digest.
	fridaPinnedBinaryDigests = map[string]string{"17.31.1/arm64": sha256Hex([]byte("different binary"))}
	if _, _, ok := legacyFridaServer(root, "17.31.1", "arm64"); ok {
		t.Fatal("legacy with unpinned sha accepted")
	}
	// Reject: filename version mismatch (even with matching sha pin for client).
	fridaPinnedBinaryDigests = map[string]string{"17.31.1/arm64": sha}
	root2, _ := writeLegacy(t, "frida-server-17.30.0-android-arm64", bin)
	if _, _, ok := legacyFridaServer(root2, "17.31.1", "arm64"); ok {
		t.Fatal("legacy with wrong filename version accepted")
	}
	// Reject: ELF arch mismatch under an arm64 name.
	root3, sha3 := writeLegacy(t, "frida-server-17.31.1-android-arm64", fakeELF(t, 62))
	fridaPinnedBinaryDigests = map[string]string{"17.31.1/arm64": sha3}
	if _, _, ok := legacyFridaServer(root3, "17.31.1", "arm64"); ok {
		t.Fatal("legacy with wrong ELF arch accepted")
	}
	// Reject: no known digest at all for the version.
	fridaPinnedBinaryDigests = map[string]string{}
	root4, _ := writeLegacy(t, "frida-server-9.9.9-android-arm64", bin)
	if _, _, ok := legacyFridaServer(root4, "9.9.9", "arm64"); ok {
		t.Fatal("legacy with no verifiable digest accepted")
	}
}

func TestFridaHTMLDigestScrape(t *testing.T) {
	digest := strings.Repeat("b", 64)
	page := []byte(`<clipboard-copy aria-label="Copy to clipboard digest for other.zip" value="sha256:` + strings.Repeat("c", 64) + `"></clipboard-copy>` +
		`<clipboard-copy aria-label="Copy to clipboard digest for frida-server-9.9.9-android-arm64.xz" value="sha256:` + digest + `"></clipboard-copy>`)
	if got := fridaHTMLDigest(page, "frida-server-9.9.9-android-arm64.xz"); got != digest {
		t.Fatalf("fridaHTMLDigest = %q, want %q", got, digest)
	}
	if got := fridaHTMLDigest(page, "missing.zip"); got != "" {
		t.Fatalf("missing asset digest = %q, want empty", got)
	}
}

func TestFridaFileHashELFArch(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "frida-server")
	if err := os.WriteFile(p, fakeELF(t, 40), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := fridaFileHash(p, "arm"); err != nil {
		t.Fatalf("arm hash: %v", err)
	}
	if _, err := fridaFileHash(p, "arm64"); err == nil {
		t.Fatal("arm ELF accepted as arm64")
	}
	if !fridaELFArchOK(fakeELF(t, 183)[:64], "arm64") || fridaELFArchOK(fakeELF(t, 183)[:64], "x86") {
		t.Fatal("fridaELFArchOK inconsistent")
	}
}
