package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ulikunitz/xz"
	"obsidra/requestpolicy"
)

// Frida lifecycle hardening (ported from Biaz internal/device/frida.go +
// internal/platform/runtime_frida.go, adapted to Obsidra's adb bootstrap):
//
//   - The frida-server version is resolved from the HOST frida client
//     (frida.__version__ via python3, else `frida --version`), never guessed.
//     Only when no client can be probed do we fall back to the client version
//     pinned in docker/pip-requirements.txt (frida==17.31.1), with a note.
//   - The matching official android binary is resolved through a verified
//     chain: GitHub API asset digest -> expanded_assets page scrape ->
//     hard-pinned digest table. The .xz SHA256 is checked BEFORE bounded xz
//     decompression; the decompressed ELF architecture is then checked
//     against the device ABI. Binaries cache under
//     data/mobile/bin/frida/<version>/<arch>/ with a manifest.
//   - On device, each install gets a private directory
//     /data/local/tmp/obsidra-frida-<128-bit nonce> and a random device port
//     in 30000-49999 — never the shared default frida-server on 27042.
//     The binary's on-device sha256sum and `--version` output must match the
//     lease exactly before anything is started, and the pid is written to a
//     pidfile BEFORE exec (write-before-exec launch script).
//   - Cleanup kills by pidfile only, after verifying /proc/<pid>/exe is our
//     binary and its sha256 still matches the lease. No killall/pkill, no
//     default-path servers are ever touched.
//
// A pre-seeded legacy binary under data/mobile/bin is used ONLY as a fallback
// when the download chain fails, and only when its filename version equals
// the client version, its ELF arch matches, and its SHA256 equals a known
// verified digest (pinned binary table or a verified cache manifest).

var fridaVersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var fridaDirRe = regexp.MustCompile(`^/data/local/tmp/obsidra-frida-[a-f0-9]{32}$`)
var fridaDigestTagRe = regexp.MustCompile(`<clipboard-copy\b[^>]*>`)
var fridaDigestValueRe = regexp.MustCompile(`\bvalue="sha256:([a-f0-9]{64})"`)
var fridaFilenameVersionRe = regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`)

// fridaPinnedClientVersion mirrors docker/pip-requirements.txt (frida==17.31.1),
// the version pip installs into the main image (Dockerfile). Used only when no
// host client can be probed.
const fridaPinnedClientVersion = "17.31.1"

// Release base URLs. Package vars so tests can point the chain at httptest;
// production values are the official GitHub endpoints, and downloaded asset
// URLs are validated against fridaReleaseBase-derived exact URLs.
var (
	fridaAPIBase     = "https://api.github.com"
	fridaReleaseBase = "https://github.com/frida/frida/releases"
)

// fridaPinnedDigests are SHA256 digests of the official
// frida-server-<version>-android-<arch>.xz release assets, keyed
// "<version>/<arch>". These are the last-resort fallback when neither the
// GitHub API nor the expanded_assets page publishes a digest, and a live
// digest that disagrees with a pin fails closed.
//
// 17.31.1 entries were verified in this change against the GitHub API
// (api.github.com/repos/frida/frida/releases/tags/17.31.1) AND against the
// downloaded asset bytes. 16.7.19 entries are ported from Biaz
// (internal/platform/runtime_frida.go): GitHub publishes no digest for that
// release (API reports digest=null, confirmed here); the arm64 pin was
// spot-verified against the downloaded asset in this change, the remaining
// arches rest on Biaz's upstream verification (xz integrity + ELF arch +
// embedded version string) and are flagged unverified-here.
var fridaPinnedDigests = map[string]string{
	"17.31.1/arm64":  "5ea825e7c352bb883a95acf9a18884655864f10db9428ccf42cc5035b09d04da",
	"17.31.1/arm":    "631f4fade35720f04aab9912eca1b06a4fd1f3661a4b7c0f4d5638c18b9d5d63",
	"17.31.1/x86_64": "d10054badd8d5558bae804d53611a6021ec47a9a24cc74d59c96c8909c2963d6",
	"17.31.1/x86":    "28badd8026a9ac30a534eb396092a6344ba73dea1a8ff7b0626fbd70931482ca",
	"16.7.19/arm64":  "36ec3d7474b1ac69c4e7ec985612fae771d37ffb71cb94858bc6978f69f5e581",
	"16.7.19/arm":    "3ea56972f936d0bbba286c6b0609b36ea528bdda7162df43ba99dd4513257c77",
	"16.7.19/x86_64": "4bc938db27cbe1fec859e28f6bd34d269995a719de2f10e97e28c1bdcd9416c7",
	"16.7.19/x86":    "3b90a20d6849d8c8c127b25028354342ebbc47eca24c0d24af7900759daf7db0",
}

// fridaPinnedBinaryDigests are SHA256 digests of the DECOMPRESSED
// frida-server ELF per "<version>/<arch>". They let the legacy-binary
// fallback (and cache-hit validation) confirm a binary's identity without a
// download. 17.31.1 entries were computed in this change from the official
// assets after digest verification, xz decompression, ELF e_machine checks
// (arm64=183, arm=40, x86_64=62, x86=3) and an embedded version-string check.
var fridaPinnedBinaryDigests = map[string]string{
	"17.31.1/arm64":  "a5438558278e88dcdc5d870f3d7ee6d0b8fd290c4aac54819d4e96b9fce3958d",
	"17.31.1/arm":    "01e30e592802dc7a967b34d3e8bc5a768e14b7abbbc7dcd77c51aa0f4a3d71fa",
	"17.31.1/x86_64": "e08fe2b40393c61d1e32d41ea04f85fd8d1eec0d9037c5eec6781cb3613c0fde",
	"17.31.1/x86":    "553a1ef1f23ebb76dd50d5a85d4ee202b3c3837730e18b9169eb00178b61e942",
}

func validHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// fridaLease is the per-device install record (Biaz FridaLease equivalent).
// It is registered in-process BEFORE install so a failed/crashed install can
// still be cleaned up by identity-checked restore, and its fields are
// surfaced in the bootstrap result for audit.
type fridaLease struct {
	Directory  string `json:"directory"`
	Owner      string `json:"owner"`
	SHA256     string `json:"sha256"`
	Version    string `json:"version"`
	DevicePort int    `json:"device_port"`
	HostPort   int    `json:"host_port"`
}

func planFridaLease(version, sha string, hostPort int) (*fridaLease, error) {
	if !fridaVersionRe.MatchString(version) || !validHex64(sha) {
		return nil, fmt.Errorf("invalid frida version or file digest")
	}
	if hostPort < 1024 || hostPort > 65535 {
		return nil, fmt.Errorf("invalid frida host port %d", hostPort)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	owner := hex.EncodeToString(nonce)
	devicePort := 30000 + (int(nonce[0])*256+int(nonce[1]))%20000
	return &fridaLease{
		Directory:  "/data/local/tmp/obsidra-frida-" + owner,
		Owner:      owner,
		SHA256:     sha,
		Version:    version,
		HostPort:   hostPort,
		DevicePort: devicePort,
	}, nil
}

func validFridaLease(f *fridaLease) bool {
	if f == nil || !fridaDirRe.MatchString(f.Directory) ||
		strings.TrimPrefix(f.Directory, "/data/local/tmp/obsidra-frida-") != f.Owner ||
		!fridaVersionRe.MatchString(f.Version) || !validHex64(f.SHA256) ||
		f.HostPort < 1024 || f.HostPort > 65535 ||
		f.DevicePort < 30000 || f.DevicePort >= 50000 {
		return false
	}
	return true
}

// In-process lease registry keyed by adb serial. The device agent's /release
// remains authoritative for tunnel/lease teardown; this registry drives the
// server-side best-effort frida restore before release and reuse detection
// on re-bootstrap. Entries self-heal: reuse always re-verifies on-device
// owner/pid/exe/hash state first.
var fridaLeaseRegistry = struct {
	sync.Mutex
	bySerial map[string]*fridaLease
}{bySerial: map[string]*fridaLease{}}

func registerFridaLease(serial string, l *fridaLease) {
	fridaLeaseRegistry.Lock()
	defer fridaLeaseRegistry.Unlock()
	fridaLeaseRegistry.bySerial[serial] = l
}

func lookupFridaLease(serial string) *fridaLease {
	fridaLeaseRegistry.Lock()
	defer fridaLeaseRegistry.Unlock()
	return fridaLeaseRegistry.bySerial[serial]
}

func unregisterFridaLease(serial string, l *fridaLease) {
	fridaLeaseRegistry.Lock()
	defer fridaLeaseRegistry.Unlock()
	if cur := fridaLeaseRegistry.bySerial[serial]; l == nil || cur == l {
		delete(fridaLeaseRegistry.bySerial, serial)
	}
}

func fridaArchitecture(abi string) (string, error) {
	switch strings.TrimSpace(abi) {
	case "arm64-v8a":
		return "arm64", nil
	case "armeabi-v7a", "armeabi":
		return "arm", nil
	case "x86_64":
		return "x86_64", nil
	case "x86":
		return "x86", nil
	}
	return "", fmt.Errorf("unsupported device ABI %q for frida-server preparation", abi)
}

func pickFreeTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	return port, ln.Close()
}

// --- host frida client version resolution ---

// fridaVersionProber returns (version, source) or ("","") when unavailable.
type fridaVersionProber func(ctx context.Context) (string, string)

func parseFridaVersionOutput(out string) string {
	for _, line := range strings.Split(out, "\n") {
		v := strings.TrimSpace(line)
		if fridaVersionRe.MatchString(v) {
			return v
		}
	}
	return ""
}

func execFridaVersionProber(source, name string, args ...string) fridaVersionProber {
	return func(ctx context.Context) (string, string) {
		path, err := exec.LookPath(name)
		if err != nil {
			return "", ""
		}
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(pctx, path, args...).Output()
		if err != nil {
			return "", ""
		}
		if v := parseFridaVersionOutput(string(out)); v != "" {
			return v, source
		}
		return "", ""
	}
}

// fridaClientProbers mirrors Biaz's host probe order: python frida.__version__
// first (the main image installs frida==17.31.1 via pip3), then the frida CLI.
var fridaClientProbers = []fridaVersionProber{
	execFridaVersionProber("python3:frida.__version__", "python3", "-c", "import frida; print(frida.__version__)"),
	execFridaVersionProber("python:frida.__version__", "python", "-c", "import frida; print(frida.__version__)"),
	execFridaVersionProber("frida --version", "frida", "--version"),
}

// resolveFridaClientVersion returns the host frida client version and how it
// was determined. OBSIDRA_FRIDA_CLIENT_VERSION (validated) wins; probers run
// next; the pip-pinned client version is the documented last resort.
func resolveFridaClientVersion(ctx context.Context) (string, string) {
	if v := strings.TrimSpace(os.Getenv("OBSIDRA_FRIDA_CLIENT_VERSION")); fridaVersionRe.MatchString(v) {
		return v, "env:OBSIDRA_FRIDA_CLIENT_VERSION"
	}
	for _, probe := range fridaClientProbers {
		if v, src := probe(ctx); fridaVersionRe.MatchString(v) {
			if src == "" {
				src = "probe"
			}
			return v, src
		}
	}
	return fridaPinnedClientVersion, "pinned-fallback:docker/pip-requirements.txt frida==17.31.1"
}

// --- verified binary resolution (cache + download chain) ---

type fridaCachedBinary struct {
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
	SHA256       string `json:"sha256"`
}

func readFridaManifest(path string) []byte {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return nil
	}
	return raw
}

var fridaELFMachines = map[string]uint16{"arm64": 183, "arm": 40, "x86_64": 62, "x86": 3}

func fridaELFArchOK(header []byte, arch string) bool {
	machine, ok := fridaELFMachines[arch]
	if !ok || len(header) < 20 {
		return false
	}
	return string(header[:4]) == "\x7fELF" && header[5] == 1 && binary.LittleEndian.Uint16(header[18:20]) == machine
}

// fridaFileHash streams a cached/downloaded binary, verifies its ELF header
// matches the expected architecture, and returns its SHA256.
func fridaFileHash(path, arch string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 64 || info.Size() > 256<<20 {
		return "", fmt.Errorf("invalid frida binary file")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	header := make([]byte, 64)
	if _, err = io.ReadFull(f, header); err != nil {
		return "", err
	}
	if !fridaELFArchOK(header, arch) {
		return "", fmt.Errorf("frida binary architecture mismatch for %s", arch)
	}
	h := sha256.New()
	h.Write(header)
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fridaHTMLDigest(page []byte, name string) string {
	for _, tag := range fridaDigestTagRe.FindAll(page, -1) {
		if !strings.Contains(string(tag), `aria-label="Copy to clipboard digest for `+name+`"`) {
			continue
		}
		if value := fridaDigestValueRe.FindSubmatch(tag); len(value) == 2 {
			return string(value[1])
		}
	}
	return ""
}

func isLoopbackHostname(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func fridaDownloadHTTPClient() *http.Client {
	// Assets reach tens of megabytes; the caller's context bounds the
	// attempt — no fixed client-wide timeout (metadata calls clone with 8s).
	return &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 5 || r.URL.User != nil {
			return fmt.Errorf("invalid frida download redirect")
		}
		if r.URL.Scheme == "https" {
			return nil
		}
		// Plain HTTP is accepted only to loopback (httptest in unit tests);
		// production release traffic is https-only.
		if r.URL.Scheme == "http" && isLoopbackHostname(r.URL.Hostname()) {
			return nil
		}
		return fmt.Errorf("invalid frida download redirect scheme %q", r.URL.Scheme)
	}}
}

var fridaDownloadMu sync.Mutex

// resolveFridaBinary returns the local path and SHA256 of a verified
// frida-server ELF for (version, arch), using the cache at
// <cacheRoot>/frida/<version>/<arch>/ when its manifest and content hash
// verify, else downloading from the official GitHub release with digest
// verification BEFORE decompression (see package comment for the chain).
func resolveFridaBinary(ctx context.Context, cacheRoot, version, arch string) (string, string, error) {
	if !fridaVersionRe.MatchString(version) {
		return "", "", fmt.Errorf("invalid frida version %q", version)
	}
	if _, ok := fridaELFMachines[arch]; !ok {
		return "", "", fmt.Errorf("invalid frida architecture %q", arch)
	}
	fridaDownloadMu.Lock()
	defer fridaDownloadMu.Unlock()

	dir := filepath.Join(cacheRoot, "frida", version, arch)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	path := filepath.Join(dir, "frida-server")
	key := version + "/" + arch
	var cached fridaCachedBinary
	if raw := readFridaManifest(filepath.Join(dir, "manifest.json")); json.Unmarshal(raw, &cached) == nil && cached.Version == version && cached.Architecture == arch && validHex64(cached.SHA256) {
		if sum, e := fridaFileHash(path, arch); e == nil && sum == cached.SHA256 {
			if pinnedBin := fridaPinnedBinaryDigests[key]; pinnedBin == "" || pinnedBin == sum {
				return path, sum, nil
			}
		}
	}

	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	client := fridaDownloadHTTPClient()
	get := func(requestCtx context.Context, address, accept string, metadata bool) (*http.Response, error) {
		req, e := http.NewRequestWithContext(requestCtx, "GET", address, nil)
		if e != nil {
			return nil, e
		}
		req.Header.Set("User-Agent", requestpolicy.ResolveAssessmentUserAgent(""))
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		requestClient := *client
		if metadata && (requestClient.Timeout == 0 || requestClient.Timeout > 8*time.Second) {
			requestClient.Timeout = 8 * time.Second
		}
		response, e := requestClient.Do(req)
		if e != nil {
			return nil, fmt.Errorf("frida resource request failed (%s): %w", address, e)
		}
		if response.StatusCode != 200 {
			response.Body.Close()
			return nil, fmt.Errorf("frida resource unavailable (HTTP %d): %s", response.StatusCode, address)
		}
		return response, nil
	}

	name := "frida-server-" + version + "-android-" + arch + ".xz"
	wantURL := fridaReleaseBase + "/frida/frida/releases/download/" + version + "/" + name
	liveDigest := ""

	// 1) GitHub API asset digest (only trusted when the asset URL is exactly
	// the official download URL for this version/arch).
	if metadata, e := get(ctx, fridaAPIBase+"/repos/frida/frida/releases/tags/"+version, "", true); e == nil {
		raw, readErr := io.ReadAll(io.LimitReader(metadata.Body, (4<<20)+1))
		metadata.Body.Close()
		if readErr == nil && len(raw) <= 4<<20 {
			var release struct {
				Assets []struct {
					Name   string `json:"name"`
					URL    string `json:"browser_download_url"`
					Digest string `json:"digest"`
				} `json:"assets"`
			}
			if json.Unmarshal(raw, &release) == nil {
				for _, asset := range release.Assets {
					d := strings.TrimPrefix(asset.Digest, "sha256:")
					if asset.Name == name && asset.URL == wantURL && validHex64(d) {
						liveDigest = d
					}
				}
			}
		}
	}

	// 2) expanded_assets page scrape (same digest, no API rate limit).
	if liveDigest == "" {
		if page, pageErr := get(ctx, fridaReleaseBase+"/frida/frida/releases/expanded_assets/"+version, "", true); pageErr == nil {
			body, readErr := io.ReadAll(io.LimitReader(page.Body, (4<<20)+1))
			page.Body.Close()
			if readErr == nil && len(body) <= 4<<20 {
				if published := fridaHTMLDigest(body, name); validHex64(published) {
					liveDigest = published
				}
			}
		}
	}

	// 3) Hard-pinned fallback; a live digest disagreeing with a pin fails closed.
	pinned := fridaPinnedDigests[key]
	digest := liveDigest
	if pinned != "" && liveDigest != "" && !strings.EqualFold(pinned, liveDigest) {
		return "", "", fmt.Errorf("frida digest mismatch: live digest disagrees with pinned digest for %s", key)
	}
	if digest == "" {
		digest = pinned
	}
	if !validHex64(digest) {
		return "", "", fmt.Errorf("no verifiable digest for frida-server %s android-%s (API, asset page and pinned table all unavailable)", version, arch)
	}
	if u, e := url.Parse(wantURL); e != nil || u.Scheme != "https" && !isLoopbackHostname(u.Hostname()) {
		return "", "", fmt.Errorf("invalid frida download URL")
	}

	archive, err := os.CreateTemp(dir, "download-*.xz")
	if err != nil {
		return "", "", err
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	response, e := get(ctx, wantURL, "application/octet-stream", false)
	if e != nil {
		return "", "", e
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(archive, h), io.LimitReader(response.Body, (64<<20)+1))
	response.Body.Close()
	if copyErr != nil {
		return "", "", fmt.Errorf("frida download interrupted: %w", copyErr)
	}
	if n > 64<<20 || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), digest) {
		return "", "", fmt.Errorf("frida download size or digest mismatch; not deployed")
	}
	if err = archive.Close(); err != nil {
		return "", "", err
	}

	// Digest verified — only now decompress (bounded, streaming).
	file, err := os.CreateTemp(dir, "server-*")
	if err != nil {
		return "", "", err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	compressed, err := os.Open(archive.Name())
	if err != nil {
		return "", "", err
	}
	defer compressed.Close()
	xzReader, err := (xz.ReaderConfig{DictCap: 64 << 20}).NewReader(compressed)
	if err != nil {
		return "", "", fmt.Errorf("frida decompress failed: %w", err)
	}
	n, copyErr = io.Copy(file, io.LimitReader(&fridaContextReader{ctx: ctx, reader: xzReader}, (256<<20)+1))
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil || n > 256<<20 {
		return "", "", fmt.Errorf("frida decompress failed or exceeds size limit")
	}
	sum, err := fridaFileHash(file.Name(), arch)
	if err != nil {
		return "", "", err
	}
	if pinnedBin := fridaPinnedBinaryDigests[key]; pinnedBin != "" && !strings.EqualFold(pinnedBin, sum) {
		return "", "", fmt.Errorf("decompressed frida binary digest disagrees with pinned digest for %s; not deployed", key)
	}
	if err = os.Chmod(file.Name(), 0o755); err != nil {
		return "", "", err
	}
	if err = os.Rename(file.Name(), path); err != nil {
		return "", "", err
	}
	encoded, _ := json.Marshal(fridaCachedBinary{Version: version, Architecture: arch, SHA256: sum})
	manifestTmp := filepath.Join(dir, "manifest.json.tmp")
	if err = os.WriteFile(manifestTmp, encoded, 0o644); err != nil {
		return "", "", err
	}
	if err = os.Rename(manifestTmp, filepath.Join(dir, "manifest.json")); err != nil {
		os.Remove(manifestTmp)
		return "", "", err
	}
	return path, sum, nil
}

type fridaContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *fridaContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// legacyFridaServer finds a pre-seeded binary directly under
// <cacheRoot>/frida-server*android-<arch>* and accepts it ONLY when the
// filename version equals the client version, the ELF arch matches, and the
// file SHA256 equals a known verified digest (pinned binary table, or the
// verified cache manifest for the same version/arch). Returns path+sha.
func legacyFridaServer(cacheRoot, version, arch string) (string, string, bool) {
	knownSHA := fridaPinnedBinaryDigests[version+"/"+arch]
	if knownSHA == "" {
		var cached fridaCachedBinary
		raw := readFridaManifest(filepath.Join(cacheRoot, "frida", version, arch, "manifest.json"))
		if json.Unmarshal(raw, &cached) == nil && cached.Version == version && cached.Architecture == arch && validHex64(cached.SHA256) {
			knownSHA = cached.SHA256
		}
	}
	if knownSHA == "" {
		return "", "", false
	}
	matches, _ := filepath.Glob(filepath.Join(cacheRoot, "frida-server*android-"+arch+"*"))
	for _, m := range matches {
		lower := strings.ToLower(m)
		if strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".xz") {
			continue
		}
		if v := fridaFilenameVersionRe.FindString(filepath.Base(m)); v != version {
			continue
		}
		sum, err := fridaFileHash(m, arch)
		if err != nil || !strings.EqualFold(sum, knownSHA) {
			continue
		}
		return m, sum, true
	}
	return "", "", false
}

// --- on-device install / identity-checked restore ---

func pushTempFileOverADB(ctx context.Context, adbBin, serial, remotePath string, content []byte, timeout time.Duration) error {
	f, err := os.CreateTemp("", "obsidra-frida-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(content); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	out, err := runADBQuick(ctx, adbBin, timeout, "-s", serial, "push", f.Name(), remotePath)
	if err != nil {
		return fmt.Errorf("adb push %s: %s", remotePath, out)
	}
	return nil
}

// installFridaOverADB deploys a verified local binary under the lease's
// private directory, verifies on-device sha256 + --version exactly, starts
// the server via a write-before-exec pidfile launch script on the lease's
// random device port, and creates the adb forward with --no-rebind. The
// caller must have registered the lease first.
func installFridaOverADB(ctx context.Context, adbBin, serial string, lease *fridaLease, localPath string) error {
	if !validFridaLease(lease) {
		return fmt.Errorf("invalid frida lease")
	}
	dir := lease.Directory
	if out, err := runADBQuick(ctx, adbBin, 15*time.Second, "-s", serial, "shell", "mkdir", "-m", "700", dir); err != nil {
		return fmt.Errorf("create private frida dir %s (not overwriting): %s", dir, out)
	}
	if err := pushTempFileOverADB(ctx, adbBin, serial, dir+"/owner", []byte(lease.Owner), 30*time.Second); err != nil {
		return fmt.Errorf("store frida ownership marker: %w", err)
	}
	binary := dir + "/frida-server"
	if out, err := runADBQuick(ctx, adbBin, 180*time.Second, "-s", serial, "push", localPath, binary); err != nil {
		return fmt.Errorf("push frida-server: %s", out)
	}
	out, err := runADBQuick(ctx, adbBin, 30*time.Second, "-s", serial, "shell", "sha256sum", binary)
	fields := strings.Fields(out)
	if err != nil || len(fields) < 1 || !strings.EqualFold(fields[0], lease.SHA256) {
		return fmt.Errorf("on-device frida-server sha256 mismatch; not started")
	}
	if out, err := runADBQuick(ctx, adbBin, 15*time.Second, "-s", serial, "shell", "chmod", "700", binary); err != nil {
		return fmt.Errorf("chmod frida-server: %s", out)
	}
	out, err = runADBQuick(ctx, adbBin, 15*time.Second, "-s", serial, "shell", binary, "--version")
	actual := strings.TrimSpace(out)
	if err != nil || !fridaVersionRe.MatchString(actual) {
		return fmt.Errorf("cannot verify on-device frida-server version (lease %s); not started", lease.Version)
	}
	if actual != lease.Version {
		return fmt.Errorf("on-device frida version %s does not match client %s; not started", actual, lease.Version)
	}
	// Pid recorded on-device BEFORE exec: the inner sh writes $$ (its own
	// pid) to the pidfile, then execs frida-server in the same process, so
	// the pidfile always names the server even if the host crashes next.
	launch := fmt.Sprintf("#!/bin/sh\nnohup sh -c 'echo $$ > %s/pid; exec %s -l 127.0.0.1:%d' > %s/server.log 2>&1 < /dev/null &\n", dir, binary, lease.DevicePort, dir)
	if err := pushTempFileOverADB(ctx, adbBin, serial, dir+"/launch.sh", []byte(launch), 30*time.Second); err != nil {
		return fmt.Errorf("write frida launch script: %w", err)
	}
	if out, err := runADBQuick(ctx, adbBin, 15*time.Second, "-s", serial, "shell", "sh", dir+"/launch.sh"); err != nil {
		return fmt.Errorf("start frida-server: %s", out)
	}
	pid := ""
	for i := 0; i < 10 && pid == ""; i++ {
		pout, perr := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell", "cat", dir+"/pid")
		if perr == nil {
			if p := strings.TrimSpace(pout); p != "" && strings.IndexFunc(p, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
				pid = p
			}
		}
		if pid == "" {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
	}
	alive := false
	if pid != "" {
		aout, aerr := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell", "test", "-d", "/proc/"+pid)
		alive = aerr == nil && aout == ""
	}
	if !alive {
		logTail, _ := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "shell", "cat", dir+"/server.log")
		logTail = strings.TrimSpace(logTail)
		if len(logTail) > 500 {
			logTail = logTail[len(logTail)-500:]
		}
		return fmt.Errorf("frida-server exited immediately after launch (server.log: %s)", logTail)
	}
	// Host port was probed free moments ago; retry with a fresh ephemeral
	// port if we lose that race. --no-rebind never steals an existing mapping.
	forwarded := false
	for attempt := 0; attempt < 3 && !forwarded; attempt++ {
		local := fmt.Sprintf("tcp:%d", lease.HostPort)
		remote := fmt.Sprintf("tcp:%d", lease.DevicePort)
		if _, ferr := runADBQuick(ctx, adbBin, 15*time.Second, "-s", serial, "forward", "--no-rebind", local, remote); ferr == nil {
			forwarded = true
			break
		}
		if attempt < 2 {
			fresh, perr := pickFreeTCPPort()
			if perr != nil {
				break
			}
			lease.HostPort = fresh
		}
	}
	if !forwarded {
		return fmt.Errorf("frida adb forward conflict; existing mappings untouched")
	}
	return nil
}

// fridaForwardPresent reports whether `adb forward --list` shows exactly our
// serial/host/device port mapping.
func fridaForwardPresent(ctx context.Context, adbBin, serial string, lease *fridaLease) bool {
	out, err := runADBQuick(ctx, adbBin, 10*time.Second, "forward", "--list")
	if err != nil {
		return false
	}
	local := fmt.Sprintf("tcp:%d", lease.HostPort)
	remote := fmt.Sprintf("tcp:%d", lease.DevicePort)
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == serial && f[1] == local && f[2] == remote {
			return true
		}
	}
	return false
}

// checkFridaLeaseAlive verifies on-device owner marker, pidfile pid,
// /proc/<pid>/exe identity and binary sha256 in one adb round trip. Returns
// the pid when every identity check passes.
func checkFridaLeaseAlive(ctx context.Context, adbBin, serial string, lease *fridaLease) (string, bool) {
	if !validFridaLease(lease) {
		return "", false
	}
	script := fmt.Sprintf(`d=%s
[ "$(cat "$d/owner" 2>/dev/null)" = %s ] || exit 71
p=$(cat "$d/pid" 2>/dev/null); case "$p" in ''|*[!0-9]*) exit 72;; esac
[ -d /proc/$p ] || exit 73
[ "$(readlink /proc/$p/exe)" = "$d/frida-server" ] || exit 74
[ "$(sha256sum "$d/frida-server" | cut -d ' ' -f 1)" = %s ] || exit 75
echo $p`, lease.Directory, lease.Owner, lease.SHA256)
	out, err := runADBQuick(ctx, adbBin, 20*time.Second, "-s", serial, "shell", "sh -c "+shellSingleQuote(script))
	pid := strings.TrimSpace(out)
	if err != nil || pid == "" || strings.IndexFunc(pid, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return "", false
	}
	return pid, true
}

// restoreFridaOverADB removes the adb forward (only if it is still exactly
// ours) and kills the server by pidfile after /proc exe + sha256 identity
// checks, then removes the private directory. Never uses killall/pkill or
// default server paths. The restore script lives beside the private dir so
// cleanup stays possible when the dir is already gone, and removes itself
// on success.
func restoreFridaOverADB(ctx context.Context, adbBin, serial string, lease *fridaLease) error {
	if !validFridaLease(lease) {
		return fmt.Errorf("invalid frida lease")
	}
	if out, err := runADBQuick(ctx, adbBin, 10*time.Second, "forward", "--list"); err == nil {
		local := fmt.Sprintf("tcp:%d", lease.HostPort)
		remote := fmt.Sprintf("tcp:%d", lease.DevicePort)
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) >= 3 && f[1] == local {
				if f[0] != serial || f[2] != remote {
					return fmt.Errorf("frida forward %s was changed by someone else; left untouched", local)
				}
				if _, rerr := runADBQuick(ctx, adbBin, 10*time.Second, "-s", serial, "forward", "--remove", local); rerr != nil {
					return fmt.Errorf("remove frida forward %s: %v", local, rerr)
				}
			}
		}
	}
	script := fmt.Sprintf(`d=%s
if [ ! -e "$d" ]; then rm -f "$0"; echo OBSIDRA_FRIDA_RESTORED; exit 0; fi
[ "$(cat "$d/owner" 2>/dev/null)" = %s ] || exit 71
if [ -f "$d/pid" ]; then
 p=$(cat "$d/pid"); case "$p" in ''|*[!0-9]*) exit 72;; esac
 if [ -d /proc/$p ]; then
  [ "$(readlink /proc/$p/exe)" = "$d/frida-server" ] || exit 73
  [ "$(sha256sum "$d/frida-server" | cut -d ' ' -f 1)" = %s ] || exit 74
  kill -TERM "$p" || exit 75
  i=0; while [ -d /proc/$p ] && [ "$i" -lt 30 ]; do sleep 0.1; i=$((i+1)); done
  [ ! -d /proc/$p ] || exit 76
 fi
fi
rm -f "$d/frida-server" "$d/owner" "$d/pid" "$d/server.log" "$d/launch.sh" || exit 77
rmdir "$d" || exit 78
rm -f "$0"
echo OBSIDRA_FRIDA_RESTORED`, lease.Directory, lease.Owner, lease.SHA256)
	restorePath := lease.Directory + ".restore.sh"
	if err := pushTempFileOverADB(ctx, adbBin, serial, restorePath, []byte(script), 30*time.Second); err != nil {
		return fmt.Errorf("write frida restore script: %w", err)
	}
	out, err := runADBQuick(ctx, adbBin, 30*time.Second, "-s", serial, "shell", "sh", restorePath)
	if err != nil || !strings.Contains(out, "OBSIDRA_FRIDA_RESTORED") {
		return fmt.Errorf("frida process/dir ownership unconfirmed; restore log retained on device")
	}
	return nil
}

// stopFridaForSerial best-effort restores the frida lease registered for a
// serial (used before device-agent release). No lease = no-op.
func stopFridaForSerial(ctx context.Context, serial string) {
	lease := lookupFridaLease(serial)
	if lease == nil || !validFridaLease(lease) {
		return
	}
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		return
	}
	if err := restoreFridaOverADB(ctx, adbBin, serial, lease); err == nil {
		unregisterFridaLease(serial, lease)
	}
}

func (s *Server) fridaBinRoot() string {
	if s == nil || s.m == nil || s.m.DataDir() == "" {
		return ""
	}
	return filepath.Join(s.m.DataDir(), "mobile", "bin")
}

// startFridaOverADB resolves a version-matched, hash-verified frida-server
// for the device ABI and installs it under a fresh private lease, or reuses
// the registered lease when its on-device identity still verifies and its
// forward is intact. Returns the lease; notes carry non-fatal provenance
// (probe fallback, legacy fallback) for the bootstrap result.
func (s *Server) startFridaOverADB(ctx context.Context, adbBin, serial, abi string) (*fridaLease, []string, error) {
	var notes []string
	binRoot := s.fridaBinRoot()
	if binRoot == "" {
		return nil, notes, fmt.Errorf("no data dir for frida cache")
	}
	arch, archErr := fridaArchitecture(abi)
	if archErr != nil {
		probeOut, perr := runADBQuick(ctx, adbBin, 15*time.Second, "-s", serial, "shell", "getprop", "ro.product.cpu.abi")
		if perr != nil {
			return nil, notes, fmt.Errorf("cannot determine device ABI: %v", perr)
		}
		arch, archErr = fridaArchitecture(probeOut)
		if archErr != nil {
			return nil, notes, archErr
		}
		notes = append(notes, fmt.Sprintf("device ABI from getprop %q -> frida arch %s", strings.TrimSpace(probeOut), arch))
	}

	version, versionSource := resolveFridaClientVersion(ctx)
	if strings.HasPrefix(versionSource, "pinned-fallback") {
		notes = append(notes, fmt.Sprintf("host frida client version not probed; assuming pinned client %s — verify with `frida --version`", version))
	}

	// Reuse a live registered lease for this serial (identity re-verified
	// on-device); otherwise restore whatever is there and install fresh.
	if existing := lookupFridaLease(serial); existing != nil && validFridaLease(existing) {
		if _, alive := checkFridaLeaseAlive(ctx, adbBin, serial, existing); alive && existing.Version == version && fridaForwardPresent(ctx, adbBin, serial, existing) {
			return existing, notes, nil
		}
		_ = restoreFridaOverADB(ctx, adbBin, serial, existing)
		unregisterFridaLease(serial, existing)
	}

	localPath, sha, rerr := resolveFridaBinary(ctx, binRoot, version, arch)
	if rerr != nil {
		if lp, lsha, ok := legacyFridaServer(binRoot, version, arch); ok {
			notes = append(notes, fmt.Sprintf("frida download/cache failed (%v); using verified legacy local binary %s (version+sha256 pinned)", rerr, filepath.Base(lp)))
			localPath, sha = lp, lsha
		} else {
			return nil, notes, fmt.Errorf("resolve frida-server %s android-%s: %w (no verified legacy local binary)", version, arch, rerr)
		}
	}

	hostPort, err := pickFreeTCPPort()
	if err != nil {
		return nil, notes, fmt.Errorf("pick frida host port: %w", err)
	}
	lease, err := planFridaLease(version, sha, hostPort)
	if err != nil {
		return nil, notes, err
	}
	registerFridaLease(serial, lease)
	if err := installFridaOverADB(ctx, adbBin, serial, lease, localPath); err != nil {
		_ = restoreFridaOverADB(ctx, adbBin, serial, lease)
		unregisterFridaLease(serial, lease)
		return nil, notes, err
	}
	return lease, notes, nil
}
