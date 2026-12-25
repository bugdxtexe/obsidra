package browser

// Tests for Phase 3 Task 6: evidence capture with provenance, protected
// artifacts under the lease's evidence directory, the append-style evidence
// manifest, and hostile-input-safe HAR import into the traffic store with
// deterministic content-addressed exchange ids.
//
// The HAR path runs against a REAL traffic store opened through traffic.Open
// on a test temp directory (the SQLite-backed pattern the traffic package's
// own tests use), so idempotence, blob spill and hash verification are
// proven against the production importer, not a fake of it. The capture
// fakes mirror what the real backends do: the screenshot fake stores its PNG
// through the same Task 2 helpers the CDP backend uses, so the recorder
// verifies genuinely stored bytes.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/traffic"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// evidenceLease builds a lease over the given artifact root. withIntent
// controls the nullable intent reference, because the anchor path must be
// honest about leases that hold no intent node.
func evidenceLease(root string, withIntent bool) db.BrowserLease {
	lease := db.BrowserLease{
		ID:           9,
		TaskID:       4,
		Engine:       "obscura-cdp",
		ProfilePath:  "profiles/task-4/main",
		Owner:        "evidence-test",
		Status:       db.BrowserLeaseStatusActive,
		ArtifactRoot: root,
		Endpoint:     map[string]any{"cdp": "http://127.0.0.1:9222"},
	}
	if withIntent {
		lease.IntentID = int64Ptr(61)
	}
	return lease
}

// evidenceFakeSession is the backend session the capture tests drive. Its
// Screenshot stores a real PNG through the same Task 2 write path the real
// backends use (so the recorder's hash verification reads genuinely stored
// bytes), and its CaptureBytes serves the raw-bytes kinds the way a session
// with a capture source does.
type evidenceFakeSession struct {
	lease      db.BrowserLease
	png        []byte
	sources    map[CaptureKind][]byte
	sourceErrs map[CaptureKind]error
	// corruptSHA makes Screenshot record a digest that does not match the
	// stored bytes, proving the recorder verifies instead of trusting.
	corruptSHA    bool
	screenshotErr error
}

func (s *evidenceFakeSession) Capabilities() Capabilities { return Capabilities{StorageState: true} }
func (s *evidenceFakeSession) Navigate(context.Context, string) error {
	return nil
}
func (s *evidenceFakeSession) Evaluate(context.Context, string) (json.RawMessage, error) {
	return json.RawMessage("null"), nil
}
func (s *evidenceFakeSession) StorageState(context.Context) ([]byte, error) {
	return []byte(`{"cookies":[],"origins":[]}`), nil
}
func (s *evidenceFakeSession) SetStorageState(context.Context, []byte) error { return nil }
func (s *evidenceFakeSession) Close(context.Context) error                   { return nil }

func (s *evidenceFakeSession) Lease() db.BrowserLease { return s.lease }

func (s *evidenceFakeSession) CaptureBytes(ctx context.Context, kind CaptureKind) ([]byte, error) {
	if err, ok := s.sourceErrs[kind]; ok {
		return nil, err
	}
	data, ok := s.sources[kind]
	if !ok {
		return nil, fmt.Errorf("evidence fake: no source bytes configured for kind %q", kind)
	}
	return data, nil
}

func (s *evidenceFakeSession) Screenshot(ctx context.Context, opts ScreenshotOptions) (Artifact, error) {
	if s.screenshotErr != nil {
		return Artifact{}, s.screenshotErr
	}
	width, height, err := pngDimensions(s.png)
	if err != nil {
		return Artifact{}, err
	}
	name := fmt.Sprintf("screenshot-%d-%s.png", time.Now().UnixNano(), "deadbeef")
	path, sha, err := writeArtifactBytes(s.lease.ArtifactRoot, name, s.png)
	if err != nil {
		return Artifact{}, err
	}
	if s.corruptSHA {
		sha = strings.Repeat("0", 64)
	}
	return screenshotArtifact(s.lease, "evidence-fake", path, sha, width, height), nil
}

var _ CaptureSource = (*evidenceFakeSession)(nil)
var _ Session = (*evidenceFakeSession)(nil)

// evidenceAnchorRecorder records every anchor callback so tests can prove
// provenance flowed (and that no callback happens without an intent node).
type evidenceAnchorRecorder struct {
	mu        sync.Mutex
	artifacts []Artifact
	err       error
}

func (a *evidenceAnchorRecorder) Anchor(artifact Artifact) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.artifacts = append(a.artifacts, artifact)
	return a.err
}

func (a *evidenceAnchorRecorder) calls() []Artifact {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Artifact(nil), a.artifacts...)
}

// openEvidenceTraffic opens a real traffic store on a fresh temp directory.
// The proxy address binds port zero and is never started, exactly like the
// traffic package's own archive tests.
func openEvidenceTraffic(t *testing.T) (*traffic.Traffic, string) {
	t.Helper()
	dir := t.TempDir()
	tr, err := traffic.Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("traffic.Open: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr, dir
}

// manifestRecordTest mirrors one manifest registry record.
type manifestRecordTest struct {
	SHA256       string         `json:"sha256"`
	MIME         string         `json:"mime"`
	Path         string         `json:"path"`
	Width        int64          `json:"width"`
	Height       int64          `json:"height"`
	Duration     int64          `json:"duration"`
	LeaseID      int64          `json:"lease_id"`
	TaskID       int64          `json:"task_id"`
	IntentID     *int64         `json:"intent_id"`
	FindingID    *int64         `json:"finding_id"`
	Source       map[string]any `json:"source"`
	AnchorStatus string         `json:"anchor_status"`
}

// evidenceManifestTest mirrors the on-disk evidence manifest.
type evidenceManifestTest struct {
	Version   int                  `json:"version"`
	LeaseID   int64                `json:"lease_id"`
	TaskID    int64                `json:"task_id"`
	Artifacts []manifestRecordTest `json:"artifacts"`
}

func evidenceManifestPath(root string) string {
	return filepath.Join(root, "evidence", "manifest.json")
}

func readEvidenceManifest(t *testing.T, root string) evidenceManifestTest {
	t.Helper()
	raw, err := os.ReadFile(evidenceManifestPath(root))
	if err != nil {
		t.Fatalf("read evidence manifest: %v", err)
	}
	var m evidenceManifestTest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode evidence manifest: %v", err)
	}
	return m
}

func assertDirPerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("directory %s mode = %o, want %o", path, info.Mode().Perm(), want)
	}
}

func assertFilePerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("file %s mode = %o, want %o", path, info.Mode().Perm(), want)
	}
}

// harEntrySpec describes one HAR entry for buildHAR.
type harEntrySpec struct {
	Method      string
	URL         string
	Status      int
	ReqMIME     string
	ReqBody     string
	RespMIME    string
	RespBody    string
	RespBase64  bool
	Base64Text  string
	ReqHeaders  [][2]string
	RespHeaders [][2]string
	Started     string
	DropURL     bool
}

func (e harEntrySpec) method() string {
	if e.Method == "" {
		return "GET"
	}
	return e.Method
}

func (e harEntrySpec) status() int {
	if e.Status == 0 {
		return 200
	}
	return e.Status
}

func (e harEntrySpec) started() string {
	if e.Started == "" {
		return "2026-11-19T10:00:00Z"
	}
	return e.Started
}

func (e harEntrySpec) reqMIME() string {
	if e.ReqMIME == "" {
		return "text/plain"
	}
	return e.ReqMIME
}

func (e harEntrySpec) respMIME() string {
	if e.RespMIME == "" {
		return "application/json"
	}
	return e.RespMIME
}

func harHeaderList(pairs [][2]string) []map[string]string {
	out := make([]map[string]string, 0, len(pairs))
	for _, p := range pairs {
		out = append(out, map[string]string{"name": p[0], "value": p[1]})
	}
	return out
}

// buildHAR marshals a HAR 1.2 document with the given entries.
func buildHAR(t *testing.T, entries ...harEntrySpec) []byte {
	t.Helper()
	return buildHARCreator(t, "evidence-test", entries...)
}

func buildHARCreator(t *testing.T, creator string, entries ...harEntrySpec) []byte {
	t.Helper()
	out := make([]any, 0, len(entries))
	for _, e := range entries {
		reqHeaders := harHeaderList(e.ReqHeaders)
		if e.ReqBody != "" {
			reqHeaders = append(reqHeaders, map[string]string{"name": "Content-Type", "value": e.reqMIME()})
		}
		request := map[string]any{
			"method":      e.method(),
			"httpVersion": "HTTP/1.1",
			"headers":     reqHeaders,
			"queryString": []any{},
			"cookies":     []any{},
			"headersSize": -1,
			"bodySize":    len(e.ReqBody),
		}
		if e.ReqBody != "" {
			request["postData"] = map[string]any{"mimeType": e.reqMIME(), "text": e.ReqBody}
		}
		if !e.DropURL {
			rawURL := e.URL
			if rawURL == "" {
				rawURL = "https://target.example/api/login"
			}
			request["url"] = rawURL
		}
		content := map[string]any{"size": len(e.RespBody), "mimeType": e.respMIME()}
		if e.Base64Text != "" {
			content["encoding"] = "base64"
			content["text"] = e.Base64Text
		} else if e.RespBase64 {
			content["encoding"] = "base64"
			content["text"] = base64.StdEncoding.EncodeToString([]byte(e.RespBody))
		} else {
			content["text"] = e.RespBody
		}
		entry := map[string]any{
			"startedDateTime": e.started(),
			"time":            12.5,
			"request":         request,
			"response": map[string]any{
				"status":      e.status(),
				"statusText":  "OK",
				"httpVersion": "HTTP/1.1",
				"headers":     harHeaderList(e.RespHeaders),
				"cookies":     []any{},
				"content":     content,
				"redirectURL": "",
				"headersSize": -1,
				"bodySize":    len(e.RespBody),
			},
			"cache":   map[string]any{},
			"timings": map[string]any{"send": 1, "wait": 2, "receive": 3},
		}
		out = append(out, entry)
	}
	doc := map[string]any{"log": map[string]any{
		"version": "1.2",
		"creator": map[string]any{"name": creator, "version": "1.0"},
		"entries": out,
	}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal test HAR: %v", err)
	}
	return raw
}

// ---------------------------------------------------------------------------
// Capture
// ---------------------------------------------------------------------------

func TestEvidenceCaptureScreenshotRegistersVerifiedArtifact(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, true)
	lease.FindingID = int64Ptr(5)
	anchor := &evidenceAnchorRecorder{}
	recorder := NewEvidenceRecorder(nil, anchor.Anchor)
	session := &evidenceFakeSession{lease: lease, png: testPNGBytes(t, 12, 9)}

	artifact, err := recorder.Capture(context.Background(), session, CaptureScreenshot)
	if err != nil {
		t.Fatalf("Capture screenshot: %v", err)
	}

	data, err := os.ReadFile(artifact.Path)
	if err != nil {
		t.Fatalf("read stored artifact: %v", err)
	}
	if artifact.SHA256 != shaHex(data) {
		t.Fatal("artifact SHA256 does not match the stored bytes")
	}
	if !strings.HasPrefix(artifact.Path, filepath.Join(root, "evidence")) {
		t.Fatalf("artifact path %q is outside the lease evidence directory", artifact.Path)
	}
	assertFilePerm(t, artifact.Path, 0o600)
	assertDirPerm(t, filepath.Join(root, "evidence"), 0o700)
	assertFilePerm(t, evidenceManifestPath(root), 0o600)

	if artifact.MIME != "image/png" {
		t.Fatalf("artifact MIME = %q, want image/png", artifact.MIME)
	}
	if artifact.Width != 12 || artifact.Height != 9 {
		t.Fatalf("artifact dimensions = %dx%d, want 12x9", artifact.Width, artifact.Height)
	}
	if artifact.LeaseID != lease.ID || artifact.TaskID != lease.TaskID {
		t.Fatalf("artifact provenance = lease %d task %d, want lease %d task %d",
			artifact.LeaseID, artifact.TaskID, lease.ID, lease.TaskID)
	}
	if artifact.IntentID == nil || *artifact.IntentID != 61 {
		t.Fatalf("artifact IntentID = %v, want 61", artifact.IntentID)
	}
	if artifact.FindingID == nil || *artifact.FindingID != 5 {
		t.Fatalf("artifact FindingID = %v, want 5", artifact.FindingID)
	}
	if artifact.Source["kind"] != "screenshot" || artifact.Source["backend"] != "evidence-fake" {
		t.Fatalf("artifact source = %v", artifact.Source)
	}

	manifest := readEvidenceManifest(t, root)
	if manifest.Version != 1 || len(manifest.Artifacts) != 1 {
		t.Fatalf("manifest = version %d with %d artifacts, want version 1 with 1", manifest.Version, len(manifest.Artifacts))
	}
	record := manifest.Artifacts[0]
	if record.SHA256 != artifact.SHA256 || record.Path != artifact.Path || record.MIME != "image/png" {
		t.Fatalf("manifest record = %+v", record)
	}
	if record.LeaseID != lease.ID || record.TaskID != lease.TaskID {
		t.Fatalf("manifest record provenance = lease %d task %d", record.LeaseID, record.TaskID)
	}
	if record.IntentID == nil || *record.IntentID != 61 || record.FindingID == nil || *record.FindingID != 5 {
		t.Fatalf("manifest record intent/finding = %v/%v", record.IntentID, record.FindingID)
	}
	if record.Width != 12 || record.Height != 9 {
		t.Fatalf("manifest record dimensions = %dx%d", record.Width, record.Height)
	}
	if record.AnchorStatus != "anchored" {
		t.Fatalf("manifest record anchor status = %q, want anchored", record.AnchorStatus)
	}

	calls := anchor.calls()
	if len(calls) != 1 {
		t.Fatalf("anchor called %d times, want 1", len(calls))
	}
	if calls[0].SHA256 != artifact.SHA256 || calls[0].IntentID == nil || *calls[0].IntentID != 61 {
		t.Fatalf("anchor received %+v", calls[0])
	}
}

func TestEvidenceCaptureWithoutIntentRecordsNoAnchor(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, false)
	anchor := &evidenceAnchorRecorder{}
	recorder := NewEvidenceRecorder(nil, anchor.Anchor)
	session := &evidenceFakeSession{lease: lease, png: testPNGBytes(t, 4, 4)}

	artifact, err := recorder.Capture(context.Background(), session, CaptureScreenshot)
	if err != nil {
		t.Fatalf("Capture screenshot: %v", err)
	}
	if artifact.IntentID != nil {
		t.Fatalf("artifact IntentID = %v, want nil", artifact.IntentID)
	}
	if calls := anchor.calls(); len(calls) != 0 {
		t.Fatalf("anchor called %d times without an intent node, want 0", len(calls))
	}
	manifest := readEvidenceManifest(t, root)
	if manifest.Artifacts[0].AnchorStatus != "no_intent" {
		t.Fatalf("manifest anchor status = %q, want no_intent", manifest.Artifacts[0].AnchorStatus)
	}
}

func TestEvidenceCaptureAnchorFailureIsHonestNotFatal(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, true)
	anchor := &evidenceAnchorRecorder{err: errors.New("anchor wiring exploded")}
	recorder := NewEvidenceRecorder(nil, anchor.Anchor)
	session := &evidenceFakeSession{lease: lease, png: testPNGBytes(t, 4, 4)}

	artifact, err := recorder.Capture(context.Background(), session, CaptureScreenshot)
	if err != nil {
		t.Fatalf("Capture screenshot with failing anchor: %v", err)
	}
	if artifact.SHA256 == "" {
		t.Fatal("capture returned no artifact")
	}
	manifest := readEvidenceManifest(t, root)
	if manifest.Artifacts[0].AnchorStatus != "failed" {
		t.Fatalf("manifest anchor status = %q, want failed", manifest.Artifacts[0].AnchorStatus)
	}
}

func TestEvidenceCaptureWithoutAnchorWiringIsRecorded(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(nil, nil)
	session := &evidenceFakeSession{lease: lease, png: testPNGBytes(t, 4, 4)}

	if _, err := recorder.Capture(context.Background(), session, CaptureScreenshot); err != nil {
		t.Fatalf("Capture screenshot without anchor wiring: %v", err)
	}
	manifest := readEvidenceManifest(t, root)
	if manifest.Artifacts[0].AnchorStatus != "not_wired" {
		t.Fatalf("manifest anchor status = %q, want not_wired", manifest.Artifacts[0].AnchorStatus)
	}
}

func TestEvidenceCaptureSourceKindsSHAAddressedAndSniffed(t *testing.T) {
	sources := map[CaptureKind][]byte{
		CaptureTrace:    []byte(`{"traceEvents":[{"name":"Navigation"}]}`),
		CaptureHAR:      []byte(`{"log":{"version":"1.2","entries":[]}}`),
		CaptureWSFrame:  []byte(`{"type":"frame","payload":"hello"}`),
		CaptureSSEEvent: []byte("event: message\ndata: hello\n\n"),
	}
	wantMIME := map[CaptureKind]string{
		CaptureTrace:    "application/json",
		CaptureHAR:      "application/json",
		CaptureWSFrame:  "application/json",
		CaptureSSEEvent: "text/event-stream",
	}
	wantExt := map[CaptureKind]string{
		CaptureTrace:    ".json",
		CaptureHAR:      ".json",
		CaptureWSFrame:  ".json",
		CaptureSSEEvent: ".txt",
	}
	root := t.TempDir()
	lease := evidenceLease(root, true)
	anchor := &evidenceAnchorRecorder{}
	recorder := NewEvidenceRecorder(nil, anchor.Anchor)

	for kind, bytes := range sources {
		session := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{kind: bytes}}
		artifact, err := recorder.Capture(context.Background(), session, kind)
		if err != nil {
			t.Fatalf("Capture %s: %v", kind, err)
		}
		sha := shaHex(bytes)
		if artifact.SHA256 != sha {
			t.Fatalf("Capture %s sha = %s, want %s", kind, artifact.SHA256, sha)
		}
		if want := fmt.Sprintf("%s-%s%s", kind, sha, wantExt[kind]); filepath.Base(artifact.Path) != want {
			t.Fatalf("Capture %s stored %q, want SHA-addressed name %q", kind, filepath.Base(artifact.Path), want)
		}
		if artifact.MIME != wantMIME[kind] {
			t.Fatalf("Capture %s MIME = %q, want %q", kind, artifact.MIME, wantMIME[kind])
		}
		data, err := os.ReadFile(artifact.Path)
		if err != nil {
			t.Fatalf("read %s artifact: %v", kind, err)
		}
		if shaHex(data) != artifact.SHA256 {
			t.Fatalf("Capture %s stored bytes do not hash to the recorded digest", kind)
		}
		assertFilePerm(t, artifact.Path, 0o600)
		if artifact.Source["kind"] != string(kind) {
			t.Fatalf("Capture %s source = %v", kind, artifact.Source)
		}
		if artifact.LeaseID != lease.ID || artifact.TaskID != lease.TaskID || artifact.IntentID == nil {
			t.Fatalf("Capture %s provenance = %+v", kind, artifact)
		}
	}
	manifest := readEvidenceManifest(t, root)
	if len(manifest.Artifacts) != len(sources) {
		t.Fatalf("manifest holds %d artifacts, want %d", len(manifest.Artifacts), len(sources))
	}
	for _, record := range manifest.Artifacts {
		if record.AnchorStatus != "anchored" {
			t.Fatalf("manifest record %s anchor status = %q", record.SHA256[:12], record.AnchorStatus)
		}
	}
	if calls := anchor.calls(); len(calls) != len(sources) {
		t.Fatalf("anchor called %d times, want %d", len(calls), len(sources))
	}
}

func TestEvidenceCaptureSniffsBinaryWithDimensions(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, false)
	recorder := NewEvidenceRecorder(nil, nil)
	png := testPNGBytes(t, 7, 5)
	session := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureWSFrame: png}}

	artifact, err := recorder.Capture(context.Background(), session, CaptureWSFrame)
	if err != nil {
		t.Fatalf("Capture ws_frame png: %v", err)
	}
	if artifact.MIME != "image/png" {
		t.Fatalf("MIME = %q, want image/png", artifact.MIME)
	}
	if artifact.Width != 7 || artifact.Height != 5 {
		t.Fatalf("dimensions = %dx%d, want 7x5", artifact.Width, artifact.Height)
	}
	if want := fmt.Sprintf("ws_frame-%s.png", shaHex(png)); filepath.Base(artifact.Path) != want {
		t.Fatalf("stored %q, want %q", filepath.Base(artifact.Path), want)
	}
}

func TestEvidenceCaptureIsSizeBounded(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorderWithOptions(nil, nil, EvidenceOptions{MaxBytes: 64})
	session := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureTrace: make([]byte, 65)}}

	_, err := recorder.Capture(context.Background(), session, CaptureTrace)
	if !errors.Is(err, ErrArtifactTooLarge) {
		t.Fatalf("oversized capture error = %v, want ErrArtifactTooLarge", err)
	}
	entries, readErr := os.ReadDir(root)
	if readErr != nil {
		t.Fatalf("read artifact root: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("oversized capture left %d entries in the artifact root, want none", len(entries))
	}
}

func TestEvidenceCaptureTypedRefusals(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(nil, nil)
	sourceSession := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureTrace: []byte("{}")}}

	// A session that exposes no capture source cannot serve the raw-bytes
	// kinds; the recorder must refuse typed instead of fabricating bytes.
	_, err := recorder.Capture(context.Background(), &mgrFakeSession{}, CaptureTrace)
	if !errors.Is(err, ErrCaptureUnsupported) {
		t.Fatalf("capture without a source error = %v, want ErrCaptureUnsupported", err)
	}
	_, err = recorder.Capture(context.Background(), sourceSession, CaptureKind("nope"))
	if !errors.Is(err, ErrCaptureKind) {
		t.Fatalf("unknown kind error = %v, want ErrCaptureKind", err)
	}
	if _, err := recorder.Capture(context.Background(), sourceSession, CaptureTrace); err != nil {
		t.Fatalf("known kind through a capable session: %v", err)
	}
}

func TestEvidenceCaptureHashMismatchRefusedAndRemoved(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(nil, nil)
	session := &evidenceFakeSession{lease: lease, png: testPNGBytes(t, 4, 4), corruptSHA: true}

	_, err := recorder.Capture(context.Background(), session, CaptureScreenshot)
	if !errors.Is(err, ErrArtifactUnverified) {
		t.Fatalf("hash mismatch error = %v, want ErrArtifactUnverified", err)
	}
	entries, readErr := os.ReadDir(filepath.Join(root, "evidence"))
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatalf("read evidence directory: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("unverified artifact left %d files, want none", len(entries))
	}
	if _, err := os.Stat(evidenceManifestPath(root)); !os.IsNotExist(err) {
		t.Fatal("a manifest was written for an unverified artifact")
	}
}

func TestEvidenceCaptureRefusesUnsafeArtifactPaths(t *testing.T) {
	t.Run("relative root", func(t *testing.T) {
		for _, root := range []string{"relative-escape", "a/../../escape"} {
			lease := evidenceLease(root, true)
			recorder := NewEvidenceRecorder(nil, nil)
			session := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureTrace: []byte("{}")}}
			if _, err := recorder.Capture(context.Background(), session, CaptureTrace); !errors.Is(err, ErrEvidencePath) {
				t.Fatalf("relative root %q error = %v, want ErrEvidencePath", root, err)
			}
		}
		if _, err := os.Stat("relative-escape"); !os.IsNotExist(err) {
			t.Fatal("a relative root created files outside the protected tree")
		}

		// The screenshot path writes through the backend before the recorder
		// validates the directory, so a relative root must be refused by the
		// absoluteness check and the just-written bytes removed — screenshot
		// evidence must never silently live outside the protected tree.
		const relShot = "relative-shot-escape"
		lease := evidenceLease(relShot, true)
		recorder := NewEvidenceRecorder(nil, nil)
		shooter := &evidenceFakeSession{lease: lease, png: testPNGBytes(t, 2, 2)}
		if _, err := recorder.Capture(context.Background(), shooter, CaptureScreenshot); !errors.Is(err, ErrEvidencePath) {
			t.Fatalf("screenshot with relative root error = %v, want ErrEvidencePath", err)
		}
		if _, err := os.Stat(relShot); !os.IsNotExist(err) {
			t.Fatal("a refused screenshot left bytes outside the protected tree")
		}
	})

	t.Run("evidence dir is a symlink", func(t *testing.T) {
		root := t.TempDir()
		victim := t.TempDir()
		if err := os.Symlink(victim, filepath.Join(root, "evidence")); err != nil {
			t.Fatalf("symlink evidence dir: %v", err)
		}
		lease := evidenceLease(root, true)
		recorder := NewEvidenceRecorder(nil, nil)

		session := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureTrace: []byte("{}")}}
		if _, err := recorder.Capture(context.Background(), session, CaptureTrace); !errors.Is(err, ErrEvidencePath) {
			t.Fatalf("symlinked evidence dir error = %v, want ErrEvidencePath", err)
		}
		victimEntries, _ := os.ReadDir(victim)
		if len(victimEntries) != 0 {
			t.Fatalf("source capture wrote %d files through the symlink", len(victimEntries))
		}

		// The screenshot path writes before the recorder sees the artifact,
		// so its refusal must also remove the bytes it just stored through
		// the symlink: an unregistered artifact must not linger in a victim
		// directory.
		shooter := &evidenceFakeSession{lease: lease, png: testPNGBytes(t, 3, 3)}
		if _, err := recorder.Capture(context.Background(), shooter, CaptureScreenshot); !errors.Is(err, ErrEvidencePath) {
			t.Fatalf("screenshot through symlinked evidence error = %v, want ErrEvidencePath", err)
		}
		victimEntries, _ = os.ReadDir(victim)
		if len(victimEntries) != 0 {
			t.Fatalf("refused screenshot left %d files in the symlink victim", len(victimEntries))
		}
	})

	t.Run("manifest is a symlink", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "evidence"), 0o700); err != nil {
			t.Fatal(err)
		}
		victimDir := t.TempDir()
		victim := filepath.Join(victimDir, "victim.json")
		if err := os.WriteFile(victim, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, evidenceManifestPath(root)); err != nil {
			t.Fatalf("symlink manifest: %v", err)
		}
		lease := evidenceLease(root, true)
		recorder := NewEvidenceRecorder(nil, nil)
		session := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureTrace: []byte("{}")}}

		if _, err := recorder.Capture(context.Background(), session, CaptureTrace); !errors.Is(err, ErrEvidencePath) {
			t.Fatalf("symlinked manifest error = %v, want ErrEvidencePath", err)
		}
		info, err := os.Stat(victim)
		if err != nil || info.Size() != 0 {
			t.Fatalf("manifest symlink victim was written: %v size=%d", err, info.Size())
		}
	})
}

func TestEvidenceManifestAppendsInOrder(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(nil, nil)
	png := testPNGBytes(t, 4, 4)

	first, err := recorder.Capture(context.Background(), &evidenceFakeSession{lease: lease, png: png}, CaptureScreenshot)
	if err != nil {
		t.Fatalf("first capture: %v", err)
	}
	traceBytes := []byte(`{"traceEvents":[]}`)
	second, err := recorder.Capture(context.Background(),
		&evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureTrace: traceBytes}}, CaptureTrace)
	if err != nil {
		t.Fatalf("second capture: %v", err)
	}

	manifest := readEvidenceManifest(t, root)
	if len(manifest.Artifacts) != 2 {
		t.Fatalf("manifest holds %d artifacts, want 2", len(manifest.Artifacts))
	}
	if manifest.Artifacts[0].SHA256 != first.SHA256 || manifest.Artifacts[1].SHA256 != second.SHA256 {
		t.Fatalf("manifest order = [%s, %s], want capture order", manifest.Artifacts[0].SHA256[:12], manifest.Artifacts[1].SHA256[:12])
	}
	if manifest.Artifacts[0].MIME != "image/png" || manifest.Artifacts[1].MIME != "application/json" {
		t.Fatalf("manifest MIME order = %q, %q", manifest.Artifacts[0].MIME, manifest.Artifacts[1].MIME)
	}
}

func TestEvidenceManifestRejectsForeignLease(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "evidence"), 0o700); err != nil {
		t.Fatal(err)
	}
	foreign := `{"version":1,"lease_id":999,"task_id":3,"artifacts":[]}`
	if err := os.WriteFile(evidenceManifestPath(root), []byte(foreign), 0o600); err != nil {
		t.Fatal(err)
	}
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(nil, nil)
	session := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureTrace: []byte("{}")}}

	if _, err := recorder.Capture(context.Background(), session, CaptureTrace); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("foreign manifest error = %v, want ErrManifestInvalid", err)
	}
	raw, err := os.ReadFile(evidenceManifestPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != foreign {
		t.Fatalf("refused capture mutated the manifest: %s", raw)
	}
}

func TestEvidenceManifestRejectsCorruptJSON(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "evidence"), 0o700); err != nil {
		t.Fatal(err)
	}
	corrupt := `{"version":1,"lease_id":`
	if err := os.WriteFile(evidenceManifestPath(root), []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(nil, nil)
	session := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureTrace: []byte("{}")}}

	if _, err := recorder.Capture(context.Background(), session, CaptureTrace); !errors.Is(err, ErrManifestInvalid) {
		t.Fatalf("corrupt manifest error = %v, want ErrManifestInvalid", err)
	}
	raw, err := os.ReadFile(evidenceManifestPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != corrupt {
		t.Fatalf("refused capture mutated the corrupt manifest: %s", raw)
	}
}

func TestEvidenceConcurrentCapturesKeepManifestConsistent(t *testing.T) {
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(nil, nil)
	const n = 6

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			bytes := []byte(fmt.Sprintf(`{"traceEvents":[{"seq":%d}]}`, i))
			session := &evidenceFakeSession{lease: lease, sources: map[CaptureKind][]byte{CaptureTrace: bytes}}
			if _, err := recorder.Capture(context.Background(), session, CaptureTrace); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent capture: %v", err)
	}

	manifest := readEvidenceManifest(t, root)
	if len(manifest.Artifacts) != n {
		t.Fatalf("manifest holds %d artifacts, want %d", len(manifest.Artifacts), n)
	}
	seen := map[string]bool{}
	for _, record := range manifest.Artifacts {
		if seen[record.SHA256] {
			t.Fatalf("duplicate record %s in the manifest", record.SHA256)
		}
		seen[record.SHA256] = true
	}
	entries, err := os.ReadDir(filepath.Join(root, "evidence"))
	if err != nil {
		t.Fatal(err)
	}
	// n SHA-addressed artifacts plus the manifest itself.
	if len(entries) != n+1 {
		t.Fatalf("evidence directory holds %d entries, want %d", len(entries), n+1)
	}
}

// ---------------------------------------------------------------------------
// ImportHAR
// ---------------------------------------------------------------------------

func TestImportHARBuildsDeterministicExchanges(t *testing.T) {
	tr, _ := openEvidenceTraffic(t)
	root := t.TempDir()
	lease := evidenceLease(root, true)
	anchor := &evidenceAnchorRecorder{}
	recorder := NewEvidenceRecorder(tr, anchor.Anchor)

	specs := []harEntrySpec{
		{
			Method:      "POST",
			URL:         "https://target.example/api/login",
			Status:      200,
			ReqMIME:     "application/x-www-form-urlencoded",
			ReqBody:     "user=admin&password=hunter2-canary-91f3",
			RespMIME:    "application/json",
			RespBody:    `{"ok":true}`,
			RespHeaders: [][2]string{{"Set-Cookie", "session=cookie-canary-77aa"}},
		},
		{
			Method:   "GET",
			URL:      "https://target.example/assets/app.js",
			Status:   200,
			RespMIME: "application/javascript",
			RespBody: "console.log(1)",
		},
	}
	har := buildHAR(t, specs...)
	imported, err := recorder.ImportHAR(context.Background(), har, lease)
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	if imported.Exchanges != 2 || imported.Stored != 2 {
		t.Fatalf("imported = %d exchanges, %d stored; want 2, 2", imported.Exchanges, imported.Stored)
	}
	if imported.Snapshot.Version != 1 || len(imported.Snapshot.Exchanges) != 2 {
		t.Fatalf("snapshot = version %d with %d exchanges", imported.Snapshot.Version, len(imported.Snapshot.Exchanges))
	}

	ids := map[string]bool{}
	for _, exchange := range imported.Snapshot.Exchanges {
		if !strings.HasPrefix(exchange.ID, "har-") || len(exchange.ID) != len("har-")+64 {
			t.Fatalf("exchange id %q is not har-<sha256>", exchange.ID)
		}
		if ids[exchange.ID] {
			t.Fatalf("duplicate exchange id %q", exchange.ID)
		}
		ids[exchange.ID] = true
		req, resp, err := tr.Get(exchange.ID)
		if err != nil {
			t.Fatalf("store Get(%s): %v", exchange.ID, err)
		}
		if !strings.Contains(req, "Host: target.example") {
			t.Fatalf("stored request head for %s = %q", exchange.ID, req)
		}
		if !strings.Contains(resp, "HTTP 200") {
			t.Fatalf("stored response head for %s = %q", exchange.ID, resp)
		}
	}

	login := imported.Snapshot.Exchanges[0]
	if login.Method != "POST" || login.Host != "target.example" || login.Status != 200 {
		t.Fatalf("login exchange = %+v", login)
	}
	if login.URLTemplate != db.TemplatePath("/api/login") || login.ContentType != "application/json" {
		t.Fatalf("login exchange template/content type = %q/%q", login.URLTemplate, login.ContentType)
	}
	if started, err := time.Parse(time.RFC3339, "2026-11-19T10:00:00Z"); err != nil || login.TS != started.Unix() {
		t.Fatalf("login exchange ts = %d, want %d", login.TS, started.Unix())
	}
	req, resp, err := tr.Get(login.ID)
	if err != nil {
		t.Fatalf("store Get login: %v", err)
	}
	if !strings.Contains(req, "user=admin&password=hunter2-canary-91f3") {
		t.Fatalf("stored login request lost its body: %q", req)
	}
	if !strings.Contains(resp, "Set-Cookie: session=cookie-canary-77aa") {
		t.Fatalf("stored login response lost its Set-Cookie header: %q", resp)
	}

	// The same exchanges in a differently-authored HAR must address to the
	// same ids and store nothing new: content addressing, not file identity.
	again, err := recorder.ImportHAR(context.Background(), buildHARCreator(t, "another-tool", specs...), lease)
	if err != nil {
		t.Fatalf("re-import from another creator: %v", err)
	}
	if again.Stored != 0 {
		t.Fatalf("re-import stored %d exchanges, want 0", again.Stored)
	}
	for _, exchange := range again.Snapshot.Exchanges {
		if !ids[exchange.ID] {
			t.Fatalf("same content addressed to a different id %q", exchange.ID)
		}
	}
	count, err := tr.Count()
	if err != nil || count != 2 {
		t.Fatalf("store holds %d exchanges (err %v), want exactly 2", count, err)
	}
}

func harEntryFromSpec(t *testing.T, spec harEntrySpec) (harEntry, []byte, []byte) {
	t.Helper()
	entries, err := parseHAR(buildHAR(t, spec))
	if err != nil || len(entries) != 1 {
		t.Fatalf("parse HAR entry: entries=%d err=%v", len(entries), err)
	}
	entry := entries[0]
	var reqBody []byte
	if entry.Request.PostData != nil {
		reqBody = []byte(entry.Request.PostData.Text)
	}
	respBody, err := decodeHARBody(entry.Response.Content)
	if err != nil {
		t.Fatalf("decode HAR response body: %v", err)
	}
	return entry, reqBody, respBody
}

// The old id hashed only method/url/status/content-type/bodies and truncated
// SHA-256 to 32 bits, so headers and timestamps were invisible and distinct
// exchanges could silently deduplicate. The full digest covers all stored
// content and canonical headers.
func TestHARExchangeIDCoversHeadersTimestampBodiesAndAvoids32BitCollisions(t *testing.T) {
	baseSpec := harEntrySpec{
		Method:      "GET",
		URL:         "https://target.example/api/item",
		Status:      200,
		RespMIME:    "application/json",
		RespBody:    `{"ok":true}`,
		RespHeaders: [][2]string{{"X-One", "a"}, {"X-Two", "b"}},
		Started:     "2026-11-19T10:00:00Z",
	}
	base, baseReq, baseResp := harEntryFromSpec(t, baseSpec)
	baseID := harExchangeIDForEntry(base, baseReq, baseResp)
	if !strings.HasPrefix(baseID, "har-") || len(baseID) != len("har-")+64 {
		t.Fatalf("harExchangeID = %q, want har-<full sha256>", baseID)
	}

	// Header order is canonicalized: the same headers in another order must
	// keep the same id.
	reorderedSpec := baseSpec
	reorderedSpec.RespHeaders = [][2]string{{"x-two", "b"}, {"X-One", "a"}}
	reordered, reorderedReq, reorderedResp := harEntryFromSpec(t, reorderedSpec)
	if got := harExchangeIDForEntry(reordered, reorderedReq, reorderedResp); got != baseID {
		t.Fatalf("canonical header order changed the id: %s != %s", got, baseID)
	}

	// Each of headers, timestamp, request body and response body participates
	// in the id.
	changedHeader := baseSpec
	changedHeader.RespHeaders = [][2]string{{"X-One", "a"}, {"X-Two", "changed"}}
	if e, req, resp := harEntryFromSpec(t, changedHeader); harExchangeIDForEntry(e, req, resp) == baseID {
		t.Fatal("a changed response header did not change the exchange id")
	}
	changedTime := baseSpec
	changedTime.Started = "2026-11-19T10:00:01Z"
	if e, req, resp := harEntryFromSpec(t, changedTime); harExchangeIDForEntry(e, req, resp) == baseID {
		t.Fatal("a changed timestamp did not change the exchange id")
	}
	changedReq := baseSpec
	changedReq.Method = "POST"
	changedReq.ReqBody = "a=1"
	if e, req, resp := harEntryFromSpec(t, changedReq); harExchangeIDForEntry(e, req, resp) == baseID {
		t.Fatal("a changed request body did not change the exchange id")
	}
	changedResp := baseSpec
	changedResp.RespBody = `{"ok":false}`
	if e, req, resp := harEntryFromSpec(t, changedResp); harExchangeIDForEntry(e, req, resp) == baseID {
		t.Fatal("a changed response body did not change the exchange id")
	}

	// Find two response bodies that collide under the old 32-bit id, then
	// prove the new id distinguishes them.
	legacyID := func(body []byte) string {
		digest := sha256.New()
		writeFramed(digest, []byte("GET"))
		writeFramed(digest, []byte(baseSpec.URL))
		writeFramed(digest, []byte("200"))
		writeFramed(digest, []byte("application/json"))
		writeFramed(digest, nil)
		writeFramed(digest, body)
		return hex.EncodeToString(digest.Sum(nil)[:4])
	}
	seen := make(map[string]int, 200000)
	var collideA, collideB []byte
	for i := 0; i < 1000000; i++ {
		body := []byte("collision-body-" + strconv.Itoa(i))
		id := legacyID(body)
		if previous, ok := seen[id]; ok {
			collideA = []byte("collision-body-" + strconv.Itoa(previous))
			collideB = body
			break
		}
		seen[id] = i
	}
	if collideA == nil {
		t.Fatal("could not find a legacy 32-bit collision fixture")
	}
	entryFor := func(body []byte) harEntry {
		return harEntry{
			StartedDateTime: baseSpec.Started,
			Request:         harRequest{Method: "GET", URL: baseSpec.URL, HTTPVersion: "HTTP/1.1"},
			Response: harResponse{
				Status: "200", StatusText: "OK", HTTPVersion: "HTTP/1.1",
				Content: harContent{MimeType: "application/json", Text: string(body)},
			},
		}
	}
	if harExchangeIDForEntry(entryFor(collideA), nil, collideA) == harExchangeIDForEntry(entryFor(collideB), nil, collideB) {
		t.Fatalf("the full digest still collides for legacy-colliding bodies %q and %q", collideA, collideB)
	}
}

func TestImportHARIsIdempotent(t *testing.T) {
	tr, _ := openEvidenceTraffic(t)
	root := t.TempDir()
	recorder := NewEvidenceRecorder(tr, nil)
	lease := evidenceLease(root, true)
	har := buildHAR(t, harEntrySpec{URL: "https://target.example/a"}, harEntrySpec{URL: "https://target.example/b"})

	if _, err := recorder.ImportHAR(context.Background(), har, lease); err != nil {
		t.Fatalf("first import: %v", err)
	}
	second, err := recorder.ImportHAR(context.Background(), har, lease)
	if err != nil {
		t.Fatalf("second import: %v", err)
	}
	if second.Stored != 0 {
		t.Fatalf("second import stored %d, want 0", second.Stored)
	}
	count, err := tr.Count()
	if err != nil || count != 2 {
		t.Fatalf("store holds %d exchanges (err %v), want exactly one set of 2", count, err)
	}
}

func TestImportHARRegistersProtectedArtifactWithProvenance(t *testing.T) {
	tr, _ := openEvidenceTraffic(t)
	root := t.TempDir()
	lease := evidenceLease(root, true)
	anchor := &evidenceAnchorRecorder{}
	recorder := NewEvidenceRecorder(tr, anchor.Anchor)
	har := buildHAR(t, harEntrySpec{URL: "https://target.example/a"})

	imported, err := recorder.ImportHAR(context.Background(), har, lease)
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	record := imported.Artifact
	if record.SHA256 != shaHex(har) {
		t.Fatalf("HAR artifact sha = %s, want %s", record.SHA256, shaHex(har))
	}
	if want := fmt.Sprintf("har-%s.json", shaHex(har)); filepath.Base(record.Path) != want {
		t.Fatalf("HAR artifact stored as %q, want %q", filepath.Base(record.Path), want)
	}
	if !strings.HasPrefix(record.Path, filepath.Join(root, "evidence")) {
		t.Fatalf("HAR artifact path %q is outside the protected evidence directory", record.Path)
	}
	assertFilePerm(t, record.Path, 0o600)
	data, err := os.ReadFile(record.Path)
	if err != nil || shaHex(data) != record.SHA256 {
		t.Fatalf("stored HAR bytes do not match the recorded digest: %v", err)
	}
	if record.LeaseID != lease.ID || record.TaskID != lease.TaskID || record.IntentID == nil {
		t.Fatalf("HAR artifact provenance = %+v", record)
	}
	if record.Source["kind"] != "har" || record.Source["origin"] != "import" {
		t.Fatalf("HAR artifact source = %v", record.Source)
	}

	manifest := readEvidenceManifest(t, root)
	if len(manifest.Artifacts) != 1 {
		t.Fatalf("manifest holds %d artifacts, want 1", len(manifest.Artifacts))
	}
	if manifest.Artifacts[0].SHA256 != record.SHA256 || manifest.Artifacts[0].AnchorStatus != "anchored" {
		t.Fatalf("manifest record = %+v", manifest.Artifacts[0])
	}
	calls := anchor.calls()
	if len(calls) != 1 || calls[0].SHA256 != record.SHA256 {
		t.Fatalf("anchor calls = %d", len(calls))
	}

	// The import staging area is transient: only the evidence tree remains.
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "evidence" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("artifact root holds %v after import, want only [evidence]", names)
	}
}

func TestImportHARKeepsSecretsOutOfErrorsManifestAndNames(t *testing.T) {
	tr, _ := openEvidenceTraffic(t)
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(tr, nil)
	canaryBody := "password=hunter2-canary-91f3"
	canaryCookie := "session=cookie-canary-77aa"

	har := buildHAR(t, harEntrySpec{
		Method:      "POST",
		URL:         "https://target.example/api/login",
		ReqBody:     canaryBody,
		RespHeaders: [][2]string{{"Set-Cookie", canaryCookie}},
	})
	if _, err := recorder.ImportHAR(context.Background(), har, lease); err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}

	// The canaries must be absent from the manifest text and every artifact
	// name, but present in the protected stores (the traffic store and the
	// verbatim HAR artifact) where the evidence actually lives.
	raw, err := os.ReadFile(evidenceManifestPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "canary") {
		t.Fatalf("evidence manifest leaked a canary:\n%s", raw)
	}
	var walkErr error
	filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			walkErr = err
			return nil
		}
		if strings.Contains(d.Name(), "canary") {
			t.Errorf("artifact name leaked a canary: %s", d.Name())
		}
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk artifact root: %v", walkErr)
	}

	record := readEvidenceManifest(t, root).Artifacts[0]
	storedHAR, err := os.ReadFile(record.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(storedHAR), canaryBody) {
		t.Fatal("the verbatim HAR artifact lost the secret-bearing body it must preserve")
	}

	rows, err := tr.Search("target.example", 0, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("store search after import = %d rows (err %v), want 1", len(rows), err)
	}
	req, resp, err := tr.Get(rows[0].ID)
	if err != nil {
		t.Fatalf("store Get: %v", err)
	}
	if !strings.Contains(req, canaryBody) || !strings.Contains(resp, canaryCookie) {
		t.Fatal("the traffic store lost the secret-bearing exchange the import must deliver")
	}
}

func TestImportHARSpillsLargeBodiesToVerifiedBlobs(t *testing.T) {
	tr, tdir := openEvidenceTraffic(t)
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(tr, nil)
	big := strings.Repeat("blob-body-", 32*1024) // 320 KiB, past the inline cutoff
	har := buildHAR(t, harEntrySpec{
		URL:      "https://cdn.example/big.bin",
		RespMIME: "application/octet-stream",
		RespBody: big,
	})

	imported, err := recorder.ImportHAR(context.Background(), har, lease)
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	exchange := imported.Snapshot.Exchanges[0]
	if exchange.RespBlob == "" {
		t.Fatal("large response body was not spilled to a blob")
	}
	if len(exchange.RespBody) == 0 || len(exchange.RespBody) >= len(big) {
		t.Fatalf("spilled body inline preview = %d bytes, want a truncated preview", len(exchange.RespBody))
	}
	if len(imported.Snapshot.Blobs) != 1 || imported.Snapshot.Blobs[0] != exchange.RespBlob {
		t.Fatalf("snapshot blobs = %v", imported.Snapshot.Blobs)
	}
	blobPath := filepath.Join(tdir, "_blobs", "sha256", exchange.RespBlob[:2], exchange.RespBlob+".bin")
	blob, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("read imported blob: %v", err)
	}
	if shaHex(blob) != exchange.RespBlob {
		t.Fatal("imported blob content does not hash to its content address")
	}
	if string(blob) != big {
		t.Fatal("imported blob content was corrupted on the way into the store")
	}
	_, resp, err := tr.Get(exchange.ID)
	if err != nil {
		t.Fatalf("store Get: %v", err)
	}
	if !strings.Contains(resp, "@blob sha256:"+exchange.RespBlob) {
		t.Fatalf("stored exchange does not reference its blob: %q", resp)
	}
}

func TestImportHARHostileInputsFailTypedWithoutSideEffects(t *testing.T) {
	valid := buildHAR(t, harEntrySpec{URL: "https://target.example/a"})
	truncated := valid[:len(valid)/2]
	canary := "hunter2-canary-91f3"
	// Decode failures must be EXACTLY the fixed typed text: the underlying
	// JSON errors are never passed through, because a type error can quote
	// the hostile value verbatim and a syntax error can quote input context.
	const (
		msgEmpty  = "browser evidence: input is not a usable HAR: input is empty"
		msgDecode = "browser evidence: input is not a usable HAR: input is not decodable JSON"
		msgShape  = "browser evidence: input is not a usable HAR: log object does not match the HAR 1.2 shape"
		msgNoLog  = "browser evidence: input is not a usable HAR: no log object"
	)
	cases := []struct {
		name  string
		har   []byte
		exact string
	}{
		{"empty", nil, msgEmpty},
		{"truncated json", truncated, msgDecode},
		{"invalid json with canary", []byte(`{"log":{"version":'` + canary + `"}}`), msgDecode},
		{"wrong shape", []byte(`{"log": 3}`), msgShape},
		{"top-level array", []byte(`[1,2,3]`), msgDecode},
		{"no log object", []byte(`{"something": true}`), msgNoLog},
		{"entry without url", buildHAR(t, harEntrySpec{DropURL: true}), ""},
		{"entry with host-less url", buildHAR(t, harEntrySpec{URL: "data:text/html,hello"}), ""},
		{"corrupt base64 body", buildHAR(t, harEntrySpec{URL: "https://target.example/a", Base64Text: "!!!not-base64!!!"}), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr, _ := openEvidenceTraffic(t)
			root := t.TempDir()
			lease := evidenceLease(root, true)
			recorder := NewEvidenceRecorder(tr, nil)

			_, err := recorder.ImportHAR(context.Background(), tc.har, lease)
			if !errors.Is(err, ErrHARInvalid) {
				t.Fatalf("error = %v, want ErrHARInvalid", err)
			}
			if tc.exact != "" && err.Error() != tc.exact {
				t.Fatalf("decode error is not the fixed typed text:\n got %q\nwant %q", err.Error(), tc.exact)
			}
			if err != nil && strings.Contains(err.Error(), "canary") {
				t.Fatalf("typed error echoed the canary: %s", err.Error())
			}
			count, countErr := tr.Count()
			if countErr != nil || count != 0 {
				t.Fatalf("hostile HAR imported %d exchanges (err %v), want 0", count, countErr)
			}
			entries, readErr := os.ReadDir(root)
			if readErr != nil {
				t.Fatalf("read artifact root: %v", readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("hostile HAR left %d entries in the artifact root, want none", len(entries))
			}
		})
	}
}

func TestImportHARIsSizeBounded(t *testing.T) {
	tr, _ := openEvidenceTraffic(t)
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorderWithOptions(tr, nil, EvidenceOptions{MaxBytes: 32})
	har := buildHAR(t, harEntrySpec{URL: "https://target.example/a"})
	if len(har) <= 32 {
		t.Fatalf("test HAR is only %d bytes; the cap must be smaller", len(har))
	}

	_, err := recorder.ImportHAR(context.Background(), har, lease)
	if !errors.Is(err, ErrHARTooLarge) {
		t.Fatalf("oversized HAR error = %v, want ErrHARTooLarge", err)
	}
	count, err := tr.Count()
	if err != nil || count != 0 {
		t.Fatalf("oversized HAR imported %d exchanges, want 0", count)
	}
	if entries, _ := os.ReadDir(root); len(entries) != 0 {
		t.Fatalf("oversized HAR left files in the artifact root")
	}
}

func TestImportHARRefusesUnsafeArtifactPaths(t *testing.T) {
	t.Run("relative root", func(t *testing.T) {
		tr, _ := openEvidenceTraffic(t)
		lease := evidenceLease("relative-escape", true)
		recorder := NewEvidenceRecorder(tr, nil)
		_, err := recorder.ImportHAR(context.Background(), buildHAR(t, harEntrySpec{URL: "https://target.example/a"}), lease)
		if !errors.Is(err, ErrEvidencePath) {
			t.Fatalf("relative root error = %v, want ErrEvidencePath", err)
		}
		count, _ := tr.Count()
		if count != 0 {
			t.Fatalf("import with an unsafe root still imported %d exchanges", count)
		}
	})

	t.Run("evidence dir is a symlink", func(t *testing.T) {
		tr, _ := openEvidenceTraffic(t)
		root := t.TempDir()
		victim := t.TempDir()
		if err := os.Symlink(victim, filepath.Join(root, "evidence")); err != nil {
			t.Fatal(err)
		}
		lease := evidenceLease(root, true)
		recorder := NewEvidenceRecorder(tr, nil)
		_, err := recorder.ImportHAR(context.Background(), buildHAR(t, harEntrySpec{URL: "https://target.example/a"}), lease)
		if !errors.Is(err, ErrEvidencePath) {
			t.Fatalf("symlinked evidence error = %v, want ErrEvidencePath", err)
		}
		count, _ := tr.Count()
		if count != 0 {
			t.Fatalf("import through a symlink still imported %d exchanges", count)
		}
		if entries, _ := os.ReadDir(victim); len(entries) != 0 {
			t.Fatalf("import wrote %d files through the symlink", len(entries))
		}
	})
}

func TestImportHARDoesNotDedupeAgainstProxyCaptures(t *testing.T) {
	tr, _ := openEvidenceTraffic(t)
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(tr, nil)

	// A proxy-captured row for the very exchange the HAR also carries. The
	// live proxy and the external HAR are different provenance (resolution
	// 5), so both rows must exist: the id spaces cannot collide and no
	// dedupe may collapse them.
	const proxyID = "1737986400-0007"
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, proxyID, 1737986400, "target.example", "POST", "/api/login",
		"https://target.example/api/login", 200, "application/json", 29, 11, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,?,?,?,?)`, proxyID, "POST /api/login HTTP/1.1", []byte("user=admin&password=x"),
		"HTTP 200", []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}

	har := buildHAR(t, harEntrySpec{
		Method:   "POST",
		URL:      "https://target.example/api/login",
		ReqBody:  "user=admin&password=x",
		RespBody: `{"ok":true}`,
	})
	imported, err := recorder.ImportHAR(context.Background(), har, lease)
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	if imported.Stored != 1 {
		t.Fatalf("HAR import stored %d exchanges, want 1 (the proxy row is not a duplicate)", imported.Stored)
	}
	count, err := tr.Count()
	if err != nil || count != 2 {
		t.Fatalf("store holds %d exchanges (err %v), want 2 (proxy row plus HAR row)", count, err)
	}
	if imported.Snapshot.Exchanges[0].ID == proxyID {
		t.Fatal("HAR import collided with the proxy id space")
	}
	for _, id := range []string{proxyID, imported.Snapshot.Exchanges[0].ID} {
		if _, _, err := tr.Get(id); err != nil {
			t.Fatalf("store Get(%s): %v", id, err)
		}
	}
}

func TestImportHARDuplicateEntriesWithinOneHAR(t *testing.T) {
	tr, _ := openEvidenceTraffic(t)
	root := t.TempDir()
	lease := evidenceLease(root, true)
	recorder := NewEvidenceRecorder(tr, nil)
	spec := harEntrySpec{URL: "https://target.example/a", RespBody: "same"}
	har := buildHAR(t, spec, spec)

	imported, err := recorder.ImportHAR(context.Background(), har, lease)
	if err != nil {
		t.Fatalf("ImportHAR: %v", err)
	}
	if imported.Exchanges != 2 {
		t.Fatalf("snapshot carries %d exchanges, want 2", imported.Exchanges)
	}
	if imported.Stored != 1 {
		t.Fatalf("duplicate content stored %d rows, want 1", imported.Stored)
	}
	count, err := tr.Count()
	if err != nil || count != 1 {
		t.Fatalf("store holds %d exchanges (err %v), want exactly 1", count, err)
	}
}

func TestImportHARRequiresTrafficStore(t *testing.T) {
	recorder := NewEvidenceRecorder(nil, nil)
	lease := evidenceLease(t.TempDir(), true)
	_, err := recorder.ImportHAR(context.Background(), buildHAR(t, harEntrySpec{URL: "https://target.example/a"}), lease)
	if !errors.Is(err, ErrEvidenceConfig) {
		t.Fatalf("import without a traffic store error = %v, want ErrEvidenceConfig", err)
	}
}

// setHarStageProbe swaps the staging seam for one test and restores it
// afterwards.
func setHarStageProbe(t *testing.T, probe func()) {
	t.Helper()
	previous := harStageProbe
	harStageProbe = probe
	t.Cleanup(func() { harStageProbe = previous })
}

func TestImportHARConcurrentImportsOfTheSameHARSerialize(t *testing.T) {
	tr, _ := openEvidenceTraffic(t)
	root := t.TempDir()
	lease := evidenceLease(root, true)
	har := buildHAR(t, harEntrySpec{URL: "https://target.example/a"})

	// Park the first import exactly between its staged blobs and its
	// traffic.json write: the window in which an unlocked second import of
	// the same HAR (same deterministic staging directory) tears the staging
	// down under the parked writer. Only the first caller parks; a second
	// caller that reaches the probe later (which serialization itself
	// prevents) must not block.
	parked := make(chan struct{})
	release := make(chan struct{})
	var firstParker sync.Once
	setHarStageProbe(t, func() {
		firstParker.Do(func() {
			close(parked)
			<-release
		})
	})

	recorder := NewEvidenceRecorder(tr, nil)
	firstDone := make(chan error, 1)
	go func() {
		_, err := recorder.ImportHAR(context.Background(), har, lease)
		firstDone <- err
	}()
	<-parked

	// Start a second import of the same HAR while the first is parked
	// mid-staging. Without serialization the second runs to completion
	// (including its deferred staging teardown) while the first is parked;
	// with serialization it cannot start staging at all until the first
	// import has finished. The branch below only decides when to release
	// the parked writer, never what is asserted.
	secondDone := make(chan error, 1)
	secondRan := make(chan struct{})
	go func() {
		_, err := recorder.ImportHAR(context.Background(), har, lease)
		secondDone <- err
		close(secondRan)
	}()
	select {
	case <-secondRan:
	case <-time.After(500 * time.Millisecond):
	}
	close(release)

	if err := <-firstDone; err != nil {
		t.Fatalf("first import lost the shared staging race: %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second import failed: %v", err)
	}
	count, err := tr.Count()
	if err != nil || count != 1 {
		t.Fatalf("store holds %d exchanges (err %v), want exactly one set of 1", count, err)
	}
	manifest := readEvidenceManifest(t, root)
	if len(manifest.Artifacts) != 2 {
		t.Fatalf("manifest holds %d artifacts, want 2 (one registry record per import)", len(manifest.Artifacts))
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "evidence" {
		t.Fatal("staging directory was left behind after concurrent imports")
	}
}
