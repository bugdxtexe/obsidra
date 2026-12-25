// The evidence layer of the browser supervisor: capture with provenance,
// SHA-addressed artifacts under the lease's protected evidence directory,
// the append-style evidence manifest, and hostile-input-safe HAR import
// into the traffic store with deterministic content-addressed exchange ids.
//
// Every artifact carries the full chain from the browser action back to its
// lease, task and (when one exists) intent node, and the manifest records
// honestly whether the artifact was anchored to that intent node. Bytes live
// only under the lease's protected artifact root with 0700 directories and
// 0600 files; no captured content ever reaches an error message, a manifest
// field or a file name.
package browser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra/db"
	"obsidra/traffic"
)

// ---------------------------------------------------------------------------
// vocabulary and typed errors
// ---------------------------------------------------------------------------

// CaptureKind names one evidence kind. The set is the spec's evidence
// vocabulary: screenshots, engine traces, HAR files, WebSocket frames and
// server-sent events.
type CaptureKind string

const (
	CaptureScreenshot CaptureKind = "screenshot"
	CaptureTrace      CaptureKind = "trace"
	CaptureHAR        CaptureKind = "har"
	CaptureWSFrame    CaptureKind = "ws_frame"
	CaptureSSEEvent   CaptureKind = "sse_event"
)

// DefaultMaxEvidenceBytes caps any single evidence blob (one capture, or one
// HAR import input). 64 MiB: large enough for full-page screenshots and real
// HAR exports, small enough that a hostile engine cannot exhaust the
// protected tree in one call.
const DefaultMaxEvidenceBytes int64 = 64 << 20

// Typed evidence errors. Messages are fixed text: captured content and HAR
// bodies never appear in an error, because errors are one of the surfaces
// the canary tests sweep.
var (
	ErrEvidenceConfig     = errors.New("browser evidence: recorder is not wired to a traffic store")
	ErrCaptureKind        = errors.New("browser evidence: unknown capture kind")
	ErrCaptureUnsupported = errors.New("browser evidence: this session cannot capture that kind")
	ErrArtifactTooLarge   = errors.New("browser evidence: capture exceeds the size cap")
	ErrArtifactUnverified = errors.New("browser evidence: stored artifact bytes do not match the recorded digest")
	ErrEvidencePath       = errors.New("browser evidence: artifact root is not a safe protected path")
	ErrManifestInvalid    = errors.New("browser evidence: evidence manifest is not a valid manifest for this lease")
	ErrManifestWrite      = errors.New("browser evidence: writing the evidence manifest failed")
	ErrHARInvalid         = errors.New("browser evidence: input is not a usable HAR")
	ErrHARTooLarge        = errors.New("browser evidence: HAR exceeds the size cap")
)

// ---------------------------------------------------------------------------
// dependencies (narrow surfaces)
// ---------------------------------------------------------------------------

// TrafficImporter is the narrow traffic-store surface the evidence layer
// consumes: the idempotent archive importer. The concrete *traffic.Traffic
// satisfies it, and tests substitute any function-shaped fake, so evidence
// never needs the full proxy stack.
type TrafficImporter interface {
	ImportArchive(dir string) (int64, error)
}

var _ TrafficImporter = (*traffic.Traffic)(nil)

// EvidenceAnchor anchors one captured artifact to the intent node recorded
// on its lease. The artifact carries the full provenance record (hash, path,
// lease/task/intent/finding references, source metadata), so the wiring
// owns what anchoring means for the exploration graph while the browser
// layer guarantees the callback runs for every artifact that has an intent
// node, and that its outcome is recorded honestly in the manifest. Errors
// are the wiring's to report; the evidence layer records "failed" and keeps
// the artifact, mirroring the best-effort lineage policy of the shared
// ingest path.
type EvidenceAnchor func(artifact Artifact) error

// CaptureSource is the optional surface a session exposes for evidence
// kinds beyond screenshots: the lease the session serves (captures land in
// that lease's protected directory with that lease's provenance) and the raw
// bytes for one kind. CDP sessions implement it through DevTools domains
// (tracing, network events) and write through the file-capture path; MCP
// sessions that cannot produce a kind fail with ErrCaptureUnsupported
// instead of degrading to inline MCP images, which the spec rejects as an
// evidence carrier.
type CaptureSource interface {
	Lease() db.BrowserLease
	CaptureBytes(ctx context.Context, kind CaptureKind) ([]byte, error)
}

// ---------------------------------------------------------------------------
// recorder
// ---------------------------------------------------------------------------

// EvidenceOptions tunes the recorder. Zero values are honest defaults.
type EvidenceOptions struct {
	// MaxBytes caps one evidence blob and one HAR import input. Zero (or
	// negative) selects DefaultMaxEvidenceBytes.
	MaxBytes int64
}

// Imported reports one HAR import: the deterministic snapshot handed to the
// traffic archive importer, how many HAR entries it carries, how many
// exchanges the store newly imported on this call (zero on a repeated
// import), and the manifest artifact for the imported HAR file itself.
type Imported struct {
	Snapshot  traffic.ArchiveSnapshot `json:"snapshot"`
	Exchanges int                     `json:"exchanges"`
	Stored    int64                   `json:"stored"`
	Artifact  Artifact                `json:"artifact"`
}

// EvidenceRecorder captures evidence with provenance and imports HARs. One
// recorder per process is the intended wiring: the mutex serializes
// manifest read-modify-write cycles, and every manifest lives in exactly one
// lease's evidence directory, so appends cannot interleave.
type EvidenceRecorder struct {
	importer TrafficImporter
	anchor   EvidenceAnchor
	maxBytes int64

	// mu serializes manifest appends (read, append, atomic write) across
	// concurrent captures. It is never held across session calls, anchor
	// callbacks or capture-byte reads.
	mu sync.Mutex

	// importMu serializes the staging + import phase of ImportHAR calls.
	// The staging directory name is deterministic (same HAR bytes, same
	// lease root), so concurrent imports of the same content would
	// otherwise tear each other's staging down mid-write; under the lock
	// the second import finds the store already holding the rows and
	// reports Stored 0. It is separate from mu so capture appends never
	// queue behind an import.
	importMu sync.Mutex
}

// NewEvidenceRecorder builds a recorder over a traffic importer (nil is
// allowed: capture works without one, ImportHAR fails typed) and an anchor
// callback (nil records "not_wired" for artifacts that have an intent node).
func NewEvidenceRecorder(importer TrafficImporter, anchor EvidenceAnchor) *EvidenceRecorder {
	return NewEvidenceRecorderWithOptions(importer, anchor, EvidenceOptions{})
}

// NewEvidenceRecorderWithOptions builds a recorder with explicit options.
func NewEvidenceRecorderWithOptions(importer TrafficImporter, anchor EvidenceAnchor, opts EvidenceOptions) *EvidenceRecorder {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxEvidenceBytes
	}
	return &EvidenceRecorder{importer: importer, anchor: anchor, maxBytes: maxBytes}
}

func (r *EvidenceRecorder) cap() int64 { return r.maxBytes }

// ---------------------------------------------------------------------------
// capture
// ---------------------------------------------------------------------------

// Capture captures one evidence artifact from a live session and registers
// it in the lease's evidence manifest. Screenshots delegate to the session
// contract (whose backends already store CDP/MCP file captures under the
// lease's evidence directory); the raw-bytes kinds come from the session's
// optional capture source. Every artifact is hash-verified against the bytes
// actually on disk before it is registered: an artifact whose digest cannot
// be proven is removed and refused, never recorded.
func (r *EvidenceRecorder) Capture(ctx context.Context, session Session, kind CaptureKind) (Artifact, error) {
	if r == nil {
		return Artifact{}, ErrEvidenceConfig
	}
	switch kind {
	case CaptureScreenshot:
		return r.captureScreenshot(ctx, session)
	case CaptureTrace, CaptureHAR, CaptureWSFrame, CaptureSSEEvent:
		return r.captureSource(ctx, session, kind)
	default:
		return Artifact{}, ErrCaptureKind
	}
}

// captureScreenshot registers the artifact the session's Screenshot already
// stored. The recorder does not trust the returned record: the bytes are
// re-read and re-hashed, the size is capped, and the evidence directory is
// checked to be a real directory (a symlinked evidence path means the bytes
// landed outside the protected tree, so the just-written file is removed and
// the capture refused).
func (r *EvidenceRecorder) captureScreenshot(ctx context.Context, session Session) (Artifact, error) {
	if err := ctx.Err(); err != nil {
		return Artifact{}, err
	}
	artifact, err := session.Screenshot(ctx, ScreenshotOptions{})
	if err != nil {
		return Artifact{}, err
	}
	if artifact.Path == "" {
		return Artifact{}, fmt.Errorf("%w: backend returned no artifact path", ErrArtifactUnverified)
	}
	dir := filepath.Dir(artifact.Path)
	if err := validateEvidenceDir(dir); err != nil {
		_ = os.Remove(artifact.Path)
		if !filepath.IsAbs(dir) {
			// A relative evidence directory is entirely this capture's
			// creation under the process CWD, so the whole tree is removed;
			// absolute directories may hold foreign content and keep the
			// conservative per-file removal.
			_ = os.RemoveAll(dir)
			if parent := filepath.Dir(dir); !filepath.IsAbs(parent) {
				_ = os.Remove(parent)
			}
		}
		return Artifact{}, err
	}
	data, err := os.ReadFile(artifact.Path)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrArtifactUnverified, err)
	}
	if shaHex(data) != artifact.SHA256 {
		_ = os.Remove(artifact.Path)
		return Artifact{}, fmt.Errorf("%w: backend recorded a digest that does not match the stored bytes", ErrArtifactUnverified)
	}
	if int64(len(data)) > r.cap() {
		_ = os.Remove(artifact.Path)
		return Artifact{}, fmt.Errorf("%w: %d bytes exceeds the %d byte cap", ErrArtifactTooLarge, len(data), r.cap())
	}
	status := r.anchorArtifact(artifact)
	if err := r.appendManifest(dir, artifact, status); err != nil {
		return Artifact{}, err
	}
	return artifact, nil
}

// captureSource captures one raw-bytes kind from the session's capture
// source and stores it as a SHA-addressed artifact under the lease's
// evidence directory.
func (r *EvidenceRecorder) captureSource(ctx context.Context, session Session, kind CaptureKind) (Artifact, error) {
	if err := ctx.Err(); err != nil {
		return Artifact{}, err
	}
	source, ok := session.(CaptureSource)
	if !ok {
		return Artifact{}, fmt.Errorf("%w: kind %q needs a session that exposes capture bytes", ErrCaptureUnsupported, kind)
	}
	lease := source.Lease()
	data, err := source.CaptureBytes(ctx, kind)
	if err != nil {
		return Artifact{}, err
	}
	return r.storeArtifact(lease, kind, data, nil)
}

// storeArtifact writes capture bytes as one SHA-addressed artifact (0600 in
// a 0700 evidence directory under the lease's protected root), anchors it to
// the intent node when the lease holds one, and appends it to the manifest.
// extra entries are merged into the artifact's source metadata.
func (r *EvidenceRecorder) storeArtifact(lease db.BrowserLease, kind CaptureKind, data []byte, extra map[string]any) (Artifact, error) {
	if int64(len(data)) > r.cap() {
		return Artifact{}, fmt.Errorf("%w: %d bytes exceeds the %d byte cap", ErrArtifactTooLarge, len(data), r.cap())
	}
	sha := shaHex(data)
	mime := sniffEvidenceMIME(data)
	dir, err := ensureEvidenceDir(lease.ArtifactRoot)
	if err != nil {
		return Artifact{}, err
	}
	var width, height int64
	if mime == "image/png" {
		if w, h, dimErr := pngDimensions(data); dimErr == nil {
			width, height = w, h
		}
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-%s%s", kind, sha, extForMIME(mime)))
	if err := writeProtectedFile(path, data); err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrManifestWrite, err)
	}

	leaseID, taskID, intentID, findingID := artifactProvenance(lease)
	source := map[string]any{"kind": string(kind), "mime": mime, "engine": lease.Engine}
	for key, value := range extra {
		source[key] = value
	}
	artifact := Artifact{
		SHA256:    sha,
		MIME:      mime,
		Path:      path,
		Width:     width,
		Height:    height,
		LeaseID:   leaseID,
		TaskID:    taskID,
		IntentID:  intentID,
		FindingID: findingID,
		Source:    source,
		CreatedAt: time.Now().UTC(),
	}
	status := r.anchorArtifact(artifact)
	if err := r.appendManifest(dir, artifact, status); err != nil {
		return Artifact{}, err
	}
	return artifact, nil
}

// anchorArtifact runs the anchor callback for artifacts that have an intent
// node and reports the honest outcome for the manifest: "anchored",
// "no_intent" (the lease holds no intent node, so no anchor exists to make),
// "failed" (the callback errored; the artifact is kept, the failure is
// recorded, the error text is not, because wiring errors are not trusted to
// be secret-free) or "not_wired" (no anchor callback was configured).
func (r *EvidenceRecorder) anchorArtifact(artifact Artifact) string {
	if artifact.IntentID == nil {
		return anchorStatusNoIntent
	}
	if r.anchor == nil {
		return anchorStatusNotWired
	}
	if err := r.anchor(artifact); err != nil {
		return anchorStatusFailed
	}
	return anchorStatusAnchored
}

// ---------------------------------------------------------------------------
// protected paths
// ---------------------------------------------------------------------------

// validateArtifactRoot checks that a lease artifact root is a safe protected
// path and returns the evidence directory path under it. The root must be
// absolute and lexically traversal-free, and the managed components (the
// root itself, the evidence directory) must be real directories when they
// exist: a symlink at either place means writes would leave the protected
// tree, so the recorder refuses before touching the filesystem. Ancestor
// symlinks (the operating system's own layout, such as /var on macOS) are
// not the recorder's to police; the components it creates and writes are.
func validateArtifactRoot(root string) (string, error) {
	if root == "" {
		return "", fmt.Errorf("%w: empty artifact root", ErrEvidencePath)
	}
	if !filepath.IsAbs(root) {
		return "", fmt.Errorf("%w: artifact root must be absolute", ErrEvidencePath)
	}
	clean := filepath.Clean(root)
	if strings.Contains(clean, "..") {
		return "", fmt.Errorf("%w: artifact root must not traverse parents", ErrEvidencePath)
	}
	for _, component := range []string{clean, filepath.Join(clean, "evidence")} {
		info, err := os.Lstat(component)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrEvidencePath, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: %s is a symlink", ErrEvidencePath, filepath.Base(component))
		}
		if !componentIsDir(info) {
			return "", fmt.Errorf("%w: %s is not a directory", ErrEvidencePath, filepath.Base(component))
		}
	}
	return filepath.Join(clean, "evidence"), nil
}

func componentIsDir(info os.FileInfo) bool { return info.IsDir() }

// ensureEvidenceDir validates the artifact root and guarantees the evidence
// directory exists with 0700 permissions.
func ensureEvidenceDir(root string) (string, error) {
	dir, err := validateArtifactRoot(root)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("%w: %v", ErrEvidencePath, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("%w: %v", ErrEvidencePath, err)
	}
	return dir, nil
}

// validateEvidenceDir checks one evidence directory the recorder is about to
// register an artifact in: it must exist as a real directory (not a
// symlink), and the manifest file inside it must not be a symlink either,
// because an atomic rename over a symlink replaces the link instead of
// following it, which would silently orphan the registry.
func validateEvidenceDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("%w: empty evidence directory", ErrEvidencePath)
	}
	// The evidence directory must be an absolute, traversal-free path so
	// relative lease roots cannot silently place evidence under the process
	// CWD outside the protected tree. validateArtifactRoot enforces the same
	// rule for recorder-initiated writes; this guard covers backend-supplied
	// screenshot directories, and the caller's remove+refuse path deletes
	// any bytes a backend already wrote to an invalid location.
	if !filepath.IsAbs(dir) || strings.Contains(filepath.ToSlash(filepath.Clean(dir)), "/../") || filepath.Clean(dir) == ".." {
		return fmt.Errorf("%w: evidence directory must be an absolute traversal-free path", ErrEvidencePath)
	}
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return fmt.Errorf("%w: evidence directory does not exist", ErrEvidencePath)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrEvidencePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: evidence path is not a real directory", ErrEvidencePath)
	}
	if info, err := os.Lstat(filepath.Join(dir, manifestName)); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: evidence manifest is a symlink", ErrEvidencePath)
		}
		if info.IsDir() {
			return fmt.Errorf("%w: evidence manifest path is a directory", ErrEvidencePath)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%w: %v", ErrEvidencePath, err)
	}
	return nil
}

// writeProtectedFile writes bytes to an exact path atomically (a 0600
// temporary renamed into place, so a crash mid-write never leaves a
// truncated file under the final name). The parent directory must already
// be a validated evidence directory.
func writeProtectedFile(path string, data []byte) error {
	// A unique temporary (via CreateTemp, which creates 0600 on Unix) avoids
	// concurrent writers of byte-identical content racing one fixed tmp name
	// into a lost rename.
	dir, base := filepath.Split(path)
	f, err := os.CreateTemp(dir, base+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// evidence manifest
// ---------------------------------------------------------------------------

const (
	manifestName            = "manifest.json"
	evidenceManifestVersion = 1
)

// anchorStatus values recorded per manifest record.
const (
	anchorStatusAnchored = "anchored"
	anchorStatusNoIntent = "no_intent"
	anchorStatusFailed   = "failed"
	anchorStatusNotWired = "not_wired"
)

// manifestRecord is one registry entry: the full artifact record plus the
// honest anchor outcome.
type manifestRecord struct {
	Artifact
	AnchorStatus string `json:"anchor_status"`
}

// evidenceManifest is the append-style registry at
// <ArtifactRoot>/evidence/manifest.json. Every capture appends; nothing is
// rewritten or reordered, so the file is also the capture history.
type evidenceManifest struct {
	Version   int              `json:"version"`
	LeaseID   int64            `json:"lease_id"`
	TaskID    int64            `json:"task_id"`
	Artifacts []manifestRecord `json:"artifacts"`
}

// appendManifest appends one artifact record to the lease's manifest. An
// existing manifest must decode, carry the current version and belong to the
// same lease and task as the artifact: a foreign or corrupt manifest fails
// closed rather than being overwritten, because it signals that two leases
// share one evidence directory or that the protected tree was tampered with.
func (r *EvidenceRecorder) appendManifest(dir string, artifact Artifact, anchorStatus string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := validateEvidenceDir(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, manifestName)
	manifest := evidenceManifest{Version: evidenceManifestVersion, LeaseID: artifact.LeaseID, TaskID: artifact.TaskID}
	if raw, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(raw, &manifest); err != nil {
			return fmt.Errorf("%w: manifest is not valid JSON", ErrManifestInvalid)
		}
		if manifest.Version != evidenceManifestVersion {
			return fmt.Errorf("%w: manifest version %d", ErrManifestInvalid, manifest.Version)
		}
		if manifest.LeaseID != artifact.LeaseID || manifest.TaskID != artifact.TaskID {
			return fmt.Errorf("%w: manifest belongs to lease %d task %d", ErrManifestInvalid, manifest.LeaseID, manifest.TaskID)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("%w: %v", ErrManifestWrite, err)
	}
	manifest.Artifacts = append(manifest.Artifacts, manifestRecord{Artifact: artifact, AnchorStatus: anchorStatus})
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrManifestWrite, err)
	}
	if err := writeProtectedFile(path, raw); err != nil {
		return fmt.Errorf("%w: %v", ErrManifestWrite, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrManifestWrite, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// MIME sniffing and extensions
// ---------------------------------------------------------------------------

// sniffEvidenceMIME classifies capture bytes from their content, not from
// what the engine claims: PNG/JPEG/GZIP magics, JSON payloads, SSE frames,
// then the standard sniffer as the fallback (with parameters stripped).
func sniffEvidenceMIME(data []byte) string {
	if len(data) >= 8 && bytes.Equal(data[:8], pngSignature) {
		return "image/png"
	}
	if len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
		return "image/jpeg"
	}
	if len(data) >= 2 && data[0] == 0x1F && data[1] == 0x8B {
		return "application/gzip"
	}
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid(trimmed) {
		return "application/json"
	}
	if sseFramed(trimmed) {
		return "text/event-stream"
	}
	ct := http.DetectContentType(data)
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	if ct == "" {
		return "application/octet-stream"
	}
	return ct
}

// sseFramed reports whether the bytes look like a server-sent event stream:
// the first line is a field line (data, event, id, retry) or a comment.
func sseFramed(trimmed []byte) bool {
	line := trimmed
	if idx := bytes.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	line = bytes.TrimRight(line, "\r")
	for _, prefix := range []string{"data:", "event:", "id:", "retry:", ":"} {
		if bytes.HasPrefix(line, []byte(prefix)) {
			return true
		}
	}
	return false
}

// extForMIME maps a sniffed MIME type to the artifact file extension.
func extForMIME(mime string) string {
	switch mime {
	case "image/png":
		return ".png"
	case "image/jpeg":
		return ".jpg"
	case "image/gif":
		return ".gif"
	case "image/webp":
		return ".webp"
	case "application/gzip":
		return ".gz"
	case "application/json":
		return ".json"
	case "text/event-stream":
		return ".txt"
	case "text/plain":
		return ".txt"
	default:
		return ".bin"
	}
}

func shaHex(data []byte) string {
	sum := sha256Sum(data)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// HAR import
// ---------------------------------------------------------------------------

// Body-size thresholds mirrored from the traffic store's own inline/spill
// cutoffs, so imported rows have the same shape as proxy-recorded ones: small
// bodies inline in the index, large ones in the content-addressed blob store
// with a readable preview inline.
const (
	harInlineBodyMax = 256 * 1024
	harBlobPreview   = 8 * 1024
)

// harFile, harLog and friends are the lenient HAR 1.2 decode shape. Numbers
// decode as json.Number so odd-but-tolerable fields (missing or empty
// statuses in some exporters) never become unmarshal type errors, and no
// decode error text is ever echoed: the typed error carries fixed text and
// at most an entry index, never HAR content.
type harFile struct {
	Log json.RawMessage `json:"log"`
}

type harLog struct {
	Version string     `json:"version"`
	Entries []harEntry `json:"entries"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
}

type harRequest struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	HTTPVersion string         `json:"httpVersion"`
	Headers     []harNameValue `json:"headers"`
	PostData    *harPostData   `json:"postData"`
}

type harResponse struct {
	Status      json.Number    `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Headers     []harNameValue `json:"headers"`
	Content     harContent     `json:"content"`
}

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type harContent struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
	Encoding string `json:"encoding"`
}

// parseHAR decodes HAR bytes into entries. Every failure is a typed
// ErrHARInvalid with fixed text: JSON decode errors are never passed
// through, because their messages can echo fragments of the hostile input
// (a type error names the offending value verbatim).
func parseHAR(raw []byte) ([]harEntry, error) {
	var file harFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("%w: input is not decodable JSON", ErrHARInvalid)
	}
	if len(file.Log) == 0 {
		return nil, fmt.Errorf("%w: no log object", ErrHARInvalid)
	}
	var log harLog
	if err := json.Unmarshal(file.Log, &log); err != nil {
		return nil, fmt.Errorf("%w: log object does not match the HAR 1.2 shape", ErrHARInvalid)
	}
	return log.Entries, nil
}

// harExchangeID derives the deterministic exchange id from the legacy
// method/URL/content-type/status/body tuple. Imported HAR entries use
// harExchangeIDForEntry, which additionally covers headers, timestamp and
// HTTP metadata; this wrapper keeps the historical call shape for callers
// that only hold the summary fields.
func harExchangeID(method, rawURL, contentType string, status int, reqBody, respBody []byte) string {
	entry := harEntry{
		Request: harRequest{Method: method, URL: rawURL},
		Response: harResponse{
			Status:  json.Number(strconv.Itoa(status)),
			Content: harContent{MimeType: contentType},
		},
	}
	return harExchangeIDForEntry(entry, reqBody, respBody)
}

// harExchangeIDForEntry derives the deterministic exchange id for one HAR entry:
// "har-" plus the full 256-bit SHA-256 over the stored content. The digest
// covers the timestamp, method, URL, HTTP versions, canonicalized request
// and response headers, request post-data MIME type and body, response
// status/status text/content type and decoded body, each length-framed so
// concatenated fields cannot alias. Header order is canonicalized (sorted
// by lowercase name then value) so the same headers in a different order
// address to the same id. A truncated 32-bit digest let distinct exchanges
// collide and silently deduplicate; the full digest removes that.
//
// Deliberately NOT deduplicated against proxy-captured exchanges (plan
// resolution 5): live proxy rows use capture-time ids ("<unix>-<seq>") and
// record different provenance (a real interception at a real moment versus
// an external file the operator supplied), so the same exchange seen both
// ways intentionally produces two rows. The id spaces cannot collide.
func harExchangeIDForEntry(entry harEntry, reqBody, respBody []byte) string {
	digest := sha256.New()
	writeFramed(digest, []byte("har-exchange-v2"))
	writeFramed(digest, []byte(canonicalHARTimestamp(entry.StartedDateTime)))
	writeFramed(digest, []byte(entry.Request.Method))
	writeFramed(digest, []byte(entry.Request.URL))
	writeFramed(digest, []byte(entry.Request.HTTPVersion))
	postMIME := ""
	if entry.Request.PostData != nil {
		postMIME = entry.Request.PostData.MimeType
	}
	writeFramed(digest, []byte(postMIME))
	writeFramed(digest, reqBody)
	writeCanonicalHARHeaders(digest, entry.Request.Headers)
	writeFramed(digest, []byte(entry.Response.Status.String()))
	writeFramed(digest, []byte(entry.Response.StatusText))
	writeFramed(digest, []byte(entry.Response.HTTPVersion))
	writeFramed(digest, []byte(entry.Response.Content.MimeType))
	writeFramed(digest, respBody)
	writeCanonicalHARHeaders(digest, entry.Response.Headers)
	sum := digest.Sum(nil)
	return "har-" + hex.EncodeToString(sum)
}

// canonicalHARTimestamp normalizes an RFC3339 startedDateTime so equivalent
// instants with different offsets or fractional-second spellings hash the
// same. Unparseable values are hashed verbatim (never dropped).
func canonicalHARTimestamp(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return raw
	}
	return parsed.UTC().Format(time.RFC3339Nano)
}

// writeCanonicalHARHeaders hashes headers in a canonical order (lowercased
// names sorted by name then value), preserving duplicate values.
func writeCanonicalHARHeaders(w io.Writer, headers []harNameValue) {
	type pair struct{ name, value string }
	pairs := make([]pair, 0, len(headers))
	for _, header := range headers {
		pairs = append(pairs, pair{
			name:  strings.ToLower(strings.TrimSpace(header.Name)),
			value: header.Value,
		})
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		if pairs[i].name != pairs[j].name {
			return pairs[i].name < pairs[j].name
		}
		return pairs[i].value < pairs[j].value
	})
	writeFramed(w, []byte(strconv.Itoa(len(pairs))))
	for _, p := range pairs {
		writeFramed(w, []byte(p.name))
		writeFramed(w, []byte(p.value))
	}
}

// writeFramed writes one length-framed chunk, so concatenated fields with
// embedded separators cannot alias each other in the digest input.
func writeFramed(w io.Writer, chunk []byte) {
	_, _ = fmt.Fprintf(w, "%d\n", len(chunk))
	_, _ = w.Write(chunk)
}

// ImportHAR imports externally captured HAR bytes into the traffic store
// through the idempotent archive importer and stores the HAR file itself as
// a SHA-addressed evidence artifact with full provenance.
//
// Hostile input is handled before anything touches the filesystem: the input
// is size-capped, decoded with fixed-text typed errors, and no entry content
// (URLs included) ever reaches a file name, because blob names are content
// hashes and the staging directory name is derived from the input digest.
// Large bodies spill to hash-verified blobs exactly as the archive importer
// requires. After the import the staging directory is removed; the durable
// copies are the traffic store rows and the verbatim HAR artifact under the
// lease's protected evidence directory.
func (r *EvidenceRecorder) ImportHAR(ctx context.Context, har []byte, lease db.BrowserLease) (Imported, error) {
	var out Imported
	if r == nil || r.importer == nil {
		return out, ErrEvidenceConfig
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if len(har) == 0 {
		return out, fmt.Errorf("%w: input is empty", ErrHARInvalid)
	}
	if int64(len(har)) > r.cap() {
		return out, fmt.Errorf("%w: %d bytes exceeds the %d byte cap", ErrHARTooLarge, len(har), r.cap())
	}
	entries, err := parseHAR(har)
	if err != nil {
		return out, err
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if _, err := validateArtifactRoot(lease.ArtifactRoot); err != nil {
		return out, err
	}

	snapshot, stored, err := r.stageAndImport(lease.ArtifactRoot, shaHex(har)[:8], entries)
	if err != nil {
		return out, err
	}

	artifact, err := r.storeArtifact(lease, CaptureHAR, har, map[string]any{
		"origin":    "import",
		"exchanges": len(snapshot.Exchanges),
	})
	if err != nil {
		return out, err
	}
	out.Snapshot = snapshot
	out.Exchanges = len(snapshot.Exchanges)
	out.Stored = stored
	out.Artifact = artifact
	return out, nil
}

// stageAndImport runs the staging + import phase of one ImportHAR call under
// the recorder's import lock (see the field documentation for why the phase
// must be exclusive). The deferred teardown also runs under the lock, so a
// staging directory is never removed while another import could be reading
// it.
func (r *EvidenceRecorder) stageAndImport(root, sha8 string, entries []harEntry) (traffic.ArchiveSnapshot, int64, error) {
	r.importMu.Lock()
	defer r.importMu.Unlock()
	stage, err := openHARStage(root, sha8)
	if err != nil {
		return traffic.ArchiveSnapshot{}, 0, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	snapshot, err := buildHARSnapshot(stage, entries)
	if err != nil {
		return traffic.ArchiveSnapshot{}, 0, err
	}
	stored, err := r.importer.ImportArchive(stage)
	if err != nil {
		return traffic.ArchiveSnapshot{}, 0, fmt.Errorf("browser evidence: traffic archive import failed: %w", err)
	}
	return snapshot, stored, nil
}

// openHARStage creates the transient staging directory for one import:
// <ArtifactRoot>/.import-har-<sha8> with a blobs subdirectory. The name is
// deterministic (the same HAR reuses the same stage), a pre-existing
// symlink at the stage path is refused rather than followed or silently
// deleted, and any leftover from a crashed import is swept before reuse.
func openHARStage(root, sha8 string) (string, error) {
	stage := filepath.Join(root, ".import-har-"+sha8)
	if info, err := os.Lstat(stage); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: import staging path is a symlink", ErrEvidencePath)
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("%w: %v", ErrEvidencePath, err)
	}
	if err := os.RemoveAll(stage); err != nil {
		return "", fmt.Errorf("%w: %v", ErrEvidencePath, err)
	}
	if err := os.MkdirAll(filepath.Join(stage, "blobs"), 0o700); err != nil {
		return "", fmt.Errorf("%w: %v", ErrEvidencePath, err)
	}
	return stage, nil
}

// buildHARSnapshot converts HAR entries into a deterministic
// traffic.ArchiveSnapshot laid out as an importable archive directory
// (traffic.json plus blobs/). Entries that cannot become an exchange (no
// usable URL) fail typed naming only the entry index.
func buildHARSnapshot(stage string, entries []harEntry) (traffic.ArchiveSnapshot, error) {
	snapshot := traffic.ArchiveSnapshot{Version: 1}
	blobs := map[string]struct{}{}
	for i, entry := range entries {
		target, err := url.Parse(entry.Request.URL)
		if err != nil || target.Hostname() == "" {
			return traffic.ArchiveSnapshot{}, fmt.Errorf("%w: entry %d has no usable request URL", ErrHARInvalid, i)
		}
		status := 0
		if n, parseErr := strconv.ParseInt(string(entry.Response.Status), 10, 64); parseErr == nil {
			status = int(n)
		}
		reqBody := []byte(nil)
		if entry.Request.PostData != nil {
			reqBody = []byte(entry.Request.PostData.Text)
		}
		respBody, err := decodeHARBody(entry.Response.Content)
		if err != nil {
			return traffic.ArchiveSnapshot{}, fmt.Errorf("%w: entry %d response body: %v", ErrHARInvalid, i, err)
		}
		contentType := entry.Response.Content.MimeType

		exchange := traffic.ArchiveExchange{
			ID:          harExchangeIDForEntry(entry, reqBody, respBody),
			TS:          harTimestamp(entry.StartedDateTime),
			Host:        target.Hostname(),
			Method:      entry.Request.Method,
			URLTemplate: db.TemplatePath(target.EscapedPath()),
			URL:         entry.Request.URL,
			Status:      status,
			ContentType: contentType,
			ReqLen:      len(reqBody),
			RespLen:     len(respBody),
			ReqHead:     harRequestHead(entry.Request, target),
			RespHead:    harResponseHead(entry.Response, status),
			ReqBody:     reqBody,
			RespBody:    respBody,
		}
		if hash, preview, err := stageBlob(stage, reqBody); err != nil {
			return traffic.ArchiveSnapshot{}, err
		} else if hash != "" {
			exchange.ReqBody = preview
			exchange.ReqBlob = hash
			blobs[hash] = struct{}{}
		}
		if hash, preview, err := stageBlob(stage, respBody); err != nil {
			return traffic.ArchiveSnapshot{}, err
		} else if hash != "" {
			exchange.RespBody = preview
			exchange.RespBlob = hash
			blobs[hash] = struct{}{}
		}
		snapshot.Exchanges = append(snapshot.Exchanges, exchange)
	}
	snapshot.Blobs = make([]string, 0, len(blobs))
	for hash := range blobs {
		snapshot.Blobs = append(snapshot.Blobs, hash)
	}
	sort.Strings(snapshot.Blobs)
	// harStageProbe parks a test exactly between the staged blobs and the
	// snapshot write, the window the recorder's import lock exists for.
	harStageProbe()
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return traffic.ArchiveSnapshot{}, fmt.Errorf("browser evidence: marshal HAR snapshot: %w", err)
	}
	if err := writeProtectedFile(filepath.Join(stage, "traffic.json"), raw); err != nil {
		return traffic.ArchiveSnapshot{}, fmt.Errorf("browser evidence: write HAR snapshot: %w", err)
	}
	return snapshot, nil
}

// decodeHARBody decodes one response body, handling the HAR base64 encoding
// flag. A decode failure is a typed error with fixed text (the base64 error
// carries only an offset, and the offset is dropped anyway).
func decodeHARBody(content harContent) ([]byte, error) {
	if !strings.EqualFold(strings.TrimSpace(content.Encoding), "base64") {
		return []byte(content.Text), nil
	}
	decoded, err := base64.StdEncoding.DecodeString(content.Text)
	if err != nil {
		return nil, errors.New("body is flagged base64 but does not decode")
	}
	return decoded, nil
}

// harTimestamp converts a startedDateTime to unix seconds; an unparsable or
// missing timestamp is honestly zero rather than an error, because HAR
// exporters are inconsistent here and the exchange content (which drives
// the id) is unaffected.
func harTimestamp(started string) int64 {
	if started == "" {
		return 0
	}
	parsed, err := time.Parse(time.RFC3339, started)
	if err != nil {
		return 0
	}
	return parsed.Unix()
}

// harRequestHead rebuilds the request head text: request line, Host, then
// the HAR headers in file order (a HAR-supplied Host is skipped in favor of
// the URL's host, so the head cannot disagree with the indexed host).
func harRequestHead(request harRequest, target *url.URL) string {
	version := request.HTTPVersion
	if version == "" {
		version = "HTTP/1.1"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s\n", request.Method, target.RequestURI(), version)
	fmt.Fprintf(&b, "Host: %s\n", target.Host)
	for _, header := range request.Headers {
		if strings.EqualFold(header.Name, "Host") {
			continue
		}
		fmt.Fprintf(&b, "%s: %s\n", header.Name, header.Value)
	}
	return b.String()
}

// harResponseHead rebuilds the response head text: status line then the HAR
// headers in file order.
func harResponseHead(response harResponse, status int) string {
	var b strings.Builder
	if response.StatusText != "" {
		fmt.Fprintf(&b, "HTTP %d %s\n", status, response.StatusText)
	} else {
		fmt.Fprintf(&b, "HTTP %d\n", status)
	}
	for _, header := range response.Headers {
		fmt.Fprintf(&b, "%s: %s\n", header.Name, header.Value)
	}
	return b.String()
}

// harStageProbe is a test seam invoked between staging the blobs and
// writing the snapshot manifest: the exact window in which an unlocked
// second import of the same HAR (which reuses the deterministic staging
// directory) would tear the staging down under the first writer. Production
// leaves it a no-op; nothing but buildHARSnapshot calls it. Same pattern as
// processTableList in session.go.
var harStageProbe = func() {}

// stageBlob spills one body to the staging blob directory when it passes the
// inline cutoff, returning the content hash (empty when the body stays
// inline) and the preview bytes kept inline, mirroring the shape of
// proxy-recorded rows. The blob file is named by its content hash, so entry
// data never reaches a file name and the archive importer's hash
// verification always passes for honestly written blobs.
func stageBlob(stage string, body []byte) (hash string, preview []byte, err error) {
	if len(body) <= harInlineBodyMax {
		return "", body, nil
	}
	hash = shaHex(body)
	if err := writeProtectedFile(filepath.Join(stage, "blobs", hash+".bin"), body); err != nil {
		return "", nil, fmt.Errorf("browser evidence: write HAR blob: %w", err)
	}
	preview = body
	if len(preview) > harBlobPreview {
		preview = preview[:harBlobPreview]
	}
	return hash, preview, nil
}
