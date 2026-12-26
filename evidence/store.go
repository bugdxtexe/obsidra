// Package evidence preserves finding evidence independently of disposable traffic.
package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/traffic"
)

type Store struct {
	DB      *db.DB
	Traffic *traffic.Traffic
	Dir     string
}

func New(pg *db.DB, tr *traffic.Traffic, dir string) *Store {
	return &Store{DB: pg, Traffic: tr, Dir: dir}
}

func hashPath(dir, hash string) (string, error) {
	if len(hash) != 64 {
		return "", errors.New("invalid evidence hash")
	}
	if _, err := hex.DecodeString(hash); err != nil || strings.ToLower(hash) != hash {
		return "", errors.New("invalid evidence hash")
	}
	return filepath.Join(dir, "blobs", hash[:2], hash+".bin"), nil
}

func verifyFile(path, hash string, length int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != length || hex.EncodeToString(h.Sum(nil)) != hash {
		return fmt.Errorf("evidence body checksum failed: %s", hash)
	}
	return nil
}

// A new body becomes visible only after a durable write. Failed SQL commits may
// leave unreferenced files; GC reaps those after a full day's grace period.
func (s *Store) writeBody(r io.Reader, expectedLength int64, expectedHash string) (hash string, err error) {
	stage := filepath.Join(s.Dir, ".staging")
	if err = os.MkdirAll(stage, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(stage, "body-")
	if err != nil {
		return "", err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		return "", err
	}
	hash = hex.EncodeToString(h.Sum(nil))
	if n != expectedLength {
		return "", fmt.Errorf("incomplete body: expected %d bytes, read %d bytes", expectedLength, n)
	}
	if expectedHash != "" && expectedHash != hash {
		return "", errors.New("raw traffic body hash mismatch")
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		return "", err
	}
	if _, err = os.Stat(path); err == nil {
		if err = verifyFile(path, hash, n); err != nil {
			return "", err
		}
		// Refresh the grace period for a restored but not-yet-committed body.
		now := time.Now()
		return hash, os.Chtimes(path, now, now)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return "", err
	}
	// The body file itself was synced and closed above, so its bytes are
	// durable. Windows has no way to fsync a directory, so skipping only the
	// directory sync there avoids failing the first write of every new body
	// after the bytes were already stored.
	if !shouldSyncDir(runtime.GOOS) {
		return hash, nil
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer d.Close()
	return hash, d.Sync()
}

// shouldSyncDir reports whether the directory entry created by the rename can
// and must be fsynced. Windows cannot fsync a directory through os.File.Sync.
func shouldSyncDir(goos string) bool { return goos != "windows" }

// StageFindingsExport freezes bindings/report versions and makes private body
// copies before the HTTP response is started. The caller owns and removes dest.
func (s *Store) StageFindingsExport(ctx context.Context, findings []*db.DBFinding, dest string, copyBodies bool) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var snapshots []db.TrafficEvidenceSnapshot
		for _, f := range findings {
			list, err := db.FindingTrafficTx(tx, f.ID)
			if err != nil {
				return err
			}
			f.TrafficBindings = list.Bindings
			f.TrafficCount = len(list.Bindings)
			f.EvidenceVersion = list.Version
			f.ReportEvidenceVersion = list.ReportVersion
			if err = tx.QueryRow(`SELECT report FROM findings WHERE id=$1`, f.ID).Scan(&f.Report); err != nil {
				return err
			}
			for _, b := range list.Bindings {
				snapshots = append(snapshots, b.Snapshot)
			}
		}
		if copyBodies {
			return s.copySnapshots(snapshots, dest)
		}
		return nil
	})
}

// prepare is the legacy, unattributed binding path: it preserves the original
// behavior (no task ownership check) for existing callers and operator flows.
// New task-scoped callers use prepareBound.
func (s *Store) prepare(ctx context.Context, refs []db.TrafficRef) ([]db.PreparedTrafficEvidence, error) {
	return s.prepareOwned(ctx, 0, refs, false, false)
}

// prepareBound builds the snapshots for a task-bound binding. When
// allowUnowned is false every cited exchange must exist and be attributed to
// ownerTaskID. When allowUnowned is true (operator/manual binding) the finding
// owner's own exchanges are accepted, plus exchanges with no task attribution
// (task_id 0); another task's exchange is never accepted. ownerTaskID 0 with
// allowUnowned accepts only unowned exchanges (unassigned findings).
func (s *Store) prepareBound(ctx context.Context, ownerTaskID int64, refs []db.TrafficRef, allowUnowned bool) ([]db.PreparedTrafficEvidence, error) {
	if ownerTaskID < 0 || (ownerTaskID == 0 && !allowUnowned) {
		return nil, errors.New("traffic binding requires a task owner")
	}
	return s.prepareOwned(ctx, ownerTaskID, refs, true, allowUnowned)
}

func (s *Store) prepareOwned(ctx context.Context, ownerTaskID int64, refs []db.TrafficRef, checkOwnership, allowUnowned bool) ([]db.PreparedTrafficEvidence, error) {
	refs, err := db.NormalizeTrafficRefs(refs)
	if err != nil {
		return nil, err
	}
	out := make([]db.PreparedTrafficEvidence, 0, len(refs))
	if len(refs) == 0 {
		return out, nil
	}
	if s == nil || s.Traffic == nil || s.Traffic.DB() == nil {
		return nil, errors.New("traffic recording store unavailable")
	}
	if checkOwnership {
		for _, ref := range refs {
			owner, exists, err := s.Traffic.ExchangeOwnership(ctx, ref.TrafficID)
			if err != nil {
				return nil, fmt.Errorf("check traffic %s ownership: %w", ref.TrafficID, err)
			}
			switch {
			case !exists:
				return nil, fmt.Errorf("traffic %s does not exist in the live capture", ref.TrafficID)
			case ownerTaskID > 0 && owner == ownerTaskID:
				// the finding's own task traffic
			case allowUnowned && owner == 0:
				// operator-selected pre-attribution/panel capture
			default:
				return nil, fmt.Errorf("traffic %s does not belong to this task", ref.TrafficID)
			}
		}
	}
	ids := make([]string, len(refs))
	byID := map[string]db.TrafficRef{}
	for i, ref := range refs {
		ids[i] = ref.TrafficID
		byID[ref.TrafficID] = ref
	}
	err = s.Traffic.ReadEvidence(ctx, ids, func(e traffic.EvidenceExchange) error {
		// A stream has no stored response body and, once it has ended, a recorded
		// length: its messages are the body. Only a WebSocket has messages of the
		// client; the request of an event stream is an ordinary one. The
		// transcript keeps an explicit byte length per message so payload text
		// cannot forge a message boundary in the evidence quote.
		sent, received, ok, err := s.Traffic.StreamTranscript(ctx, e.ID)
		if err != nil {
			return err
		}
		if ok {
			e.Response, e.RespLen, e.RespHash = bytes.NewReader(received), int64(len(received)), ""
			if e.ContentType == "websocket" {
				e.Request, e.ReqLen, e.ReqHash = bytes.NewReader(sent), int64(len(sent)), ""
			}
		}
		rh, err := s.writeBody(e.Request, e.ReqLen, e.ReqHash)
		if err != nil {
			return err
		}
		ph, err := s.writeBody(e.Response, e.RespLen, e.RespHash)
		if err != nil {
			return err
		}
		v := db.TrafficEvidenceSnapshot{SourceTrafficID: e.ID, CapturedAt: e.TS, URL: e.URL, Method: e.Method, Status: e.Status, ContentType: e.ContentType,
			ReqHead: e.ReqHead, RespHead: e.RespHead, ReqHash: rh, RespHash: ph, ReqLen: e.ReqLen, RespLen: e.RespLen}
		// Raw wire bytes: normalize once here so the ID, the stored row and every
		// downstream consumer (archive, API responses) all see the same text.
		v = v.Normalize()
		v.ID = db.TrafficSnapshotID(v)
		out = append(out, db.PreparedTrafficEvidence{Ref: byID[e.ID], Snapshot: v})
		return nil
	})
	return out, err
}

func (s *Store) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (out *db.RecordedFinding, err error) {
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return err
		}
		var prepared []db.PreparedTrafficEvidence
		if in.TaskID > 0 {
			// Agent-recorded findings may cite the task's attributed traffic or
			// legacy unowned capture (task_id=0), but never another task's rows.
			prepared, err = s.prepareBound(ctx, in.TaskID, refs, true)
		} else {
			prepared, err = s.prepare(ctx, refs)
		}
		if err != nil {
			return err
		}
		out, err = db.RecordFindingTx(ctx, tx, in, prepared)
		return err
	})
	if err == nil && out != nil {
		// Post-commit side effects: close the surfaces the finding proved and record
		// the winning technique as "worked" hunt memory. Best-effort and outside the
		// evidence transaction so a hook can never fail the finding write.
		s.DB.ApplyFindingRecordHooks(context.WithoutCancel(ctx), out.FindingID)
	}
	return
}

// RecordForTask is Record for a caller that acts for in.TaskID: every cited
// exchange must exist and be attributed to that task. The legacy Record stays
// permissive for existing callers and operator flows.
func (s *Store) RecordForTask(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (out *db.RecordedFinding, err error) {
	if s == nil || s.DB == nil {
		return nil, errors.New("evidence store is not initialized")
	}
	if in.TaskID <= 0 {
		return nil, errors.New("task-bound recording needs the task")
	}
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return err
		}
		prepared, err := s.prepareBound(ctx, in.TaskID, refs, false)
		if err != nil {
			return err
		}
		out, err = db.RecordFindingTx(ctx, tx, in, prepared)
		return err
	})
	if err == nil && out != nil {
		s.DB.ApplyFindingRecordHooks(context.WithoutCancel(ctx), out.FindingID)
	}
	return
}

func (s *Store) Bind(ctx context.Context, findingID int64, refs []db.TrafficRef) (out *db.FindingTraffic, err error) {
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		prepared, err := s.prepare(ctx, refs)
		if err != nil {
			return err
		}
		if err = db.AddFindingTrafficTx(tx, findingID, prepared); err != nil {
			return err
		}
		out, err = db.FindingTrafficTx(tx, findingID)
		return err
	})
	return
}

var errFindingOfAnotherTask = errors.New("the finding belongs to another task")

// BindForTask is Bind for a caller that acts for one task: a finding that
// another task owns, or that no task owns, is refused before any of its traffic
// is looked at. Every cited exchange must exist and be attributed to taskID;
// unattributed and other-task exchanges are refused.
func (s *Store) BindForTask(ctx context.Context, taskID, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	if s == nil || s.DB == nil {
		return nil, errors.New("evidence store is not initialized")
	}
	if taskID <= 0 {
		return nil, errors.New("binding for a task needs the task")
	}
	return s.bindBound(ctx, findingID, refs, false, taskID)
}

// BindAllowUnowned is the operator/manual binding path: the finding's own task
// traffic is still required, or an unattributed exchange (task_id 0) selected
// by an authorized operator; another task's exchange is never accepted.
// Unassigned findings (task_id IS NULL) may bind only unowned exchanges.
func (s *Store) BindAllowUnowned(ctx context.Context, findingID int64, refs []db.TrafficRef) (*db.FindingTraffic, error) {
	if s == nil || s.DB == nil {
		return nil, errors.New("evidence store is not initialized")
	}
	return s.bindBound(ctx, findingID, refs, true, 0)
}

// bindBound adds task-bound refs to a finding. callerTaskID, when positive, is
// the only task whose finding is accepted.
func (s *Store) bindBound(ctx context.Context, findingID int64, refs []db.TrafficRef, allowUnowned bool, callerTaskID int64) (out *db.FindingTraffic, err error) {
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		var taskID sql.NullInt64
		if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return db.ErrFindingNotFound
			}
			return err
		}
		ownerTaskID := int64(0)
		if taskID.Valid {
			if taskID.Int64 <= 0 {
				return errors.New("finding has no owning task")
			}
			ownerTaskID = taskID.Int64
		} else if !allowUnowned {
			return errors.New("finding has no owning task")
		}
		if callerTaskID > 0 && ownerTaskID != callerTaskID {
			return errFindingOfAnotherTask
		}
		prepared, err := s.prepareBound(ctx, ownerTaskID, refs, allowUnowned)
		if err != nil {
			return err
		}
		if err := db.AddFindingTrafficTx(tx, findingID, prepared); err != nil {
			return err
		}
		out, err = db.FindingTrafficTx(tx, findingID)
		return err
	})
	return
}

// TrafficExistsForTask reports whether trafficID exists in the live capture
// and is attributed to taskID. Unowned and cross-task exchanges return false.
func (s *Store) TrafficExistsForTask(ctx context.Context, taskID int64, trafficID string) (bool, error) {
	if s == nil || s.Traffic == nil {
		return false, errors.New("evidence store unavailable")
	}
	return s.Traffic.ExchangeExistsForTask(ctx, taskID, trafficID)
}

// RefsAttributedToTask reports whether every cited exchange exists and is
// attributed to taskID. It lets an agent choose the strict RecordForTask path
// when all proof is task-owned, while retaining the cross-task-safe legacy path
// for unowned capture from operator/custom clients.
func (s *Store) RefsAttributedToTask(ctx context.Context, taskID int64, refs []db.TrafficRef) (bool, error) {
	if taskID <= 0 {
		return false, nil
	}
	if len(refs) == 0 {
		return true, nil
	}
	if s == nil || s.Traffic == nil {
		return false, nil
	}
	for _, ref := range refs {
		owner, exists, err := s.Traffic.ExchangeOwnership(ctx, ref.TrafficID)
		if err != nil {
			return false, err
		}
		if !exists || owner != taskID {
			return false, nil
		}
	}
	return true, nil
}

// CapturedBinding is one already-observed HTTP exchange whose request/response
// bytes are supplied directly by an in-process capture path (the local
// benchmark campaign runner) instead of the recording proxy's SQLite store.
// SourceID is durable provenance for that capture; it must be unique per
// exchange so the verifier can still tell a baseline from its proof.
type CapturedBinding struct {
	SourceID     string
	CapturedAt   time.Time
	URL          string
	Method       string
	Status       int
	ContentType  string
	ReqHead      string
	RespHead     string
	RequestBody  []byte
	ResponseBody []byte
	Role         string
	Note         string
}

// BindCaptured preserves exactly the bytes an in-process HTTP client observed
// and binds them to a finding through the same snapshot/evidence transaction
// as traffic-proxy bindings. It adds no verification privilege: findings are
// still assessed by the server's quote/differential verifier from these bound
// bytes. Each side is content-addressed and checksum-verified by OpenBody.
func (s *Store) BindCaptured(ctx context.Context, findingID int64, captures []CapturedBinding) (out *db.FindingTraffic, err error) {
	if s == nil || s.DB == nil {
		return nil, errors.New("evidence store is not initialized")
	}
	if findingID <= 0 {
		return nil, errors.New("finding id must be positive")
	}
	if len(captures) == 0 {
		return nil, errors.New("at least one captured exchange is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	prepared := make([]db.PreparedTrafficEvidence, 0, len(captures))
	seenSources := make(map[string]bool, len(captures))
	for i, c := range captures {
		source := strings.TrimSpace(c.SourceID)
		if source == "" || len(source) > 512 || strings.ContainsAny(source, " \t\r\n\x00") {
			return nil, fmt.Errorf("capture %d: source id must be a non-empty single-line identifier", i)
		}
		if seenSources[source] {
			return nil, fmt.Errorf("capture %d: duplicate source id %q", i, source)
		}
		seenSources[source] = true
		if !db.ValidTrafficRole(c.Role) {
			return nil, fmt.Errorf("capture %d: invalid evidence role %q", i, c.Role)
		}
		if strings.TrimSpace(c.Method) == "" || strings.TrimSpace(c.URL) == "" {
			return nil, fmt.Errorf("capture %d: method and URL are required", i)
		}
		if c.Status < 0 || c.Status > 599 {
			return nil, fmt.Errorf("capture %d: invalid response status %d", i, c.Status)
		}
		if !strings.HasPrefix(c.ReqHead, strings.ToUpper(c.Method)+" ") || !strings.Contains(c.ReqHead, "\r\n\r\n") {
			return nil, fmt.Errorf("capture %d: request head must start with the method line and end its head with a blank line", i)
		}
		if !strings.HasPrefix(c.RespHead, "HTTP/") || !strings.Contains(c.RespHead, "\r\n\r\n") {
			return nil, fmt.Errorf("capture %d: response head must start with a status line and end its head with a blank line", i)
		}
		reqHash, err := s.writeBody(bytes.NewReader(c.RequestBody), int64(len(c.RequestBody)), "")
		if err != nil {
			return nil, fmt.Errorf("capture %d: preserve request body: %w", i, err)
		}
		respHash, err := s.writeBody(bytes.NewReader(c.ResponseBody), int64(len(c.ResponseBody)), "")
		if err != nil {
			return nil, fmt.Errorf("capture %d: preserve response body: %w", i, err)
		}
		capturedAt := c.CapturedAt
		if capturedAt.IsZero() {
			capturedAt = time.Now().UTC()
		}
		v := db.TrafficEvidenceSnapshot{
			SourceTrafficID: source,
			CapturedAt:      capturedAt.Unix(),
			URL:             c.URL,
			Method:          strings.ToUpper(c.Method),
			Status:          c.Status,
			ContentType:     c.ContentType,
			ReqHead:         c.ReqHead,
			RespHead:        c.RespHead,
			ReqHash:         reqHash,
			RespHash:        respHash,
			ReqLen:          int64(len(c.RequestBody)),
			RespLen:         int64(len(c.ResponseBody)),
		}
		v = v.Normalize()
		v.ID = db.TrafficSnapshotID(v)
		prepared = append(prepared, db.PreparedTrafficEvidence{
			Ref:      db.TrafficRef{TrafficID: source, Role: c.Role, Note: c.Note},
			Snapshot: v,
		})
	}
	err = s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return err
		}
		if err := db.AddFindingTrafficTx(tx, findingID, prepared); err != nil {
			return err
		}
		out, err = db.FindingTrafficTx(tx, findingID)
		return err
	})
	return out, err
}

func (s *Store) WithBinding(ctx context.Context, findingID, bindingID int64, fn func(db.FindingTrafficBinding) error) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		list, err := db.FindingTrafficTx(tx, findingID)
		if err != nil {
			return err
		}
		for _, b := range list.Bindings {
			if b.ID == bindingID {
				return fn(b)
			}
		}
		return db.ErrEvidenceNotFound
	})
}

// Binding resolves one binding's metadata under the evidence lock and releases
// the lock before returning. Callers that then stream a body to a client must
// use this instead of WithBinding: verifyFile+io.Copy is O(body size), so a
// large download (or a slow client) holding WithEvidenceTx would block every
// evidence write process-wide. Reading the blob afterwards is safe — blobs are
// content-addressed and GC only reaps unreferenced files after a 24h grace
// period, and an already-open fd survives an unlink regardless.
func (s *Store) Binding(ctx context.Context, findingID, bindingID int64) (db.FindingTrafficBinding, error) {
	var out db.FindingTrafficBinding
	err := s.WithBinding(ctx, findingID, bindingID, func(b db.FindingTrafficBinding) error {
		out = b
		return nil
	})
	return out, err
}

// OpenBody may be called without holding the evidence lock; see Binding.
// GD-22: exactly one open — the returned fd is the verified one.
func (s *Store) OpenBody(snapshot db.TrafficEvidenceSnapshot, side string) (*os.File, int64, error) {
	hash, length := snapshot.ReqHash, snapshot.ReqLen
	if side == "response" {
		hash, length = snapshot.RespHash, snapshot.RespLen
	} else if side != "request" {
		return nil, 0, errors.New("side must be request or response")
	}
	path, err := hashPath(s.Dir, hash)
	if err != nil {
		return nil, 0, err
	}
	// GD-22 open-once: hash-stream through the single opened fd and return
	// that fd rewound — no verify-then-reopen window for a swapped blob.
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	if n != length || hex.EncodeToString(h.Sum(nil)) != hash {
		f.Close()
		return nil, 0, fmt.Errorf("evidence body checksum failed: %s", hash)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, length, nil
}

// CopySnapshots is used by both report downloads and portable task archives.
// The destination owns real copies, never links into either disposable store.
func (s *Store) CopySnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	return s.DB.WithEvidenceTx(ctx, func(*sql.Tx) error { return s.copySnapshots(snapshots, dest) })
}

func (s *Store) copySnapshots(snapshots []db.TrafficEvidenceSnapshot, dest string) error {
	for _, v := range snapshots {
		for _, side := range []string{"request", "response"} {
			if err := func() error {
				f, length, err := s.OpenBody(v, side)
				if err != nil {
					return err
				}
				defer f.Close()
				hash := v.ReqHash
				if side == "response" {
					hash = v.RespHash
				}
				target, err := hashPath(dest, hash)
				if err != nil {
					return err
				}
				if err = os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
					return err
				}
				out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
				if os.IsExist(err) {
					return verifyFile(target, hash, length)
				}
				if err != nil {
					return err
				}
				_, copyErr := io.Copy(out, f)
				syncErr := out.Sync()
				closeErr := out.Close()
				return errors.Join(copyErr, syncErr, closeErr)
			}(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) InstallSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string) error {
	return s.WithInstalledSnapshots(ctx, snapshots, source, func() error { return nil })
}

// WithInstalledSnapshots pins installed bodies until the metadata restore finishes.
// The callback must not acquire another evidence advisory lock.
func (s *Store) WithInstalledSnapshots(ctx context.Context, snapshots []db.TrafficEvidenceSnapshot, source string, restore func() error) error {
	return s.DB.WithEvidenceTx(ctx, func(*sql.Tx) error {
		for _, v := range snapshots {
			if v.ID != db.TrafficSnapshotID(v) {
				return errors.New("archived evidence snapshot metadata hash mismatch")
			}
			for _, body := range []struct {
				hash   string
				length int64
			}{{v.ReqHash, v.ReqLen}, {v.RespHash, v.RespLen}} {
				if err := func() error {
					path, err := hashPath(source, body.hash)
					if err != nil {
						return err
					}
					f, err := os.Open(path)
					if err != nil {
						return err
					}
					defer f.Close()
					_, err = s.writeBody(f, body.length, body.hash)
					return err
				}(); err != nil {
					return err
				}
			}
		}
		return restore()
	})
}

func (s *Store) Collect(ctx context.Context, now time.Time) error {
	return s.DB.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots s SET unreferenced_at=$1
WHERE unreferenced_at IS NULL AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM traffic_evidence_snapshots s WHERE unreferenced_at<$1
AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`, now.Add(-24*time.Hour)); err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT req_hash FROM traffic_evidence_snapshots UNION SELECT resp_hash FROM traffic_evidence_snapshots`)
		if err != nil {
			return err
		}
		refs := map[string]bool{}
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				rows.Close()
				return err
			}
			refs[hash] = true
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, root := range []string{filepath.Join(s.Dir, "blobs"), filepath.Join(s.Dir, ".staging")} {
			err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
				if os.IsNotExist(err) {
					return nil
				}
				if err != nil {
					return err
				}
				if entry.IsDir() {
					return nil
				}
				if refs[strings.TrimSuffix(entry.Name(), ".bin")] {
					return nil
				}
				info, err := entry.Info()
				if err != nil {
					return err
				}
				if now.Sub(info.ModTime()) < 24*time.Hour {
					return nil
				}
				return os.Remove(path)
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) RunGC(ctx context.Context) {
	timer := time.NewTicker(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			if err := s.Collect(ctx, now); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("[evidence] cleanup failed: %v", err)
			}
		}
	}
}
