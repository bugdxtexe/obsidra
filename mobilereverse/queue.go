package mobilereverse

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"obsidra/pathguard"
)

var (
	ErrQueueClosed = errors.New("reverse queue is closed")
	ErrQueueFull   = errors.New("reverse queue is full; reuse an existing job")
)

// Queue owns all reverse jobs for one Obsidra data directory. Jobs are keyed
// by task output root + content-addressed job ID; producers are keyed by job ID
// alone so two tasks asking for the same sample/options run one JVM, not two.
type Queue struct {
	cfg  Config
	root string

	mu           sync.Mutex
	cacheMu      sync.Mutex
	jobs         map[string]*Job
	waiters      []*Job
	running      int
	runningLight int
	memoryMiB    int
	producers    map[string]chan struct{}
	closed       bool

	baseCtx context.Context
	cancel  context.CancelFunc
}

// NewQueue creates a queue rooted at cfg.Root. It does not run jobs until
// Start is called.
func NewQueue(cfg Config) (*Queue, error) {
	cfg.ApplyDefaults()
	if cfg.Root == "" {
		return nil, errors.New("mobilereverse: Root is required")
	}
	ctx, cancel := context.WithCancel(context.Background())
	q := &Queue{
		cfg:       cfg,
		root:      cfg.Root,
		jobs:      map[string]*Job{},
		producers: map[string]chan struct{}{},
		baseCtx:   ctx,
		cancel:    cancel,
	}
	return q, nil
}

func (q *Queue) Root() string { return q.root }

func (q *Queue) nowStr() string { return q.cfg.Now().UTC().Format(time.RFC3339Nano) }

// Start validates a request, creates (or finds) its job record, and launches
// the worker detached from the caller's context. Per-job wall-clock deadlines
// come from the queue configuration; the caller context is only checked before
// admission.
func (q *Queue) Start(ctx context.Context, in StartRequest) (Job, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return Job{}, err
		}
	}
	req, err := Normalize(in.Request)
	if err != nil {
		return Job{}, err
	}
	taskRoot, err := q.confineTaskRoot(in.TaskRoot)
	if err != nil {
		return Job{}, err
	}
	filePath, err := q.confineInput(req.Path)
	if err != nil {
		return Job{}, err
	}
	req.Path = filePath
	sampleSHA, sampleSize, err := q.sampleIdentity(filePath)
	if err != nil {
		return Job{}, err
	}
	info, err := q.resolveTool(req)
	if err != nil {
		return Job{}, err
	}
	tool, lane, memoryMiB, _, _ := resourceFor(req.Action)
	id := jobID(sampleSHA, info, req)
	retry := req.Retry

	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return Job{}, ErrQueueClosed
	}
	key := taskRoot + ":" + id
	jobDir := filepath.Join(taskRoot, id)
	attemptDir := ""
	// A live record may be returned without a new goroutine, but a completed or
	// partial hit must still be backed by the verified cache: the task output
	// tree is agent-writable, so the in-memory status alone is not proof the
	// files still match what the tool produced.
	if existing := q.jobs[key]; existing != nil &&
		(!retry || existing.Status == "queued" || existing.Status == "running" || existing.Status == "completed") {
		switch existing.Status {
		case "queued", "running":
			cached := *existing
			cached.CacheHit = true
			cached.CacheScope = "task"
			return cached, nil
		case "completed", "partial":
			if existing.ID == id && q.verifyTaskJobAgainstCache(taskRoot, existing, sampleSHA, sampleSize) {
				cached := *existing
				cached.CacheHit = true
				cached.CacheScope = "task"
				return cached, nil
			}
			// Outputs no longer match the verified cache (tampered or stale):
			// never serve them. Re-run into a fresh attempt directory so prior
			// artifacts stay intact as evidence.
			attemptDir = filepath.Join(jobDir, "attempt-"+newNonce())
		}
	}
	if req.Action == "decompile" && req.Class != "" && !retry && attemptDir == "" {
		if reused, ok := q.reusableClassLocked(taskRoot, fullJobID(sampleSHA, info), sampleSHA, info.profile, sampleSize, req.Class); ok {
			return reused, nil
		}
	}
	pending := 0
	for _, job := range q.jobs {
		if job.Status == "queued" || job.Status == "running" {
			pending++
		}
	}
	if pending >= q.cfg.PendingLimit {
		return Job{}, fmt.Errorf("%w (pending=%d, limit=%d)", ErrQueueFull, pending, q.cfg.PendingLimit)
	}
	if len(q.jobs) >= q.cfg.JobsLimit {
		for k, job := range q.jobs {
			if terminal(job.Status) {
				delete(q.jobs, k)
			}
		}
	}

	outputDir := filepath.Join(jobDir, "output")
	logFile := filepath.Join(jobDir, "tool.log")
	if attemptDir != "" {
		outputDir = filepath.Join(attemptDir, "output")
		logFile = filepath.Join(attemptDir, "tool.log")
	} else if retry {
		attemptDir = filepath.Join(jobDir, "attempt-"+newNonce())
		outputDir = filepath.Join(attemptDir, "output")
		logFile = filepath.Join(attemptDir, "tool.log")
	} else if prev, perr := readManifest(taskRoot, id); perr == nil {
		if validateJobPaths(taskRoot, &prev) == nil {
			// A persisted completed/partial record is only a hit when its files
			// still match a verified content-addressed cache entry. Task
			// manifests/outputs are agent-writable, so an unverified claim is
			// re-run instead of served. A stale queued/running record is still
			// reported as interrupted with its partial artifacts intact.
			switch {
			case prev.Status == "completed" || prev.Status == "partial":
				prev.SampleSHA256, prev.Class, prev.Classes = sampleSHA, req.Class, req.Classes
				prev.Tool, prev.Member, prev.Action, prev.Mode = tool, req.Member, req.Action, req.Mode
				prev.Profile, prev.Retry, prev.TaskID = info.profile, retry, req.TaskID
				prev.taskRoot, prev.sampleSize = taskRoot, sampleSize
				if q.verifyTaskJobAgainstCache(taskRoot, &prev, sampleSHA, sampleSize) {
					prev.CacheHit, prev.CacheScope = true, "task"
					deriveArtifactPaths(&prev)
					q.jobs[key] = &prev
					return prev, nil
				}
				attemptDir = filepath.Join(jobDir, "attempt-"+newNonce())
				outputDir = filepath.Join(attemptDir, "output")
				logFile = filepath.Join(attemptDir, "tool.log")
			case prev.Status == "queued" || prev.Status == "running":
				prev.Status = "interrupted"
				prev.Error = "previous reverse job was interrupted; partial artifacts are retained; request missing classes instead of rerunning a full pass"
				prev.UpdatedAt = q.nowStr()
				prev.EndedAt = prev.UpdatedAt
				prev.SampleSHA256, prev.Class, prev.Classes = sampleSHA, req.Class, req.Classes
				prev.Tool, prev.Member, prev.Action, prev.Mode = tool, req.Member, req.Action, req.Mode
				prev.Profile, prev.Retry, prev.TaskID = info.profile, retry, req.TaskID
				prev.taskRoot, prev.sampleSize = taskRoot, sampleSize
				prev.CacheHit, prev.CacheScope = true, "task"
				deriveArtifactPaths(&prev)
				q.jobs[key] = &prev
				if werr := q.writeManifest(taskRoot, &prev); werr != nil {
					return Job{}, fmt.Errorf("write recovered job manifest: %w", werr)
				}
				return prev, nil
			default:
				// A failed/cancelled previous attempt is retried into a fresh
				// attempt directory so earlier evidence is never overwritten.
				attemptDir = filepath.Join(jobDir, "attempt-"+newNonce())
				outputDir = filepath.Join(attemptDir, "output")
				logFile = filepath.Join(attemptDir, "tool.log")
			}
		}
	}
	now := q.nowStr()
	job := &Job{
		Action: req.Action, Tool: tool, Member: req.Member, ID: id, TaskID: req.TaskID,
		SampleSHA256: sampleSHA, sampleSize: sampleSize, Class: req.Class, Classes: slices.Clone(req.Classes),
		Mode: req.Mode, Retry: retry, Profile: info.profile, Lane: lane, MemoryMiB: memoryMiB,
		Status: "queued", CreatedAt: now, UpdatedAt: now,
		OutputDirectory: outputDir, LogFile: logFile, taskRoot: taskRoot,
		done: make(chan struct{}), progressLog: logFile,
	}
	if req.Action == "index" {
		job.Recommendation = "class->DEX index is output/classes.tsv; pick class names from it and request targeted decompile; do not run a full pass unless global source is required."
	}
	if err := q.writeManifest(taskRoot, job); err != nil {
		return Job{}, err
	}
	// Per-job wall-clock timeout starts when the job is admitted to its lane
	// (see run), not while it waits in the queue; the parent job context is only
	// cancelled by Queue.Close, never by the tool call that started the job.
	jobCtx, cancel := context.WithCancel(q.baseCtx)
	job.cancel = cancel
	q.jobs[key] = job
	q.waiters = append(q.waiters, job)
	go q.run(jobCtx, job, filePath, sampleSHA, sampleSize, info)
	copied := *job
	return copied, nil
}

// Status returns one job, preferring the live in-memory record and falling
// back to the persisted manifest (marking a dead queued/running job
// interrupted). taskRoot is the same TaskRoot used for Start.
func (q *Queue) Status(taskRoot, id string) (Job, error) {
	taskRoot, err := q.confineTaskRoot(taskRoot)
	if err != nil {
		return Job{}, err
	}
	if !validJobID(id) {
		return Job{}, errors.New("invalid job id")
	}
	q.mu.Lock()
	if job := q.jobs[taskRoot+":"+id]; job != nil {
		value := *job
		q.mu.Unlock()
		q.refreshJob(&value)
		return value, nil
	}
	q.mu.Unlock()
	job, err := readManifest(taskRoot, id)
	if err != nil {
		return Job{}, err
	}
	if err := validateJobPaths(taskRoot, &job); err != nil {
		return Job{}, err
	}
	if job.Status == "queued" || job.Status == "running" {
		job.Status = "interrupted"
	}
	job.taskRoot = taskRoot
	q.refreshJob(&job)
	return job, nil
}

// List returns the most recently updated jobs for a task root (newest first).
func (q *Queue) List(taskRoot string, limit int) ([]Job, error) {
	taskRoot, err := q.confineTaskRoot(taskRoot)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	entries, err := os.ReadDir(taskRoot)
	if os.IsNotExist(err) {
		return []Job{}, nil
	}
	if err != nil {
		return nil, err
	}
	jobs := make([]Job, 0, len(entries))
	for _, entry := range entries {
		if len(jobs) >= 256 {
			break
		}
		if !entry.IsDir() || !validJobID(entry.Name()) {
			continue
		}
		job, err := readManifest(taskRoot, entry.Name())
		if err != nil || validateJobPaths(taskRoot, &job) != nil {
			continue
		}
		if job.Status == "queued" || job.Status == "running" {
			job.Status = "interrupted"
		}
		job.taskRoot = taskRoot
		q.refreshJob(&job)
		jobs = append(jobs, job)
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].UpdatedAt > jobs[j].UpdatedAt })
	if len(jobs) > limit {
		jobs = jobs[:limit]
	}
	return jobs, nil
}

// Wait blocks until the job finishes or ctx ends, then returns the final
// record. A cache/task hit has no done channel and is returned from Status.
func (q *Queue) Wait(ctx context.Context, job Job) (Job, error) {
	if job.done != nil {
		select {
		case <-job.done:
		case <-ctx.Done():
			return Job{}, ctx.Err()
		}
	}
	return q.Status(job.taskRoot, job.ID)
}

// Close cancels all in-flight jobs and waits for their workers to stop.
func (q *Queue) Close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	q.cancel()
	done := []chan struct{}{}
	for _, job := range q.jobs {
		if job.done != nil {
			done = append(done, job.done)
		}
	}
	q.mu.Unlock()
	for _, ch := range done {
		<-ch
	}
}

// removeWaiterLocked removes job from the lane queue. Caller holds q.mu.
func (q *Queue) removeWaiterLocked(job *Job) {
	for i, j := range q.waiters {
		if j == job {
			q.waiters = append(q.waiters[:i], q.waiters[i+1:]...)
			return
		}
	}
}

func (q *Queue) refreshJob(job *Job) {
	now := q.cfg.Now()
	end := now
	if job.EndedAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, job.EndedAt); err == nil {
			end = t
		}
	}
	if created, err := time.Parse(time.RFC3339Nano, job.CreatedAt); err == nil {
		job.WaitMS = max(int64(0), end.Sub(created).Milliseconds())
		if started, err := time.Parse(time.RFC3339Nano, job.StartedAt); err == nil {
			job.WaitMS = max(int64(0), started.Sub(created).Milliseconds())
			job.ElapsedMS = max(int64(0), end.Sub(started).Milliseconds())
		}
	}
	tail := ""
	if path := job.progressLog; path != "" {
		tail = logTail(path, 64<<10)
	} else if job.LogFile != "" {
		tail = logTail(job.LogFile, 64<<10)
	}
	if job.ErrorKind == "" && (job.Status == "partial" || job.Status == "failed") && hasOOM(tail) {
		job.ErrorKind = "oom"
		job.Error = "Java heap exhausted; partial sources are retained; request missing classes instead of rerunning a full pass"
	}
	if matches := reverseProgress.FindAllStringSubmatch(tail, -1); len(matches) > 0 {
		m := matches[len(matches)-1]
		a, b := m[1], m[2]
		if a == "" {
			a, b = m[3], m[4]
		}
		job.Progress, _ = parseInt(a)
		job.ProgressTotal, _ = parseInt(b)
	}
}

func parseInt(s string) (int, error) {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, errors.New("not a number")
		}
		n = n*10 + int(r-'0')
	}
	return n, nil
}

// reusableClassLocked looks for a completed/partial JADX pass that already
// produced the requested class, first by the exact full-pass ID, then by
// scanning this task's manifests (<=256). Caller holds q.mu.
func (q *Queue) reusableClassLocked(taskRoot, fullID, sampleSHA, profile string, sampleSize int64, class string) (Job, bool) {
	if live := q.jobs[taskRoot+":"+fullID]; live != nil {
		if reused, ok := q.reusableClassJob(taskRoot, live.ID, class, sampleSHA, sampleSize, live); ok {
			return reused, true
		}
	}
	if job, err := readManifest(taskRoot, fullID); err == nil {
		if reused, ok := q.reusableClassJob(taskRoot, fullID, class, sampleSHA, sampleSize, &job); ok {
			return reused, true
		}
	}
	entries, err := os.ReadDir(taskRoot)
	if err != nil || len(entries) > 256 {
		return Job{}, false
	}
	for _, entry := range entries {
		if !entry.IsDir() || !validJobID(entry.Name()) || entry.Name() == fullID {
			continue
		}
		job, err := readManifest(taskRoot, entry.Name())
		if err != nil || job.SampleSHA256 != sampleSHA || job.Profile != profile || job.Tool != "jadx" ||
			(job.Status != "completed" && job.Status != "partial") {
			continue
		}
		if job.Class != "" && job.Class != class {
			continue
		}
		if job.Class == "" && !slices.Contains(job.Classes, class) && !(job.Mode == "full" || len(job.Classes) == 0) {
			continue
		}
		if reused, ok := q.reusableClassJob(taskRoot, job.ID, class, sampleSHA, sampleSize, &job); ok {
			return reused, true
		}
	}
	return Job{}, false
}

// reusableClassJob returns a copy of a full/batch job when the requested class
// source is present and non-empty. It never claims a class is covered when the
// source is missing or empty.
func (q *Queue) reusableClassJob(taskRoot, id, class, sampleSHA string, sampleSize int64, job *Job) (Job, bool) {
	if job == nil || job.ID != id || job.Tool != "jadx" || (job.Status != "completed" && job.Status != "partial") {
		return Job{}, false
	}
	if job.Class != "" && job.Class != class {
		return Job{}, false
	}
	if err := validateJobPaths(taskRoot, job); err != nil {
		return Job{}, false
	}
	path := classSourcePath(job.OutputDirectory, class)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return Job{}, false
	}
	// A full/batch manifest claim is only reusable when the source matches the
	// verified content-addressed cache (both the task copy and the cache blob).
	if !q.verifyClassSourceAgainstCache(taskRoot, job, class, sampleSHA, sampleSize) {
		return Job{}, false
	}
	reused := *job
	reused.taskRoot = taskRoot
	reused.CacheHit = true
	reused.CacheScope = "task"
	reused.SourceFile = path
	reused.RequestedClass = class
	reused.Action = "decompile"
	deriveArtifactPaths(&reused)
	return reused, true
}

func (q *Queue) jobTimeout(job *Job) time.Duration {
	if job.Lane == "light" {
		return q.cfg.LightTimeout
	}
	return q.cfg.HeavyTimeout
}

func newNonce() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func validJobID(id string) bool {
	if len(id) != 64 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// confineTaskRoot accepts only an absolute directory strictly under the data
// root, rejecting lexical escapes and symlinked components outside the root.
func (q *Queue) confineTaskRoot(taskRoot string) (string, error) {
	abs := absPath(taskRoot)
	if abs == "" {
		return "", errors.New("task output root is required")
	}
	rel, err := filepath.Rel(q.root, abs)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("task output root must stay inside Obsidra's data directory")
	}
	if !pathguard.WithinRoot(q.root, abs) {
		return "", fmt.Errorf("task output root must stay inside Obsidra's data directory")
	}
	if !withinRealRoot(q.root, abs) {
		return "", fmt.Errorf("task output root escapes Obsidra's data directory via symlink")
	}
	return abs, nil
}

func (q *Queue) confineInput(path string) (string, error) {
	abs := absPath(path)
	if abs == "" {
		return "", errors.New("APK path is required")
	}
	if !pathguard.WithinRoot(q.root, abs) {
		return "", fmt.Errorf("APK path must stay inside Obsidra's data directory")
	}
	if !withinRealRoot(q.root, abs) {
		return "", fmt.Errorf("APK path escapes Obsidra's data directory via symlink")
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("APK not found: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("APK path must be a regular file (symlinks are rejected)")
	}
	if info.Size() == 0 {
		return "", fmt.Errorf("APK file is empty")
	}
	if info.Size() > maxInputBytes {
		return "", fmt.Errorf("APK file exceeds %d MiB input cap", maxInputBytes>>20)
	}
	if !strings.EqualFold(filepath.Ext(abs), ".apk") {
		return "", fmt.Errorf("only .apk artifacts are supported by this lite port (got %q); extract base.apk from .xapk/.apks first", filepath.Ext(abs))
	}
	return abs, nil
}

// withinRealRoot resolves the deepest existing ancestor of target and requires
// its real path (and the remaining not-yet-existing suffix) to stay under real
// root. It catches symlinked parents while allowing targets that do not exist.
func withinRealRoot(root, target string) bool {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	realRoot = filepath.Clean(realRoot)
	p := filepath.Clean(target)
	var suffix []string
	for {
		if _, err := os.Lstat(p); err == nil {
			break
		}
		parent := filepath.Dir(p)
		if parent == p {
			return false
		}
		suffix = append([]string{filepath.Base(p)}, suffix...)
		p = parent
	}
	realAnc, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	realTarget := filepath.Join(append([]string{realAnc}, suffix...)...)
	return pathguard.WithinRoot(realRoot, realTarget)
}

// sampleIdentity hashes the APK's current bytes on every Start, before any
// cache/task hit is returned. Task directories are agent-writable, so a
// remembered path+size+mtime hash is not proof of identity: a same-size file
// with a preserved mtime must still be distinguished.
func (q *Queue) sampleIdentity(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() {
		return "", 0, errors.New("APK path is not a regular file")
	}
	sha, size, err := hashFile(path)
	if err != nil {
		return "", 0, err
	}
	return sha, size, nil
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxInputBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxInputBytes {
		return "", 0, fmt.Errorf("input exceeds %d MiB cap", maxInputBytes>>20)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func verifySource(path, wantSHA string, wantSize int64) error {
	sha, size, err := hashFile(path)
	if err != nil {
		return err
	}
	if size != wantSize || sha != wantSHA {
		return fmt.Errorf("sample size or SHA-256 changed while the job was queued")
	}
	return nil
}

// copyVerified snapshots the APK into staging while re-hashing it, so a
// concurrent writer cannot swap the bytes under a running tool.
func copyVerified(src, dst, wantSHA string, wantSize int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, wantSize+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n != wantSize || hex.EncodeToString(h.Sum(nil)) != wantSHA {
		return fmt.Errorf("sample size or SHA-256 changed before execution")
	}
	return nil
}

// manifestPath returns <taskRoot>/<id>/job.json after validating the ID shape.
func manifestPath(taskRoot, id string) string {
	return filepath.Join(taskRoot, id, "job.json")
}

func readManifest(taskRoot, id string) (Job, error) {
	if !validJobID(id) {
		return Job{}, errors.New("invalid job id")
	}
	r, err := os.OpenRoot(taskRoot)
	if err != nil {
		return Job{}, err
	}
	defer r.Close()
	info, err := r.Lstat(id)
	if err != nil {
		return Job{}, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return Job{}, errors.New("job directory is invalid")
	}
	f, err := r.Open(id + "/job.json")
	if err != nil {
		return Job{}, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	f.Close()
	if err != nil {
		return Job{}, err
	}
	if len(raw) > maxManifestBytes {
		return Job{}, errors.New("job manifest is too large")
	}
	var job Job
	if err := json.Unmarshal(raw, &job); err != nil {
		return Job{}, err
	}
	if job.ID != id {
		return Job{}, errors.New("job id mismatch")
	}
	return job, nil
}

func (q *Queue) writeManifest(taskRoot string, job *Job) error {
	if !validJobID(job.ID) {
		return errors.New("invalid job id")
	}
	dir := filepath.Join(taskRoot, job.ID)
	if info, err := os.Lstat(dir); err == nil {
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("job directory is invalid")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if !withinRealRoot(q.root, dir) {
		return errors.New("job directory escapes Obsidra's data directory")
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return err
	}
	if len(raw) > maxManifestBytes {
		return errors.New("job manifest exceeds size cap")
	}
	// O_EXCL temp file in the job dir, never a predictable name: a planted
	// symlink at job.json.tmp must not redirect this write, and a fresh name
	// cannot be pre-created. The job dir itself was symlink-checked above.
	tmpFile, err := os.CreateTemp(dir, ".job.json-*")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	if _, err = tmpFile.Write(raw); err != nil {
		tmpFile.Close()
		os.Remove(tmp)
		return err
	}
	if err = tmpFile.Chmod(0600); err != nil {
		tmpFile.Close()
		os.Remove(tmp)
		return err
	}
	if err = tmpFile.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, filepath.Join(dir, "job.json")); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// validateJobPaths checks every state file path recorded in a manifest stays
// inside <taskRoot>/<id>/; a tampered manifest cannot point status/readers at
// other files.
func validateJobPaths(taskRoot string, job *Job) error {
	dir := filepath.Join(taskRoot, job.ID)
	for _, path := range []string{job.OutputDirectory, job.LogFile, job.SourceFile, job.ClassesTSV, job.ResultFile, job.SourcesDirectory} {
		if path == "" {
			continue
		}
		if filepath.IsAbs(path) != true {
			return errors.New("job artifact path must be absolute")
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return errors.New("job artifact path is outside the job directory")
		}
	}
	return nil
}

var _ = pathguard.WithinRoot
