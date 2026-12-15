package mobilereverse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	cacheVersion      = 1
	maxCacheManifest  = int64(32 << 20)
	maxCacheEntrySize = int64(2 << 30)
	maxCacheFiles     = 100000
)

type cacheFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type cacheEntry struct {
	Version      int         `json:"version"`
	ID           string      `json:"id"`
	SampleSHA256 string      `json:"sample_sha256"`
	SampleSize   int64       `json:"sample_size,omitempty"`
	Job          Job         `json:"job"`
	Files        []cacheFile `json:"files"`
	Bytes        int64       `json:"bytes"`
}

type cacheSummary struct {
	SampleSHA256 string   `json:"sample_sha256"`
	Profile      string   `json:"profile"`
	Classes      []string `json:"classes,omitempty"`
	Bytes        int64    `json:"bytes"`
}

func (q *Queue) CacheRoot() string   { return filepath.Join(q.root, "mobile", "reverse-cache", "v1") }
func (q *Queue) StagingRoot() string { return filepath.Join(q.root, "mobile", "reverse-staging") }

// restoreCache copies a verified cache entry into this task's job output. It
// never hardlinks or exposes cache files directly: every file is re-hashed into
// staging before the task projection. A corrupt entry is removed and treated as
// a miss; the caller re-runs the tool.
func (q *Queue) restoreCache(ctx context.Context, job *Job) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	q.cacheMu.Lock()
	defer q.cacheMu.Unlock()
	base := q.CacheRoot()
	dir := filepath.Join(base, job.ID)
	cacheID := job.ID
	if _, err := os.Lstat(dir); os.IsNotExist(err) && job.Class != "" {
		if found := findClassCache(base, job, cacheID); found != "" {
			cacheID = found
			dir = filepath.Join(base, cacheID)
		}
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return false, nil
	}
	defer r.Close()

	validCache := false
	defer func() {
		if !validCache && ctx.Err() == nil {
			_ = os.RemoveAll(dir)
		}
	}()
	f, err := r.Open("manifest.json")
	if err != nil {
		return false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCacheManifest+1))
	f.Close()
	var entry cacheEntry
	if err != nil || len(raw) > int(maxCacheManifest) || json.Unmarshal(raw, &entry) != nil ||
		entry.Version != cacheVersion || entry.ID != cacheID ||
		entry.SampleSHA256 != job.SampleSHA256 || entry.Job.Profile != job.Profile ||
		entry.SampleSize != 0 && entry.SampleSize != jobSampleSize(job) ||
		len(entry.Files) > maxCacheFiles || entry.Bytes > maxCacheEntrySize ||
		(entry.Job.Status != "completed" && entry.Job.Status != "partial") {
		return false, nil
	}
	if cacheID != job.ID {
		wanted := "output/" + filepath.ToSlash(classSourceRel(job.Class))
		found := false
		for _, file := range entry.Files {
			if file.Path == wanted {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	// Stage all verified files before exposing them in the task directory.
	staging, err := os.MkdirTemp(base, ".restore-")
	if err != nil {
		return false, nil
	}
	defer os.RemoveAll(staging)
	if err = os.Mkdir(filepath.Join(staging, "output"), 0700); err != nil {
		return false, nil
	}
	var total int64
	seen := map[string]bool{}
	for _, file := range entry.Files {
		if ctx.Err() != nil {
			return false, nil
		}
		if file.Path != "tool.log" && !strings.HasPrefix(file.Path, "output/") {
			return false, nil
		}
		if !fs.ValidPath(file.Path) || seen[file.Path] || file.Size < 0 || file.Size > maxCacheEntrySize || len(file.SHA256) != 64 {
			return false, nil
		}
		seen[file.Path] = true
		info, err := r.Lstat(file.Path)
		if err != nil || !info.Mode().IsRegular() || info.Size() != file.Size {
			return false, nil
		}
		in, err := r.Open(file.Path)
		if err != nil {
			return false, nil
		}
		dest := filepath.Join(staging, filepath.FromSlash(file.Path))
		if err = os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			in.Close()
			return false, nil
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			in.Close()
			return false, nil
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, file.Size+1))
		in.Close()
		closeErr := out.Close()
		if copyErr != nil || closeErr != nil || n != file.Size || hex.EncodeToString(h.Sum(nil)) != file.SHA256 {
			return false, nil
		}
		total += n
		if total > maxCacheEntrySize {
			return false, nil
		}
	}
	if total != entry.Bytes || !seen["tool.log"] {
		return false, nil
	}
	validCache = true
	if err = materializeOutput(job, staging); err != nil {
		return false, fmt.Errorf("cache projection failed; existing task files were not overwritten: %w", err)
	}
	q.mu.Lock()
	job.Status = entry.Job.Status
	job.Error = entry.Job.Error
	job.ExitCode = entry.Job.ExitCode
	job.ErrorKind = entry.Job.ErrorKind
	job.CacheHit = true
	job.CacheScope = "sample"
	job.Progress = entry.Job.Progress
	job.ProgressTotal = entry.Job.ProgressTotal
	deriveArtifactPaths(job)
	q.mu.Unlock()
	return true, nil
}

// findClassCache scans cache summaries for a batch or full pass that already
// produced the requested class. Batch entries list their classes; a full pass
// lists none and is accepted when its manifest contains the class source.
func findClassCache(base string, job *Job, exactID string) string {
	entries, err := os.ReadDir(base)
	if err != nil {
		return ""
	}
	type candidate struct {
		id string
		at time.Time
	}
	var candidates []candidate
	for _, entry := range entries {
		if !entry.IsDir() || len(entry.Name()) != 64 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(base, entry.Name(), "summary.json"))
		if err != nil || len(raw) > 32768 {
			continue
		}
		var summary cacheSummary
		if json.Unmarshal(raw, &summary) != nil || summary.SampleSHA256 != job.SampleSHA256 || summary.Profile != job.Profile {
			continue
		}
		if !slices.Contains(summary.Classes, job.Class) && len(summary.Classes) != 0 {
			continue
		}
		info, ierr := entry.Info()
		if ierr != nil {
			continue
		}
		candidates = append(candidates, candidate{entry.Name(), info.ModTime()})
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].at.After(candidates[j].at) })
	wanted := "output/" + filepath.ToSlash(classSourceRel(job.Class))
	for _, c := range candidates {
		if c.id == exactID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(base, c.id, "manifest.json"))
		if err != nil || len(raw) > int(maxCacheManifest) {
			continue
		}
		var entry cacheEntry
		if json.Unmarshal(raw, &entry) != nil {
			continue
		}
		for _, file := range entry.Files {
			if file.Path == wanted {
				return c.id
			}
		}
	}
	return ""
}

func jobSampleSize(job *Job) int64 { return job.sampleSize }

// readVerifiedCacheEntry loads and shape-validates one content-addressed cache
// entry manifest without taking cacheMu. Published entries are immutable
// (atomic rename); a concurrent eviction is just a miss. Callers must still
// hash any file they intend to trust against the entry's recorded size+SHA256.
func (q *Queue) readVerifiedCacheEntry(cacheID, sampleSHA, profile string, sampleSize int64) (*cacheEntry, bool) {
	if !validJobID(cacheID) || profile == "" {
		return nil, false
	}
	dir := filepath.Join(q.CacheRoot(), cacheID)
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, false
	}
	defer r.Close()
	f, err := r.Open("manifest.json")
	if err != nil {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCacheManifest+1))
	_ = f.Close()
	if err != nil || len(raw) > int(maxCacheManifest) {
		return nil, false
	}
	var entry cacheEntry
	if json.Unmarshal(raw, &entry) != nil {
		return nil, false
	}
	if entry.Version != cacheVersion || entry.ID != cacheID || entry.SampleSHA256 != sampleSHA || entry.Job.Profile != profile ||
		(entry.SampleSize != 0 && entry.SampleSize != sampleSize) || entry.Bytes < 0 || entry.Bytes > maxCacheEntrySize ||
		len(entry.Files) == 0 || len(entry.Files) > maxCacheFiles ||
		(entry.Job.Status != "completed" && entry.Job.Status != "partial") {
		return nil, false
	}
	seen := map[string]bool{}
	var total int64
	for _, file := range entry.Files {
		if file.Path != "tool.log" && !strings.HasPrefix(file.Path, "output/") {
			return nil, false
		}
		if !fs.ValidPath(file.Path) || seen[file.Path] || file.Size < 0 || file.Size > maxCacheEntrySize || len(file.SHA256) != 64 {
			return nil, false
		}
		if _, herr := hex.DecodeString(file.SHA256); herr != nil {
			return nil, false
		}
		seen[file.Path] = true
		total += file.Size
		if total > maxCacheEntrySize {
			return nil, false
		}
	}
	if total != entry.Bytes || !seen["tool.log"] {
		return nil, false
	}
	return &entry, true
}

// fileMatchesContent reports whether path is a regular file with exactly size
// bytes whose SHA-256 equals wantSHA.
func fileMatchesContent(path string, size int64, wantSHA string) bool {
	if len(wantSHA) != 64 {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return false
	}
	sha, n, err := hashFile(path)
	return err == nil && n == size && sha == wantSHA
}

func cachedFileWanted(entry *cacheEntry, wanted string) (cacheFile, bool) {
	for _, f := range entry.Files {
		if f.Path == wanted {
			return f, true
		}
	}
	return cacheFile{}, false
}

// verifyTaskJobAgainstCache proves a task job's persisted output is the exact
// content that produced its cache entry. Every file recorded in the verified
// cache manifest must exist under the job's output base with the same size and
// SHA-256, and the entry must describe the same sample/options/job identity.
// Task roots and manifests are agent-writable, so a task manifest alone is
// never a completed hit.
func (q *Queue) verifyTaskJobAgainstCache(taskRoot string, job *Job, sampleSHA string, sampleSize int64) bool {
	if job == nil || job.ID == "" || job.Profile == "" || (job.Status != "completed" && job.Status != "partial") {
		return false
	}
	if err := validateJobPaths(taskRoot, job); err != nil {
		return false
	}
	entry, ok := q.readVerifiedCacheEntry(job.ID, sampleSHA, job.Profile, sampleSize)
	if !ok {
		// A targeted class job restored from a full/batch cache entry lives
		// under its own job id while the cache entry is keyed by the source
		// pass. Verify its class source against that entry instead of demanding
		// an exact-id entry; a forged manifest still cannot match the cache.
		if job.Action == "decompile" && job.Class != "" && job.Tool == "jadx" {
			return q.verifyClassSourceAgainstCache(taskRoot, job, job.Class, sampleSHA, sampleSize)
		}
		return false
	}
	// A manifest cannot borrow an unrelated job's cache entry by claiming its
	// id: the entry must describe the same action, tool and options.
	if entry.Job.Action != job.Action || entry.Job.Tool != job.Tool || entry.Job.Mode != job.Mode ||
		entry.Job.Class != job.Class || entry.Job.Member != job.Member {
		return false
	}
	base := filepath.Dir(filepath.Clean(job.OutputDirectory))
	if base == "." || filepath.Clean(job.OutputDirectory) != filepath.Join(base, "output") ||
		filepath.Clean(job.LogFile) != filepath.Join(base, "tool.log") {
		return false
	}
	for _, f := range entry.Files {
		if !fileMatchesContent(filepath.Join(base, filepath.FromSlash(f.Path)), f.Size, f.SHA256) {
			return false
		}
	}
	return true
}

// verifyClassSourceAgainstCache proves a class source file quoted from a full/
// batch/targeted job is present in a verified content-addressed cache entry and
// that both the cache blob and the task copy hash to the recorded SHA-256. An
// agent-edited task source therefore can never be reused as a cache hit.
func (q *Queue) verifyClassSourceAgainstCache(taskRoot string, job *Job, class, sampleSHA string, sampleSize int64) bool {
	if job == nil || job.Tool != "jadx" || (job.Status != "completed" && job.Status != "partial") {
		return false
	}
	if err := validateJobPaths(taskRoot, job); err != nil {
		return false
	}
	wanted := "output/" + filepath.ToSlash(classSourceRel(class))
	taskPath := classSourcePath(job.OutputDirectory, class)
	base := q.CacheRoot()
	type candidate struct {
		id string
		at time.Time
	}
	var candidates []candidate
	// Exact entry first (the common case: the pass published under its own id).
	if entry, ok := q.readVerifiedCacheEntry(job.ID, sampleSHA, job.Profile, sampleSize); ok && entry.Job.Tool == "jadx" {
		if want, found := cachedFileWanted(entry, wanted); found {
			cachePath := filepath.Join(base, job.ID, filepath.FromSlash(wanted))
			if fileMatchesContent(cachePath, want.Size, want.SHA256) && fileMatchesContent(taskPath, want.Size, want.SHA256) {
				return true
			}
			return false
		}
	}
	// Cross-task candidate: scan summaries newest-first for the same sample,
	// profile and class claim, then require a verified manifest + file hash.
	entries, err := os.ReadDir(base)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() || len(e.Name()) != 64 || !validJobID(e.Name()) || e.Name() == job.ID {
			continue
		}
		raw, rerr := os.ReadFile(filepath.Join(base, e.Name(), "summary.json"))
		if rerr != nil || len(raw) > 32768 {
			continue
		}
		var sum cacheSummary
		if json.Unmarshal(raw, &sum) != nil || sum.SampleSHA256 != sampleSHA || sum.Profile != job.Profile {
			continue
		}
		if len(sum.Classes) != 0 && !slices.Contains(sum.Classes, class) {
			continue
		}
		if info, ierr := e.Info(); ierr == nil {
			candidates = append(candidates, candidate{e.Name(), info.ModTime()})
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].at.After(candidates[j].at) })
	for _, c := range candidates {
		entry, ok := q.readVerifiedCacheEntry(c.id, sampleSHA, job.Profile, sampleSize)
		if !ok || entry.Job.Tool != "jadx" {
			continue
		}
		if want, found := cachedFileWanted(entry, wanted); found {
			cachePath := filepath.Join(base, c.id, filepath.FromSlash(wanted))
			if fileMatchesContent(cachePath, want.Size, want.SHA256) && fileMatchesContent(taskPath, want.Size, want.SHA256) {
				return true
			}
		}
	}
	return false
}

func (q *Queue) publishCache(ctx context.Context, staging string, job Job) {
	if ctx.Err() != nil || (job.Status != "completed" && job.Status != "partial") {
		return
	}
	entry := cacheEntry{Version: cacheVersion, ID: job.ID, SampleSHA256: job.SampleSHA256, SampleSize: job.sampleSize, Job: job, Files: []cacheFile{}}
	err := filepath.WalkDir(staging, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			return nil
		}
		info, e := d.Info()
		if e != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("invalid cache artifact")
		}
		rel, e := filepath.Rel(staging, path)
		if e != nil {
			return e
		}
		rel = filepath.ToSlash(rel)
		if rel != "tool.log" && !strings.HasPrefix(rel, "output/") {
			return nil // input snapshot, not a cached artifact
		}
		entry.Bytes += info.Size()
		if entry.Bytes > maxCacheEntrySize || len(entry.Files) >= maxCacheFiles {
			return fmt.Errorf("cache budget exceeded")
		}
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		h := sha256.New()
		_, e = io.Copy(h, f)
		f.Close()
		if e != nil {
			return e
		}
		entry.Files = append(entry.Files, cacheFile{Path: rel, Size: info.Size(), SHA256: hex.EncodeToString(h.Sum(nil))})
		return nil
	})
	if err != nil || len(entry.Files) == 0 {
		return
	}
	raw, err := json.Marshal(entry)
	if err != nil || len(raw) > int(maxCacheManifest) {
		return
	}
	classes := slices.Clone(job.Classes)
	if job.Class != "" {
		classes = append(classes, job.Class)
	}
	summaryRaw, _ := json.Marshal(cacheSummary{SampleSHA256: job.SampleSHA256, Profile: job.Profile, Classes: classes, Bytes: entry.Bytes})

	q.cacheMu.Lock()
	defer q.cacheMu.Unlock()
	base := q.CacheRoot()
	if err = os.MkdirAll(base, 0700); err != nil {
		return
	}
	if err = os.WriteFile(filepath.Join(staging, "manifest.json"), raw, 0600); err != nil {
		return
	}
	if err = os.WriteFile(filepath.Join(staging, "summary.json"), summaryRaw, 0600); err != nil {
		return
	}
	dest := filepath.Join(base, job.ID)
	if _, err = os.Lstat(dest); err == nil {
		return
	}
	if err = os.Rename(staging, dest); err != nil {
		return
	}
	q.evictCacheLocked(base, dest)
	q.cleanScratchLocked(base)
}

func (q *Queue) evictCacheLocked(base, keep string) {
	entries, _ := os.ReadDir(base)
	type item struct {
		path  string
		at    int64
		bytes int64
	}
	items := []item{}
	var total int64
	for _, d := range entries {
		if len(d.Name()) != 64 || !d.IsDir() {
			continue
		}
		info, e := d.Info()
		if e != nil {
			continue
		}
		var meta cacheSummary
		f, e := os.Open(filepath.Join(base, d.Name(), "summary.json"))
		if e != nil {
			continue
		}
		e = json.NewDecoder(io.LimitReader(f, 32768)).Decode(&meta)
		f.Close()
		if e != nil {
			continue
		}
		total += meta.Bytes
		items = append(items, item{filepath.Join(base, d.Name()), info.ModTime().UnixNano(), meta.Bytes})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].at < items[j].at })
	for len(items) > q.cfg.CacheMaxEntries || total > q.cfg.CacheMaxBytes {
		if len(items) == 0 {
			break
		}
		old := items[0]
		items = items[1:]
		if old.path == keep {
			continue
		}
		if os.RemoveAll(old.path) == nil {
			total -= old.bytes
		}
	}
}

// cleanScratchLocked removes abandoned restore/job scratch older than a day.
// Normal jobs finish inside their 10-minute deadline.
func (q *Queue) cleanScratchLocked(base string) {
	for _, scratch := range []string{base, q.StagingRoot()} {
		entries, _ := os.ReadDir(scratch)
		for _, d := range entries {
			if !d.IsDir() || !(strings.HasPrefix(d.Name(), ".restore-") || strings.HasPrefix(d.Name(), "job-")) {
				continue
			}
			if info, e := d.Info(); e == nil && q.cfg.Now().Sub(info.ModTime()) > 24*time.Hour {
				_ = os.RemoveAll(filepath.Join(scratch, d.Name()))
			}
		}
	}
}

// materializeOutput projects staging/output and staging/tool.log into the
// job's fresh task directory. Existing files are never overwritten.
func materializeOutput(job *Job, staging string) error {
	if err := os.MkdirAll(filepath.Dir(job.OutputDirectory), 0700); err != nil {
		return err
	}
	if err := copyTree(filepath.Join(staging, "output"), job.OutputDirectory); err != nil {
		return err
	}
	in, err := os.Open(filepath.Join(staging, "tool.log"))
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(job.LogFile), 0700); err != nil {
		return err
	}
	out, err := os.OpenFile(job.LogFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	closeErr := out.Close()
	if err == nil {
		err = closeErr
	}
	return err
}

// copyTree copies regular files and directories from source to a fresh dest.
// Symlinks, devices and other special files are rejected, matching Biaz's
// artifact projection rule.
func copyTree(source, dest string) error {
	return filepath.WalkDir(source, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dest, rel)
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("reverse artifact contains a symlink")
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("reverse artifact is not a regular file")
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		closeErr := out.Close()
		if err == nil {
			err = closeErr
		}
		return err
	})
}

// deriveArtifactPaths sets the response path fields for files that actually
// exist after materialization. On a cache hit the original task paths in the
// entry are replaced with this task's paths.
func deriveArtifactPaths(job *Job) {
	out := job.OutputDirectory
	regular := func(path string) bool {
		info, err := os.Lstat(path)
		return err == nil && info.Mode().IsRegular() && info.Size() > 0
	}
	switch job.Action {
	case "decompile":
		if info, err := os.Lstat(filepath.Join(out, "sources")); err == nil && info.IsDir() {
			job.SourcesDirectory = filepath.Join(out, "sources")
		}
		if job.Class != "" {
			path := classSourcePath(out, job.Class)
			if regular(path) {
				job.SourceFile = path
			}
			job.RequestedClass = job.Class
		}
	case "index":
		path := filepath.Join(out, "classes.tsv")
		if regular(path) {
			job.ClassesTSV = path
		}
	case "manifest":
		path := filepath.Join(out, "manifest.xmltree.txt")
		if regular(path) {
			job.ResultFile = path
		}
	case "signatures":
		path := filepath.Join(out, "certs.txt")
		if regular(path) {
			job.ResultFile = path
		}
	case "native_strings":
		path := filepath.Join(out, "strings.txt")
		if regular(path) {
			job.ResultFile = path
		}
	}
}
