package mobilereverse

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var reverseProgress = regexp.MustCompile(`(?:progress: ([0-9]+) of ([0-9]+)|OBSIDRA_PROGRESS ([0-9]+) ([0-9]+))`)

const maxMemberBytes = int64(256 << 20)

func logTail(path string, limit int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	n := min(info.Size(), int64(limit))
	b := make([]byte, n)
	if _, err := f.ReadAt(b, info.Size()-n); err != nil && !errors.Is(err, io.EOF) {
		return ""
	}
	return string(b)
}

func hasOOM(tail string) bool {
	return strings.Contains(tail, "OutOfMemoryError") || strings.Contains(tail, "Java heap space")
}

func truncateText(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "…"
}

func intPtr(v int) *int { return &v }

// run owns one job generation from admission to cache publication. It starts on
// the queue's detached base context (with a per-job timeout), so returning the
// tool call or hitting the agent-run deadline does not kill the tool process.
func (q *Queue) run(ctx context.Context, job *Job, sourcePath, sampleSHA string, sampleSize int64, info toolInfo) {
	defer close(job.done)
	if job.cancel != nil {
		defer job.cancel()
	}
	defer func() {
		q.mu.Lock()
		q.removeWaiterLocked(job)
		q.mu.Unlock()
	}()

	finish := func(status string, runErr error, exit *int) {
		q.mu.Lock()
		defer q.mu.Unlock()
		job.Status = status
		job.UpdatedAt = q.nowStr()
		if terminal(status) {
			job.EndedAt = job.UpdatedAt
		}
		if runErr != nil {
			job.Error = truncateText(runErr.Error(), 500)
		}
		if exit != nil {
			job.ExitCode = exit
		}
		q.refreshJob(job)
		if err := q.writeManifest(job.taskRoot, job); err != nil && status != "failed" {
			job.Error = "job state write failed; existing artifacts were preserved"
		}
	}

	// One producer per job ID. Two tasks that request the same sample/options
	// concurrently share a single tool process; the second consumer waits and
	// then restores from the sample cache after the producer finishes.
	var producerDone chan struct{}
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			finish("cancelled", context.Canceled, nil)
			return
		}
		if wait := q.producers[job.ID]; wait != nil {
			q.mu.Unlock()
			select {
			case <-ctx.Done():
				finish("cancelled", ctx.Err(), nil)
				return
			case <-wait:
			}
			continue
		}
		first := job
		for _, candidate := range q.waiters {
			if candidate.ID == job.ID {
				first = candidate
				break
			}
		}
		if first != job {
			q.mu.Unlock()
			select {
			case <-ctx.Done():
				finish("cancelled", ctx.Err(), nil)
				return
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		producerDone = make(chan struct{})
		q.producers[job.ID] = producerDone
		q.mu.Unlock()
		break
	}
	defer func() {
		q.mu.Lock()
		delete(q.producers, job.ID)
		close(producerDone)
		q.mu.Unlock()
	}()

	if err := verifySource(sourcePath, sampleSHA, sampleSize); err != nil {
		finish("failed", err, nil)
		return
	}
	if !job.Retry {
		hit, err := q.restoreCache(ctx, job)
		if err != nil {
			finish("failed", err, nil)
			return
		}
		if hit {
			finish(job.Status, nil, job.ExitCode)
			return
		}
	}
	if err := q.acquire(ctx, job); err != nil {
		finish("cancelled", err, nil)
		return
	}
	defer q.release(job)
	if err := ctx.Err(); err != nil {
		finish("cancelled", err, nil)
		return
	}
	workCtx, cancelWork := context.WithTimeout(ctx, q.jobTimeout(job))
	defer cancelWork()

	if err := os.MkdirAll(q.StagingRoot(), 0700); err != nil {
		finish("failed", err, nil)
		return
	}
	staging, err := os.MkdirTemp(q.StagingRoot(), "job-"+job.ID[:12]+"-")
	if err != nil {
		finish("failed", err, nil)
		return
	}
	defer os.RemoveAll(staging)
	output := filepath.Join(staging, "output")
	if err := os.Mkdir(output, 0700); err != nil {
		finish("failed", err, nil)
		return
	}
	input := filepath.Join(staging, "input.apk")
	if err := copyVerified(sourcePath, input, sampleSHA, sampleSize); err != nil {
		finish("failed", err, nil)
		return
	}
	logPath := filepath.Join(staging, "tool.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		finish("failed", err, nil)
		return
	}

	q.mu.Lock()
	job.Status, job.StartedAt, job.UpdatedAt = "running", q.nowStr(), q.nowStr()
	job.progressLog = logPath
	manifestErr := q.writeManifest(job.taskRoot, job)
	q.mu.Unlock()
	if manifestErr != nil {
		logFile.Close()
		finish("failed", manifestErr, nil)
		return
	}

	runErr, exit, progress, total := q.execute(workCtx, job, info, staging, input, logFile)
	_ = logFile.Close()
	tail := logTail(logPath, 64<<10)
	status := "completed"
	if runErr != nil {
		status = "partial"
	}
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		status, runErr = "cancelled", ctx.Err()
	case errors.Is(workCtx.Err(), context.DeadlineExceeded):
		status = "partial"
		runErr = fmt.Errorf("job timed out (%s); partial artifacts are retained; request missing classes instead of rerunning a full pass", q.jobTimeout(job))
		q.mu.Lock()
		job.ErrorKind = "timeout"
		q.mu.Unlock()
	}
	if ctx.Err() == nil && hasOOM(tail) {
		status = "partial"
		runErr = errors.New("Java heap exhausted; partial sources are retained; request missing classes instead of rerunning a full pass")
		q.mu.Lock()
		job.ErrorKind = "oom"
		q.mu.Unlock()
	}
	if total > 0 {
		q.mu.Lock()
		job.Progress, job.ProgressTotal = progress, total
		q.mu.Unlock()
	}

	if err := materializeOutput(job, staging); err != nil {
		status = "failed"
		runErr = fmt.Errorf("artifact projection failed: %w", err)
	}
	q.mu.Lock()
	deriveArtifactPaths(job)
	job.progressLog = job.LogFile
	q.mu.Unlock()
	finish(status, runErr, exit)
	q.publishCache(ctx, staging, *job)
}

// acquire admits a job into its lane. Order inside each lane is FIFO; heavy and
// light lanes run concurrently as long as the shared memory budget allows.
func (q *Queue) acquire(ctx context.Context, job *Job) error {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			q.mu.Lock()
			q.removeWaiterLocked(job)
			q.mu.Unlock()
			return err
		}
		q.mu.Lock()
		if q.closed {
			q.removeWaiterLocked(job)
			q.mu.Unlock()
			return ErrQueueClosed
		}
		first := false
		for _, candidate := range q.waiters {
			if candidate.Lane == job.Lane {
				first = candidate == job
				break
			}
		}
		available := q.running < q.cfg.HeavyConcurrency
		if job.Lane == "light" {
			available = q.runningLight < q.cfg.LightConcurrency
		}
		if first && available && q.memoryMiB+job.MemoryMiB <= q.cfg.MemoryMiB {
			if job.Lane == "light" {
				q.runningLight++
			} else {
				q.running++
			}
			q.memoryMiB += job.MemoryMiB
			q.removeWaiterLocked(job)
			q.mu.Unlock()
			return nil
		}
		q.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-ticker.C:
		}
	}
}

func (q *Queue) release(job *Job) {
	q.mu.Lock()
	if job.Lane == "light" {
		q.runningLight--
	} else {
		q.running--
	}
	q.memoryMiB -= job.MemoryMiB
	q.mu.Unlock()
}

// execute runs one action's tool. It returns a command error, exit code, and
// optional progress counts. Progress/exit details are classified by run.
func (q *Queue) execute(ctx context.Context, job *Job, info toolInfo, staging, input string, logFile *os.File) (error, *int, int, int) {
	output := filepath.Join(staging, "output")
	switch job.Action {
	case "index":
		classes, _, err := WriteDEXClassIndex(ctx, input, output, logFile)
		return err, nil, classes, classes
	case "decompile":
		args := []string{"--no-res", "-j", "4", "-d", output}
		if job.Class != "" {
			args = append(args, "--single-class", job.Class)
		}
		return q.runCommand(ctx, job, info.binary, append(args, input), staging, logFile, "")
	case "apktool":
		args := []string{"d", "-j", "4", "-p", filepath.Join(output, "framework"), "-o", filepath.Join(output, "decoded"), input}
		return q.runCommand(ctx, job, info.binary, args, staging, logFile, "")
	case "manifest":
		return q.runCommand(ctx, job, info.binary, []string{"dump", "xmltree", input, "AndroidManifest.xml"}, staging, logFile, filepath.Join(output, "manifest.xmltree.txt"))
	case "signatures":
		return q.runCommand(ctx, job, info.binary, []string{"verify", "--print-certs", input}, staging, logFile, filepath.Join(output, "certs.txt"))
	case "native_strings":
		member, err := extractMember(input, job.Member, output)
		if err != nil {
			return err, intPtr(-1), 0, 0
		}
		return q.runCommand(ctx, job, info.binary, []string{"-a", "-n", "8", member}, staging, logFile, filepath.Join(output, "strings.txt"))
	}
	return fmt.Errorf("unregistered action %q", job.Action), intPtr(-1), 0, 0
}

// runCommand executes one bounded tool process in its own process group. Read
// profiles (manifest/signatures/native strings) write stdout to resultPath so
// the result stays readable without drowning tool.log; everything else goes
// to tool.log.
func (q *Queue) runCommand(ctx context.Context, job *Job, binary string, args []string, staging string, logFile *os.File, resultPath string) (error, *int, int, int) {
	stdout := io.Writer(logFile)
	var resultFile *os.File
	if resultPath != "" {
		f, err := os.OpenFile(resultPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err, intPtr(-1), 0, 0
		}
		resultFile = f
		stdout = f
	}
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = staging
	cmd.Stdout = stdout
	cmd.Stderr = logFile
	cmd.WaitDelay = time.Second
	cmd.Env = q.commandEnv(job, staging)
	setProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessGroup(cmd) }
	err := cmd.Run()
	if resultFile != nil {
		closeErr := resultFile.Close()
		if err == nil {
			err = closeErr
		}
	}
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return err, intPtr(code), 0, 0
}

// commandEnv builds a minimal child environment instead of forwarding the host
// environment. It always pins HOME/tmp to staging so tools cannot touch agent
// output outside the job.
func (q *Queue) commandEnv(job *Job, staging string) []string {
	heap := fmt.Sprintf("-Xms64m -Xmx%dm -XX:+ExitOnOutOfMemoryError", job.MemoryMiB)
	tmpdir := "-Djava.io.tmpdir=" + strconv.Quote(staging)
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + staging,
		"TMPDIR=" + staging,
		"LANG=C.UTF-8",
	}
	for _, key := range []string{"JAVA_HOME", "LANG", "LC_ALL", "TZ"} {
		if v := os.Getenv(key); v != "" {
			replaced := false
			prefix := key + "="
			for i, item := range env {
				if strings.HasPrefix(item, prefix) {
					env[i] = prefix + v
					replaced = true
					break
				}
			}
			if !replaced {
				env = append(env, prefix+v)
			}
		}
	}
	switch job.Tool {
	case "jadx":
		env = append(env, "JAVA_OPTS="+heap, "JADX_OPTS="+heap, "JAVA_TOOL_OPTIONS="+tmpdir)
	case "apktool", "manifest", "apk_signatures":
		// apktool/apksigner are shell wrappers that exec java; JAVA_TOOL_OPTIONS
		// is the one option channel every JVM honours, so the heap bound is real
		// even when the wrapper ignores JAVA_OPTS.
		env = append(env, "JAVA_TOOL_OPTIONS="+heap+" "+tmpdir)
	}
	return env
}

// extractMember streams exactly one validated archive member (a .so) to
// output/input.so, rejecting duplicates, symlinks, directories and >256 MiB
// members. The DEX members never go through this path: the class index reads
// the APK directly.
func extractMember(source, member, output string) (string, error) {
	archive, err := zip.OpenReader(source)
	if err != nil {
		return "", err
	}
	defer archive.Close()
	var selected *zip.File
	for _, entry := range archive.File {
		if entry.Name == member {
			if selected != nil {
				return "", errors.New("sample has duplicate members; refusing ambiguous input")
			}
			selected = entry
		}
	}
	if selected == nil {
		return "", fmt.Errorf("sample has no member %q", member)
	}
	if selected.FileInfo().IsDir() || selected.Mode()&os.ModeSymlink != 0 || selected.UncompressedSize64 > uint64(maxMemberBytes) {
		return "", fmt.Errorf("member %q is not a regular file or exceeds %d MiB", member, maxMemberBytes>>20)
	}
	in, err := selected.Open()
	if err != nil {
		return "", err
	}
	defer in.Close()
	path := filepath.Join(output, "input"+filepath.Ext(member))
	dest, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	n, copyErr := io.Copy(dest, io.LimitReader(in, maxMemberBytes+1))
	closeErr := dest.Close()
	if copyErr != nil {
		return "", copyErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if n > maxMemberBytes || uint64(n) != selected.UncompressedSize64 {
		return "", errors.New("sample member size mismatch")
	}
	return path, nil
}
