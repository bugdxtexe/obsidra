package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/agent"
	"obsidra/mobilereverse"
)

func reverseTestDEX(names ...string) []byte {
	n := len(names)
	data := make([]byte, 112+n*40)
	copy(data, []byte("dex\n035\x00"))
	binary.LittleEndian.PutUint32(data[36:], 112)
	binary.LittleEndian.PutUint32(data[40:], 0x12345678)
	for _, v := range []struct{ off, count, start int }{{56, n, 112}, {64, n, 112 + n*4}, {96, n, 112 + n*8}} {
		binary.LittleEndian.PutUint32(data[v.off:], uint32(v.count))
		binary.LittleEndian.PutUint32(data[v.off+4:], uint32(v.start))
	}
	for i, name := range names {
		descriptor := "L" + strings.ReplaceAll(name, ".", "/") + ";"
		binary.LittleEndian.PutUint32(data[112+i*4:], uint32(len(data)))
		binary.LittleEndian.PutUint32(data[112+n*4+i*4:], uint32(i))
		binary.LittleEndian.PutUint32(data[112+n*8+i*32:], uint32(i))
		data = append(data, byte(len(descriptor)))
		data = append(data, []byte(descriptor)...)
		data = append(data, 0)
	}
	binary.LittleEndian.PutUint32(data[32:], uint32(len(data)))
	return data
}

func writeReverseTestAPK(t *testing.T, path string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("classes.dex")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(reverseTestDEX("example.A", "example.B")); err != nil {
		t.Fatal(err)
	}
	w, err = zw.Create("lib/arm64-v8a/libfixture.so")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("NATIVE_FIXTURE")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

func installReverseFakeJadx(t *testing.T, binDir, logPath, extra string) {
	t.Helper()
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }
	script := `#!/bin/sh
out=""; single=""; prev=""
for a in "$@"; do
  if [ "$prev" = "-d" ]; then out="$a"; fi
  if [ "$prev" = "--single-class" ]; then single="$a"; fi
  prev="$a"
done
printf 'launch %s\n' "$*" >> ` + quote(logPath) + `
` + extra + `
if [ -n "$single" ]; then
  rel=$(printf '%s' "$single" | tr '.' '/')
  mkdir -p "$out/sources/$(dirname "$rel")"
  printf 'class %s\n' "$single" > "$out/sources/$rel.java"
else
  mkdir -p "$out/sources/example"
  printf 'class A\n' > "$out/sources/example/A.java"
fi
`
	if err := os.WriteFile(filepath.Join(binDir, "jadx"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
}

func resetMobileReverseQueues() {
	mobileReverseQueues.Range(func(key, value any) bool {
		if q, ok := value.(*mobilereverse.Queue); ok {
			q.Close()
		}
		mobileReverseQueues.Delete(key)
		return true
	})
}

func mobileReverseCall(t *testing.T, s *Server, ctx context.Context, input map[string]any) (string, bool) {
	t.Helper()
	raw, _ := json.Marshal(input)
	res, err := s.toolMobileReverse().Call(ctx, raw, nil)
	if err != nil {
		t.Fatalf("mobile_reverse tool returned Go error: %v", err)
	}
	return res.Flatten(), res.IsError
}

func mobileReverseJob(t *testing.T, s *Server, ctx context.Context, input map[string]any) (mobilereverse.Job, bool) {
	t.Helper()
	text, isErr := mobileReverseCall(t, s, ctx, input)
	if isErr {
		return mobilereverse.Job{}, true
	}
	var job mobilereverse.Job
	if err := json.Unmarshal([]byte(text), &job); err != nil {
		t.Fatalf("decode mobile_reverse result: %v; raw=%s", err, text)
	}
	return job, false
}

func pollMobileReverse(t *testing.T, s *Server, taskID, jobID string) mobilereverse.Job {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		job, isErr := mobileReverseJob(t, s, context.Background(), map[string]any{"action": "status", "task_id": taskID, "job_id": jobID})
		if !isErr && terminalMobileReverseStatus(job.Status) {
			return job
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("job %s did not reach a terminal status", jobID)
	return mobilereverse.Job{}
}

func terminalMobileReverseStatus(status string) bool {
	switch status {
	case "completed", "partial", "failed", "cancelled", "interrupted":
		return true
	}
	return false
}

func TestMobileReverseToolSchemaAndValidation(t *testing.T) {
	resetMobileReverseQueues()
	t.Cleanup(resetMobileReverseQueues)
	data := t.TempDir()
	s := &Server{m: &Manager{dir: data}}
	tool := s.toolMobileReverse()
	if tool.Name() != mobileReverseToolName || mobileReverseToolName != "mobile_reverse" {
		t.Fatalf("tool name = %q", tool.Name())
	}
	if strings.TrimSpace(tool.Description()) == "" {
		t.Fatal("empty description")
	}
	raw, err := json.Marshal(tool.InputSchema())
	if err != nil || len(raw) < 2 {
		t.Fatalf("invalid schema: %v", err)
	}
	if !strings.Contains(string(raw), `"action"`) || !strings.Contains(string(raw), `"status"`) {
		t.Fatalf("schema missing action enum: %s", raw)
	}
	writeReverseTestAPK(t, filepath.Join(data, "sample.apk"))
	cases := []struct {
		name string
		in   map[string]any
		want string
	}{
		{"missing action", map[string]any{"path": "sample.apk"}, "action is required"},
		{"unknown action", map[string]any{"action": "shell", "path": "sample.apk"}, "unknown action"},
		{"missing path", map[string]any{"action": "index"}, "path is required"},
		{"relative escape", map[string]any{"action": "index", "path": "../escape.apk"}, "data directory"},
		{"absolute escape", map[string]any{"action": "index", "path": "/etc/passwd"}, "data directory"},
		{"bad task id", map[string]any{"action": "index", "path": "sample.apk", "task_id": "abc"}, "positive integer"},
		{"bad class", map[string]any{"action": "decompile", "path": "sample.apk", "class": "../bad"}, "invalid jadx class"},
		{"batch unsupported", map[string]any{"action": "decompile", "path": "sample.apk", "classes": []string{"a.A", "a.B"}}, "batch decompile"},
		{"bad member", map[string]any{"action": "native_strings", "path": "sample.apk", "member": "../lib/x.so"}, "member"},
		{"class with apktool", map[string]any{"action": "apktool", "path": "sample.apk", "class": "a.A"}, "does not accept"},
	}
	for _, tc := range cases {
		text, isErr := mobileReverseCall(t, s, context.Background(), tc.in)
		if !isErr {
			t.Fatalf("%s: accepted invalid input, got %s", tc.name, text)
		}
		if !strings.Contains(text, tc.want) {
			t.Fatalf("%s: error %q missing %q", tc.name, text, tc.want)
		}
	}
	// status is a valid read-only action and lists an empty task root.
	text, isErr := mobileReverseCall(t, s, context.Background(), map[string]any{"action": "status", "task_id": "7"})
	if isErr {
		t.Fatalf("empty status failed: %s", text)
	}
	var listed struct {
		Jobs []mobilereverse.Job `json:"jobs"`
	}
	if err := json.Unmarshal([]byte(text), &listed); err != nil || len(listed.Jobs) != 0 {
		t.Fatalf("empty status = %s err=%v", text, err)
	}
}

func reverseLaunchCount(logPath string) int {
	raw, _ := os.ReadFile(logPath)
	return strings.Count(string(raw), "launch ")
}

func TestMobileReverseIndexAndJadxCacheThroughTool(t *testing.T) {
	resetMobileReverseQueues()
	t.Cleanup(resetMobileReverseQueues)
	data := t.TempDir()
	bin := filepath.Join(data, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	logPath := filepath.Join(data, "launches.log")
	installReverseFakeJadx(t, bin, logPath, "")
	writeReverseTestAPK(t, filepath.Join(data, "sample.apk"))
	s := &Server{m: &Manager{dir: data}}

	indexJob, isErr := mobileReverseJob(t, s, context.Background(), map[string]any{
		"action": "index", "path": "sample.apk", "task_id": "7",
	})
	if isErr {
		t.Fatal("index start failed")
	}
	indexDone := pollMobileReverse(t, s, "7", indexJob.ID)
	if indexDone.Status != "completed" || indexDone.Tool != "dex_index" || indexDone.ClassesTSV == "" {
		t.Fatalf("index job = %+v", indexDone)
	}
	wantTSV := filepath.Join(data, "tasks", "7", "reverse", indexJob.ID, "output", "classes.tsv")
	if indexDone.ClassesTSV != wantTSV {
		t.Fatalf("classes_tsv = %q, want %q", indexDone.ClassesTSV, wantTSV)
	}
	raw, err := os.ReadFile(wantTSV)
	if err != nil || !strings.Contains(string(raw), "example.A\tclasses.dex") || !strings.Contains(string(raw), "example.B\tclasses.dex") {
		t.Fatalf("classes.tsv = %q err=%v", raw, err)
	}

	// status without job_id lists the task's recent jobs.
	text, isErr := mobileReverseCall(t, s, context.Background(), map[string]any{"action": "status", "task_id": "7"})
	if isErr {
		t.Fatalf("status list failed: %s", text)
	}
	var listed struct {
		Jobs []mobilereverse.Job `json:"jobs"`
	}
	if err := json.Unmarshal([]byte(text), &listed); err != nil || len(listed.Jobs) != 1 || listed.Jobs[0].ID != indexJob.ID {
		t.Fatalf("status list = %s (err=%v)", text, err)
	}

	// Single-class decompile for task 8.
	decompileJob, isErr := mobileReverseJob(t, s, context.Background(), map[string]any{
		"action": "decompile", "path": "sample.apk", "class": "example.A", "task_id": "8",
	})
	if isErr {
		t.Fatal("decompile start failed")
	}
	decompileDone := pollMobileReverse(t, s, "8", decompileJob.ID)
	if decompileDone.Status != "completed" || decompileDone.SourceFile == "" {
		t.Fatalf("decompile job = %+v", decompileDone)
	}
	if reverseLaunchCount(logPath) != 1 {
		t.Fatalf("launches = %d, want 1", reverseLaunchCount(logPath))
	}
	if src, _ := os.ReadFile(decompileDone.SourceFile); !strings.Contains(string(src), "class example.A") {
		t.Fatalf("source = %q", src)
	}

	// The same class in another task is restored from the sample cache with no JVM.
	secondJob, isErr := mobileReverseJob(t, s, context.Background(), map[string]any{
		"action": "decompile", "path": "sample.apk", "class": "example.A", "task_id": "9",
	})
	if isErr {
		t.Fatal("second decompile start failed")
	}
	secondDone := pollMobileReverse(t, s, "9", secondJob.ID)
	if secondDone.Status != "completed" || !secondDone.CacheHit || secondDone.CacheScope != "sample" {
		t.Fatalf("cache-hit job = %+v", secondDone)
	}
	if reverseLaunchCount(logPath) != 1 {
		t.Fatalf("cache hit launched another JVM: %d", reverseLaunchCount(logPath))
	}
	if _, err := os.Stat(filepath.Join(data, "tasks", "9", "reverse", secondJob.ID, "output", "sources", "example", "A.java")); err != nil {
		t.Fatalf("cached source missing in task 9: %v", err)
	}
}

func TestMobileReverseStartDetachedFromToolContext(t *testing.T) {
	resetMobileReverseQueues()
	t.Cleanup(resetMobileReverseQueues)
	data := t.TempDir()
	bin := filepath.Join(data, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	logPath := filepath.Join(data, "launches.log")
	installReverseFakeJadx(t, bin, logPath, "sleep 0.25")
	writeReverseTestAPK(t, filepath.Join(data, "sample.apk"))
	s := &Server{m: &Manager{dir: data}}

	callCtx, cancel := context.WithCancel(context.Background())
	job, isErr := mobileReverseJob(t, s, callCtx, map[string]any{
		"action": "decompile", "path": "sample.apk", "class": "example.A", "task_id": "5",
	})
	if isErr {
		t.Fatal("start failed")
	}
	// Ending the tool call (or the caller's run) must not cancel the job; only
	// the per-job timeout and queue close can.
	cancel()
	done := pollMobileReverse(t, s, "5", job.ID)
	if done.Status != "completed" {
		t.Fatalf("detached job did not complete after caller cancellation: %+v", done)
	}
}

func TestMobileReverseRunInfoTaskRoot(t *testing.T) {
	resetMobileReverseQueues()
	t.Cleanup(resetMobileReverseQueues)
	data := t.TempDir()
	writeReverseTestAPK(t, filepath.Join(data, "sample.apk"))
	s := &Server{m: &Manager{dir: data}}

	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 11})
	job, isErr := mobileReverseJob(t, s, ctx, map[string]any{"action": "index", "path": "sample.apk"})
	if isErr {
		t.Fatal("index start failed")
	}
	done := pollMobileReverse(t, s, "11", job.ID)
	if done.Status != "completed" || done.TaskID != "11" {
		t.Fatalf("RunInfo job = %+v", done)
	}
	want := filepath.Join(data, "tasks", "11", "reverse", job.ID, "output", "classes.tsv")
	if done.ClassesTSV != want {
		t.Fatalf("RunInfo task output = %q, want %q", done.ClassesTSV, want)
	}
	if _, err := os.Stat(want); err != nil {
		t.Fatalf("RunInfo task artifact missing: %v", err)
	}
}

// Server shutdown must cancel and wait for the hosted reverse queue bound to
// the data directory (detached jobs must not outlive the server), and the map
// entry must be removed so a later start gets a fresh queue.
func TestCloseMobileReverseQueueForDirStopsQueue(t *testing.T) {
	resetMobileReverseQueues()
	t.Cleanup(resetMobileReverseQueues)
	data := t.TempDir()
	s := &Server{m: &Manager{dir: data}}
	q, err := s.mobileReverseQueue()
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := mobileReverseQueues.Load(abs); !ok {
		t.Fatal("queue was not registered under the absolute data dir")
	}
	writeReverseTestAPK(t, filepath.Join(data, "sample.apk"))
	closeMobileReverseQueueForDir(data)
	if _, ok := mobileReverseQueues.Load(abs); ok {
		t.Fatal("closed queue is still registered")
	}
	_, err = q.Start(context.Background(), mobilereverse.StartRequest{
		TaskRoot: filepath.Join(data, "tasks", "1", "reverse"),
		Request:  mobilereverse.Request{Action: "index", Path: filepath.Join(data, "sample.apk")},
	})
	if err != mobilereverse.ErrQueueClosed {
		t.Fatalf("Start on closed queue error = %v, want ErrQueueClosed", err)
	}
	// A new call after shutdown gets a fresh, usable queue.
	if q2, err := s.mobileReverseQueue(); err != nil || q2 == q {
		t.Fatalf("fresh queue after close = %p (old %p), err=%v", q2, q, err)
	}
}
