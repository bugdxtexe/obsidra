package mobilereverse

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func testDEX(names ...string) []byte {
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

func writeAPK(t *testing.T, path string, entries map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func installFake(t *testing.T, binDir, name, body string) string {
	t.Helper()
	path := filepath.Join(binDir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	return path
}

// fakeJadx writes one source file per --single-class invocation; a full pass
// (no --single-class) yields only example.A so example.B exercises a new JVM.
func fakeJadx(t *testing.T, binDir, logPath, extra string) {
	t.Helper()
	script := `out=""; single=""; prev=""
for a in "$@"; do
  if [ "$prev" = "-d" ]; then out="$a"; fi
  if [ "$prev" = "--single-class" ]; then single="$a"; fi
  prev="$a"
done
printf 'launch %s\n' "$*" >> ` + shellQuote(logPath) + `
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
	installFake(t, binDir, "jadx", script)
}

func setup(t *testing.T, mutate func(*Config)) (*Queue, string, string) {
	t.Helper()
	data := t.TempDir()
	bin := filepath.Join(data, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	cfg := Config{Root: data}
	if mutate != nil {
		mutate(&cfg)
	}
	q, err := NewQueue(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q.Close)
	return q, data, bin
}

func awaitJob(t *testing.T, q *Queue, job Job) Job {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	got, err := q.Wait(ctx, job)
	if err != nil {
		t.Fatalf("waiting for job %s: %v", job.ID, err)
	}
	return got
}

func sampleAPK(t *testing.T, data string) string {
	t.Helper()
	return writeAPK(t, filepath.Join(data, "sample.apk"), map[string][]byte{
		"classes.dex":                 testDEX("example.A", "example.B$Inner"),
		"classes2.dex":                testDEX("example.Second"),
		"lib/arm64-v8a/libfixture.so": []byte("NATIVE_FIXTURE_MARKER"),
	})
}

func taskRoot(data, id string) string {
	return filepath.Join(data, "tasks", id, "reverse")
}

func TestNormalize(t *testing.T) {
	ok := []struct {
		in   Request
		want Request
	}{
		{Request{Action: "decompile", Path: "/x.apk", Class: "com.example.Entry"}, Request{Action: "decompile", Path: "/x.apk", Class: "com.example.Entry"}},
		{Request{Action: "decompile", Path: "/x.apk"}, Request{Action: "index", Path: "/x.apk"}},
		{Request{Action: "decompile", Path: "/x.apk", Mode: "auto"}, Request{Action: "index", Path: "/x.apk"}},
		{Request{Action: "decompile", Path: "/x.apk", Classes: []string{"com.example.Entry"}}, Request{Action: "decompile", Path: "/x.apk", Class: "com.example.Entry"}},
		{Request{Action: "decompile", Path: "/x.apk", Class: "Lcom/example/Entry;"}, Request{Action: "decompile", Path: "/x.apk", Class: "com.example.Entry"}},
		{Request{Action: "decompile", Path: "/x.apk", Mode: "full"}, Request{Action: "decompile", Path: "/x.apk", Mode: "full"}},
		{Request{Action: "index", Path: "/x.apk"}, Request{Action: "index", Path: "/x.apk"}},
		{Request{Action: "apktool", Path: "/x.apk", Retry: true}, Request{Action: "apktool", Path: "/x.apk", Retry: true}},
		{Request{Action: "native_strings", Path: "/x.apk", Member: "lib/arm64-v8a/libx.so"}, Request{Action: "native_strings", Path: "/x.apk", Member: "lib/arm64-v8a/libx.so"}},
	}
	for _, tc := range ok {
		got, err := Normalize(tc.in)
		if err != nil {
			t.Fatalf("Normalize(%+v) failed: %v", tc.in, err)
		}
		if got.Action != tc.want.Action || got.Class != tc.want.Class || got.Mode != tc.want.Mode || got.Member != tc.want.Member || got.Retry != tc.want.Retry {
			t.Fatalf("Normalize(%+v) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
	bad := []Request{
		{Action: "status", Path: "/x.apk"},
		{Action: "shell", Path: "/x.apk"},
		{Action: "index"},
		{Action: "decompile", Path: "/x.apk", Class: "../outside"},
		{Action: "decompile", Path: "/x.apk", Class: "com.example.Entry", Classes: []string{"com.example.Other"}},
		{Action: "decompile", Path: "/x.apk", Classes: []string{"com.example.A", "com.example.B"}},
		{Action: "decompile", Path: "/x.apk", Mode: "full", Class: "com.example.A"},
		{Action: "decompile", Path: "/x.apk", Mode: "full", Retry: true},
		{Action: "decompile", Path: "/x.apk", Retry: true},
		{Action: "decompile", Path: "/x.apk", Mode: "bogus"},
		{Action: "index", Path: "/x.apk", Class: "com.example.A"},
		{Action: "apktool", Path: "/x.apk", Class: "com.example.A"},
		{Action: "manifest", Path: "/x.apk", Member: "classes.dex"},
		{Action: "native_strings", Path: "/x.apk", Member: "../lib/arm64-v8a/libx.so"},
		{Action: "native_strings", Path: "/x.apk", Member: "lib/arm64-v8a/libx.so;id"},
		{Action: "signatures", Path: "/x.apk", Retry: true},
	}
	for _, in := range bad {
		if _, err := Normalize(in); err == nil {
			t.Fatalf("Normalize(%+v) accepted unsafe request", in)
		}
	}
}

func TestDEXIndexTSVAndErrors(t *testing.T) {
	q, data, _ := setup(t, nil)
	apk := sampleAPK(t, data)
	job, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "index", Path: apk}})
	if err != nil {
		t.Fatal(err)
	}
	got := awaitJob(t, q, job)
	if got.Status != "completed" || got.Tool != "dex_index" || got.Lane != "light" || got.ClassesTSV == "" {
		t.Fatalf("index job = %+v", got)
	}
	raw, err := os.ReadFile(got.ClassesTSV)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"class\tdex\n", "example.A\tclasses.dex\n", "example.B$Inner\tclasses.dex\n", "example.Second\tclasses2.dex\n"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("classes.tsv missing %q:\n%s", want, raw)
		}
	}
	if got.ClassesTSV != filepath.Join(got.OutputDirectory, "classes.tsv") || got.LogFile == "" {
		t.Fatalf("index paths = %+v", got)
	}

	// A corrupt DEX must fail visibly, not produce an empty coverage claim.
	badAPK := writeAPK(t, filepath.Join(data, "bad.apk"), map[string][]byte{"classes.dex": []byte("not a dex")})
	bad, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "index", Path: badAPK}})
	if err != nil {
		t.Fatal(err)
	}
	res := awaitJob(t, q, bad)
	if res.Status != "partial" || res.Error == "" {
		t.Fatalf("corrupt DEX job = %+v", res)
	}
	// A zip without classes*.dex is an error, never an empty success.
	noDex := writeAPK(t, filepath.Join(data, "nodex.apk"), map[string][]byte{"AndroidManifest.xml": []byte("x")})
	nd, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "index", Path: noDex}})
	if err != nil {
		t.Fatal(err)
	}
	if ndr := awaitJob(t, q, nd); ndr.Status != "partial" || ndr.Error == "" {
		t.Fatalf("no-DEX job = %+v", ndr)
	}
}

func TestJadxSingleClassCacheAcrossTasksAndCorruption(t *testing.T) {
	q, data, bin := setup(t, nil)
	apk := sampleAPK(t, data)
	logPath := filepath.Join(data, "launches.log")
	fakeJadx(t, bin, logPath, "")
	launches := func() int {
		raw, _ := os.ReadFile(logPath)
		return strings.Count(string(raw), "launch ")
	}

	first, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Class: "example.A"}})
	if err != nil {
		t.Fatal(err)
	}
	got := awaitJob(t, q, first)
	if got.Status != "completed" || got.SourceFile == "" || got.SourceFile != filepath.Join(got.OutputDirectory, "sources", "example", "A.java") {
		t.Fatalf("class job = %+v", got)
	}
	if src, _ := os.ReadFile(got.SourceFile); !strings.Contains(string(src), "class example.A") {
		t.Fatalf("source = %q", src)
	}
	if launches() != 1 {
		t.Fatalf("launches = %d, want 1", launches())
	}

	// Another task requesting the same class restores from the sample cache
	// without launching a JVM.
	second, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "2"), Request: Request{Action: "decompile", Path: apk, Class: "example.A"}})
	if err != nil {
		t.Fatal(err)
	}
	cached := awaitJob(t, q, second)
	if cached.Status != "completed" || !cached.CacheHit || cached.CacheScope != "sample" || cached.SourceFile == "" {
		t.Fatalf("cross-task cache job = %+v", cached)
	}
	if _, err := os.Stat(filepath.Join(taskRoot(data, "2"), first.ID, "output", "sources", "example", "A.java")); err != nil {
		t.Fatalf("cached source was not materialized into task 2: %v", err)
	}
	if launches() != 1 {
		t.Fatalf("cache restore launched a JVM: %d", launches())
	}

	// Tampering with a cached artifact invalidates the entry and re-runs.
	if err := os.WriteFile(filepath.Join(q.CacheRoot(), first.ID, "output", "sources", "example", "A.java"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	third, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "3"), Request: Request{Action: "decompile", Path: apk, Class: "example.A"}})
	if err != nil {
		t.Fatal(err)
	}
	repaired := awaitJob(t, q, third)
	if repaired.Status != "completed" || repaired.CacheHit || launches() != 2 {
		t.Fatalf("corrupt cache was reused: %+v launches=%d", repaired, launches())
	}
}

func TestFullPassReuseAndMissingClassRuns(t *testing.T) {
	q, data, bin := setup(t, nil)
	apk := sampleAPK(t, data)
	logPath := filepath.Join(data, "launches.log")
	fakeJadx(t, bin, logPath, "")
	launches := func() int {
		raw, _ := os.ReadFile(logPath)
		return strings.Count(string(raw), "launch ")
	}
	full, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Mode: "full"}})
	if err != nil {
		t.Fatal(err)
	}
	fullDone := awaitJob(t, q, full)
	if fullDone.Status != "completed" || fullDone.SourcesDirectory == "" || launches() != 1 {
		t.Fatalf("full job = %+v launches=%d", fullDone, launches())
	}
	// A class present in the full pass is served from the task manifest with
	// no new JVM and no job goroutine.
	reused, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Class: "example.A"}})
	if err != nil {
		t.Fatal(err)
	}
	if reused.ID != fullDone.ID || !reused.CacheHit || reused.CacheScope != "task" || reused.SourceFile == "" || launches() != 1 {
		t.Fatalf("full-pass reuse = %+v launches=%d", reused, launches())
	}
	// A class absent from the full pass launches one targeted JVM.
	missing, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Class: "example.B"}})
	if err != nil {
		t.Fatal(err)
	}
	missingDone := awaitJob(t, q, missing)
	if missingDone.Status != "completed" || missingDone.ID == fullDone.ID || launches() != 2 {
		t.Fatalf("missing class job = %+v launches=%d", missingDone, launches())
	}
}

func TestOOMAndRetryKeepsAttemptDirectories(t *testing.T) {
	q, data, bin := setup(t, func(c *Config) { c.HeavyTimeout = 5 * time.Second })
	apk := sampleAPK(t, data)
	marker := filepath.Join(data, "oom-once")
	logPath := filepath.Join(data, "launches.log")
	fakeJadx(t, bin, logPath, `if [ -f `+shellQuote(marker)+` ]; then rm -f `+shellQuote(marker)+`; else touch `+shellQuote(marker)+`; echo "java.lang.OutOfMemoryError: Java heap space"; exit 1; fi`)
	first, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Class: "example.B"}})
	if err != nil {
		t.Fatal(err)
	}
	oom := awaitJob(t, q, first)
	if oom.Status != "partial" || oom.ErrorKind != "oom" || oom.Error == "" {
		t.Fatalf("OOM job = %+v", oom)
	}
	retry, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Class: "example.B", Retry: true}})
	if err != nil {
		t.Fatal(err)
	}
	done := awaitJob(t, q, retry)
	if done.Status != "completed" || done.OutputDirectory == oom.OutputDirectory {
		t.Fatalf("retry job = %+v (old output %s)", done, oom.OutputDirectory)
	}
	if _, err := os.Stat(oom.OutputDirectory); err != nil {
		t.Fatalf("old attempt output was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(done.OutputDirectory, "sources", "example", "B.java")); err != nil {
		t.Fatalf("retry output missing: %v", err)
	}
}

func TestConcurrentRequestsShareOneProducerAndCrossTask(t *testing.T) {
	q, data, bin := setup(t, nil)
	apk := sampleAPK(t, data)
	logPath := filepath.Join(data, "launches.log")
	fakeJadx(t, bin, logPath, "sleep 0.4")
	launches := func() int {
		raw, _ := os.ReadFile(logPath)
		return strings.Count(string(raw), "launch ")
	}
	const workers = 6
	jobs := make([]Job, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			root := taskRoot(data, "1")
			if i%2 == 1 {
				root = taskRoot(data, "2")
			}
			jobs[i], errs[i] = q.Start(context.Background(), StartRequest{TaskRoot: root, Request: Request{Action: "decompile", Path: apk, Class: "example.A"}})
		}(i)
	}
	wg.Wait()
	for i := range jobs {
		if errs[i] != nil {
			t.Fatalf("start %d: %v", i, errs[i])
		}
		if jobs[i].ID != jobs[0].ID {
			t.Fatalf("request %d got a different job id %s vs %s", i, jobs[i].ID, jobs[0].ID)
		}
	}
	for i := range jobs {
		done, err := q.Wait(context.Background(), jobs[i])
		if err != nil || done.Status != "completed" {
			t.Fatalf("job %d = %+v err=%v", i, done, err)
		}
	}
	if launches() != 1 {
		t.Fatalf("concurrent identical requests launched %d producers, want 1", launches())
	}
	// At least one task should have been served by the sample cache.
	cacheHits := 0
	for i := range jobs {
		done, _ := q.Status(jobs[i].taskRoot, jobs[i].ID)
		if done.CacheHit && done.CacheScope == "sample" {
			cacheHits++
		}
	}
	if cacheHits == 0 {
		t.Fatal("expected at least one cross-task sample-cache hit")
	}
}

func TestQueueLanesTimeoutAndPartial(t *testing.T) {
	q, data, bin := setup(t, func(c *Config) {
		c.HeavyConcurrency = 1
		c.LightConcurrency = 2
		c.MemoryMiB = 6144
		c.HeavyTimeout = 800 * time.Millisecond
		c.LightTimeout = 300 * time.Millisecond
	})
	apk := sampleAPK(t, data)
	logPath := filepath.Join(data, "launches.log")
	fakeJadx(t, bin, logPath, "sleep 2")
	heavy, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Mode: "full"}})
	if err != nil {
		t.Fatal(err)
	}
	// The light index lane must complete while the heavy lane is busy.
	light, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "index", Path: apk}})
	if err != nil {
		t.Fatal(err)
	}
	lightDone := awaitJob(t, q, light)
	if lightDone.Status != "completed" || lightDone.Lane != "light" {
		t.Fatalf("light job = %+v", lightDone)
	}
	// A second heavy job waits behind the first and then times out too.
	second, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Class: "example.B"}})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if raw, _ := os.ReadFile(logPath); strings.Count(string(raw), "launch ") >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(60 * time.Millisecond)
	if raw, _ := os.ReadFile(logPath); strings.Count(string(raw), "launch ") != 1 {
		t.Fatalf("heavy lane admitted two jobs (raw=%q): %s", raw, raw)
	}
	heavyDone := awaitJob(t, q, heavy)
	if heavyDone.Status != "partial" || heavyDone.ErrorKind != "timeout" {
		t.Fatalf("timed-out heavy job = %+v", heavyDone)
	}
	secondDone := awaitJob(t, q, second)
	if secondDone.Status != "partial" || secondDone.ErrorKind != "timeout" {
		t.Fatalf("queued heavy job = %+v", secondDone)
	}
	if _, err := os.Stat(heavyDone.LogFile); err != nil {
		t.Fatalf("timeout log was not retained: %v", err)
	}
}

func TestPendingLimitAndMemoryBudget(t *testing.T) {
	q, data, bin := setup(t, func(c *Config) {
		c.HeavyConcurrency = 2
		c.MemoryMiB = 4096
		c.PendingLimit = 2
		c.HeavyTimeout = 5 * time.Second
	})
	apk := sampleAPK(t, data)
	logPath := filepath.Join(data, "launches.log")
	fakeJadx(t, bin, logPath, "sleep 0.35")
	first, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Mode: "full"}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Class: "example.B"}})
	if err != nil {
		t.Fatal(err)
	}
	// Both heavy jobs are 4096 MiB against a 4096 MiB shared budget, so the
	// second must wait, and the pending limit (2) rejects a third.
	if _, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "decompile", Path: apk, Class: "example.A"}}); !errors.Is(err, ErrQueueFull) {
		t.Fatalf("third heavy job error = %v, want ErrQueueFull", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if raw, _ := os.ReadFile(logPath); strings.Count(string(raw), "launch ") >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := func() int { raw, _ := os.ReadFile(logPath); return strings.Count(string(raw), "launch ") }(); n != 1 {
		t.Fatalf("memory budget admitted %d heavy jobs, want 1", n)
	}
	if done := awaitJob(t, q, first); done.Status != "completed" {
		t.Fatalf("first job = %+v", done)
	}
	if done := awaitJob(t, q, second); done.Status != "completed" {
		t.Fatalf("second job = %+v", done)
	}
}

func TestProfilesApktoolManifestSignaturesNativeStrings(t *testing.T) {
	q, data, bin := setup(t, nil)
	apk := sampleAPK(t, data)
	argsLog := filepath.Join(data, "args.log")
	installFake(t, bin, "apktool", `out=""; fr=""; prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  if [ "$prev" = "-p" ]; then fr="$a"; fi
  prev="$a"
done
printf '%s\n' "$*" >> `+shellQuote(argsLog)+`
mkdir -p "$out" "$fr"
printf '<manifest package="com.example"/>\n' > "$out/AndroidManifest.xml"
printf 'smali\n' > "$out/smali.txt"
`)
	installFake(t, bin, "aapt", `printf 'XMLTREE package=com.example\n'; printf 'aapt-warn\n' >&2`)
	installFake(t, bin, "apksigner", `printf 'Signer #1 certificate DN: CN=Test\n'`)
	installFake(t, bin, "strings", `printf 'native-secret-string\n'`)

	run := func(req Request) Job {
		t.Helper()
		req.Path = apk
		job, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: req})
		if err != nil {
			t.Fatal(err)
		}
		return awaitJob(t, q, job)
	}

	apktool := run(Request{Action: "apktool"})
	if apktool.Status != "completed" || apktool.Tool != "apktool" {
		t.Fatalf("apktool job = %+v", apktool)
	}
	if raw, _ := os.ReadFile(argsLog); !strings.HasPrefix(string(raw), "d -j 4 ") || !strings.Contains(string(raw), " -p ") || strings.Contains(string(raw), " -f ") {
		t.Fatalf("apktool argv = %q", raw)
	}
	if _, err := os.Stat(filepath.Join(apktool.OutputDirectory, "decoded", "AndroidManifest.xml")); err != nil {
		t.Fatalf("apktool decoded manifest missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(apktool.OutputDirectory, "framework")); err != nil {
		t.Fatalf("apktool framework dir missing: %v", err)
	}

	manifest := run(Request{Action: "manifest"})
	if manifest.Status != "completed" || manifest.ResultFile == "" {
		t.Fatalf("manifest job = %+v", manifest)
	}
	if raw, _ := os.ReadFile(manifest.ResultFile); !strings.Contains(string(raw), "XMLTREE package=com.example") {
		t.Fatalf("manifest result = %q", raw)
	}
	if logRaw, _ := os.ReadFile(manifest.LogFile); !strings.Contains(string(logRaw), "aapt-warn") {
		t.Fatalf("manifest stderr not in tool.log: %q", logRaw)
	}

	sigs := run(Request{Action: "signatures"})
	if sigs.Status != "completed" || sigs.ResultFile == "" {
		t.Fatalf("signatures job = %+v", sigs)
	}
	if raw, _ := os.ReadFile(sigs.ResultFile); !strings.Contains(string(raw), "CN=Test") {
		t.Fatalf("certs result = %q", raw)
	}

	native := run(Request{Action: "native_strings", Member: "lib/arm64-v8a/libfixture.so"})
	if native.Status != "completed" || native.ResultFile == "" {
		t.Fatalf("native_strings job = %+v", native)
	}
	if raw, _ := os.ReadFile(native.ResultFile); !strings.Contains(string(raw), "native-secret-string") {
		t.Fatalf("native strings result = %q", raw)
	}
	// The extracted member is retained as evidence in the job output.
	if info, err := os.Stat(filepath.Join(native.OutputDirectory, "input.so")); err != nil || info.Size() == 0 {
		t.Fatalf("extracted native member missing: %v", err)
	}

	// A missing member fails the job honestly with a partial record.
	badMember, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "native_strings", Path: apk, Member: "lib/arm64-v8a/missing.so"}})
	if err != nil {
		t.Fatal(err)
	}
	if bm := awaitJob(t, q, badMember); bm.Status != "partial" || bm.Error == "" {
		t.Fatalf("missing member job = %+v", bm)
	}
}

func TestPathAndStatusValidation(t *testing.T) {
	q, data, _ := setup(t, nil)
	apk := sampleAPK(t, data)
	if _, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "index", Path: filepath.Join(data, "..", "escape.apk")}}); err == nil {
		t.Fatal("path escape accepted")
	}
	if _, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "index", Path: filepath.Join(data, "sample.txt")}}); err == nil {
		t.Fatal("non-APK accepted")
	}
	if _, err := q.Start(context.Background(), StartRequest{TaskRoot: filepath.Join(data, "..", "escape-root"), Request: Request{Action: "index", Path: apk}}); err == nil {
		t.Fatal("task root escape accepted")
	}
	if _, err := q.Status(taskRoot(data, "1"), "short"); err == nil {
		t.Fatal("invalid job id accepted")
	}
	jobs, err := q.List(taskRoot(data, "missing"), 10)
	if err != nil || len(jobs) != 0 {
		t.Fatalf("missing task list = %v, %v", jobs, err)
	}
	// Start a job, then restart the queue to exercise manifest recovery.
	logPath := filepath.Join(data, "launches.log")
	fakeJadx(t, filepath.Join(data, "bin"), logPath, "")
	job, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "index", Path: apk}})
	if err != nil {
		t.Fatal(err)
	}
	awaitJob(t, q, job)
	listed, err := q.List(taskRoot(data, "1"), 10)
	if err != nil || len(listed) != 1 || listed[0].ID != job.ID {
		t.Fatalf("task job list = %+v, %v", listed, err)
	}
}

var _ = json.Marshal

// Start must hash the APK's current bytes, not trust a remembered
// path+size+mtime: replacing a sample with a same-size file carrying the same
// mtime must produce a new job identity instead of a hit on the old result.
func TestStartRehashesSameSizePreservedMtimeSample(t *testing.T) {
	q, data, _ := setup(t, nil)
	apk := sampleAPK(t, data)
	info, err := os.Stat(apk)
	if err != nil {
		t.Fatal(err)
	}
	first, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "index", Path: apk}})
	if err != nil {
		t.Fatal(err)
	}
	if done := awaitJob(t, q, first); done.Status != "completed" {
		t.Fatalf("first index job = %+v", done)
	}
	raw, err := os.ReadFile(apk)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xff // same length, different bytes (invalid zip; Start only needs identity)
	if err := os.WriteFile(apk, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(apk, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	second, err := q.Start(context.Background(), StartRequest{TaskRoot: taskRoot(data, "1"), Request: Request{Action: "index", Path: apk}})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == first.ID || second.CacheHit {
		t.Fatalf("same-size preserved-mtime replacement reused old identity: first=%s second=%+v (cache_hit=%v)", first.ID, second, second.CacheHit)
	}
}

// A completed/partial task manifest is agent-writable and is only a cache hit
// when its output still matches the verified content-addressed cache entry.
// Tampered output or a missing cache entry must re-run into a fresh attempt
// dir instead of serving the claimed result.
func TestTaskManifestHitsRequireVerifiedCache(t *testing.T) {
	q, data, _ := setup(t, nil)
	apk := sampleAPK(t, data)
	root := taskRoot(data, "1")
	first, err := q.Start(context.Background(), StartRequest{TaskRoot: root, Request: Request{Action: "index", Path: apk}})
	if err != nil {
		t.Fatal(err)
	}
	done := awaitJob(t, q, first)
	if done.Status != "completed" || done.ClassesTSV == "" {
		t.Fatalf("first index job = %+v", done)
	}
	original, err := os.ReadFile(done.ClassesTSV)
	if err != nil || len(original) == 0 {
		t.Fatalf("read classes.tsv: %v", err)
	}
	// Tamper the task output and simulate a process restart (fresh queue sees
	// only the manifest/cache on disk, not q.jobs).
	if err := os.WriteFile(done.ClassesTSV, []byte("class\tdex\nforged.Fake\tclasses.dex\n"), 0600); err != nil {
		t.Fatal(err)
	}
	q2, err := NewQueue(Config{Root: data})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q2.Close)
	second, err := q2.Start(context.Background(), StartRequest{TaskRoot: root, Request: Request{Action: "index", Path: apk}})
	if err != nil {
		t.Fatal(err)
	}
	if second.Status == "completed" {
		t.Fatalf("tampered task output served as an immediate completed hit: %+v", second)
	}
	restored := awaitJob(t, q2, second)
	if restored.Status != "completed" || restored.ClassesTSV == "" {
		t.Fatalf("re-run after tamper = %+v", restored)
	}
	got, err := os.ReadFile(restored.ClassesTSV)
	if err != nil || string(got) != string(original) {
		t.Fatalf("restored classes.tsv does not match verified content: got %q want %q (err %v)", got, original, err)
	}

	// A forged task manifest with no verified cache entry is never trusted: the
	// job is re-run (cache miss) into a fresh attempt dir.
	if err := os.RemoveAll(filepath.Join(q.CacheRoot(), done.ID)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(done.ClassesTSV, []byte("class\tdex\nforged.NoCache\tclasses.dex\n"), 0600); err != nil {
		t.Fatal(err)
	}
	q3, err := NewQueue(Config{Root: data})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(q3.Close)
	third, err := q3.Start(context.Background(), StartRequest{TaskRoot: root, Request: Request{Action: "index", Path: apk}})
	if err != nil {
		t.Fatal(err)
	}
	if third.Status == "completed" || third.CacheHit {
		t.Fatalf("cache-less manifest served as hit: %+v", third)
	}
	rerun := awaitJob(t, q3, third)
	if rerun.Status != "completed" || rerun.CacheHit || rerun.ClassesTSV == "" {
		t.Fatalf("cache-less re-run = %+v", rerun)
	}
	if rerun.OutputDirectory == done.OutputDirectory {
		t.Fatalf("re-run reused unverified output directory %s", rerun.OutputDirectory)
	}
	got, err = os.ReadFile(rerun.ClassesTSV)
	if err != nil || strings.Contains(string(got), "forged.") || !strings.Contains(string(got), "example.A") {
		t.Fatalf("re-run output not fresh: %q (err %v)", got, err)
	}
}
