package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"obsidra-sdk/harness"
	"obsidra-sdk/llm"
	actool "obsidra-sdk/tool"
	"obsidra/llmpool"
)

func TestSubprobeToolEnforcesConcurrencyTotalBudgetFastPrefAndOutputCap(t *testing.T) {
	started := make(chan struct{}, 4)
	release := make(chan struct{})

	var seenPref llmpool.Preference
	var seenDur time.Duration
	var mu sync.Mutex

	runner := func(ctx context.Context, task string, maxDur time.Duration) (string, error) {
		mu.Lock()
		seenPref = llmpool.PreferenceFrom(ctx)
		seenDur = maxDur
		mu.Unlock()
		if task == "hold" {
			started <- struct{}{}
			<-release
			return "held-done", nil
		}
		if task == "huge" {
			return strings.Repeat("A", 5000), nil
		}
		return "ok:" + task, nil
	}

	tool := NewSubprobeTool(runner)

	// 1. Concurrency cap = 2: launch 2 blocking sub-probes, then 3rd must fail fast.
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = tool.Call(context.Background(), json.RawMessage(`{"task":"hold","minutes":10}`), nil)
		}()
	}
	<-started
	<-started

	res3, err := tool.Call(context.Background(), json.RawMessage(`{"task":"third","minutes":2}`), nil)
	if err != nil {
		t.Fatalf("unexpected go error: %v", err)
	}
	if !res3.IsError || !strings.Contains(strings.ToLower(res3.Flatten()), "concurrent") {
		t.Fatalf("3rd concurrent subprobe = %+v, want concurrency-cap error", res3)
	}
	close(release)
	wg.Wait()

	// Verify fast preference and 4-minute ceiling clamp (requested 10m -> 4m).
	mu.Lock()
	if seenPref != llmpool.PreferenceFast {
		t.Errorf("subprobe preference = %q, want fast", seenPref)
	}
	if seenDur != 4*time.Minute {
		t.Errorf("subprobe duration = %v, want clamped 4m", seenDur)
	}
	mu.Unlock()

	// 2. Output cap: 5000-byte result must be bounded to <= 2600 chars.
	hugeRes, err := tool.Call(context.Background(), json.RawMessage(`{"task":"huge","minutes":2}`), nil)
	if err != nil || hugeRes.IsError {
		t.Fatalf("huge subprobe failed: %v %+v", err, hugeRes)
	}
	if len(hugeRes.Flatten()) > 2650 {
		t.Fatalf("subprobe output not bounded: len=%d", len(hugeRes.Flatten()))
	}

	// 3. Total cap = 6 (already used 2 hold + 1 huge = 3; next 3 succeed, 7th rejected).
	for i := 0; i < 3; i++ {
		r, _ := tool.Call(context.Background(), json.RawMessage(`{"task":"quick","minutes":1}`), nil)
		if r.IsError {
			t.Fatalf("subprobe #%d unexpectedly failed: %s", i+4, r.Flatten())
		}
	}
	res7, _ := tool.Call(context.Background(), json.RawMessage(`{"task":"seventh","minutes":1}`), nil)
	if !res7.IsError || !strings.Contains(strings.ToLower(res7.Flatten()), "limit") {
		t.Fatalf("7th subprobe = %+v, want total-limit error", res7)
	}
}

type spyHookRunner struct {
	preCalls  atomic.Int64
	postCalls atomic.Int64
	stopCalls atomic.Int64
	inner     harness.HookRunner
}

func (s *spyHookRunner) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	s.preCalls.Add(1)
	return false, "", nil
}

func (s *spyHookRunner) PostToolUse(context.Context, string, []byte, []byte, bool) {
	s.postCalls.Add(1)
}

func (s *spyHookRunner) Stop(context.Context, []llm.Message) (bool, []string, string) {
	s.stopCalls.Add(1)
	return false, nil, ""
}

type unwrappingSpyHook struct {
	*spyHookRunner
}

func (u *unwrappingSpyHook) InnerHooks() harness.HookRunner { return u.inner }

func TestSubprobeIsolatesParentHooksAndPreparesTaskRunDir(t *testing.T) {
	workDir := t.TempDir()
	runDir := ensureRunDir(workDir, 88, 12)
	probeTool := readTool("node_detail", "ping", obj(nil), func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text("pong"), nil
	})

	runWithHook := func(hook harness.HookRunner, expectedDir string) {
		var turn atomic.Int32
		prov := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
			if turn.Add(1) == 1 {
				yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "sp-1", ToolName: "node_detail"}, nil)
				yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{}`}, nil)
				yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
				return
			}
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "subprobe finished"}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}}
		w := NewWorker(prov, "test-model", workDir, nil, 0, 5)
		runner := w.buildSubprobeRunner(88, runDir, hook, []actool.CoreTool{probeTool})
		out, err := runner(context.Background(), "run ping", time.Minute)
		if err != nil {
			t.Fatalf("subprobe runner failed: %v", err)
		}
		if !strings.Contains(out, "subprobe finished") {
			t.Fatalf("subprobe output = %q", out)
		}
		fi, err := os.Stat(expectedDir)
		if err != nil {
			t.Fatalf("expected subprobe dir %s: %v", expectedDir, err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("subprobe dir perm = %o, want 0700 (prepared by PrepareTaskRunDir)", fi.Mode().Perm())
		}
	}

	// Case 1: plain parent hook (without InnerHooks) must never be invoked by subprobe.
	parentSpy := &spyHookRunner{}
	runWithHook(parentSpy, filepath.Join(runDir, "subprobe-1"))
	if parentSpy.preCalls.Load() != 0 || parentSpy.postCalls.Load() != 0 || parentSpy.stopCalls.Load() != 0 {
		t.Fatalf("parent hook was called by subprobe: pre=%d post=%d stop=%d",
			parentSpy.preCalls.Load(), parentSpy.postCalls.Load(), parentSpy.stopCalls.Load())
	}

	// Case 2: unwrapping hook (steerHooks pattern) delegates only its inner guard hook.
	guardSpy := &spyHookRunner{}
	steerSpy := &unwrappingSpyHook{spyHookRunner: &spyHookRunner{inner: guardSpy}}
	runDir2 := ensureRunDir(workDir, 88, 13)
	runDir = runDir2
	runWithHook(steerSpy, filepath.Join(runDir2, "subprobe-1"))
	if steerSpy.preCalls.Load() != 0 || steerSpy.postCalls.Load() != 0 || steerSpy.stopCalls.Load() != 0 {
		t.Fatalf("outer steer hook was called by subprobe: pre=%d post=%d stop=%d",
			steerSpy.preCalls.Load(), steerSpy.postCalls.Load(), steerSpy.stopCalls.Load())
	}
	if guardSpy.preCalls.Load() == 0 {
		t.Fatal("inner guard hook should still run on subprobe tool calls")
	}
}
