package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"obsidra-sdk/llm"
	"obsidra/db"
)

// TestPollLoopDetectedOnRepeatedIdenticalPollsWithSleep: three identical read-only
// polls separated by sleeps is a poll loop, not investigation.
func TestPollLoopDetectedOnRepeatedIdenticalPollsWithSleep(t *testing.T) {
	d := newPollLoopDetector()
	poll := `{"command":"curl -s https://target.test/status"}`
	sleep := `{"command":"sleep 5"}`
	out := "status: queued"
	var detected bool
	for i := 0; i < 4 && !detected; i++ {
		d.onToolUse("s"+string(rune('a'+i)), "Bash", sleep)
		d.onToolUse("p"+string(rune('a'+i)), "Bash", poll)
		if d.onToolResult("p"+string(rune('a'+i)), out, false) {
			detected = true
		}
	}
	if !detected {
		t.Fatal("repeated identical read-only polls with sleep must be detected as a poll loop")
	}
}

// TestPollLoopNotDetectedForDistinctPolls: progress (different output or different
// command) is never a poll loop.
func TestPollLoopNotDetectedForDistinctPolls(t *testing.T) {
	d := newPollLoopDetector()
	d.onToolUse("p1", "Bash", `{"command":"curl -s https://target.test/status"}`)
	if d.onToolResult("p1", "queued", false) {
		t.Fatal("a single poll is not a loop")
	}
	d.onToolUse("s1", "Bash", `{"command":"sleep 2"}`)
	d.onToolUse("p2", "Bash", `{"command":"curl -s https://target.test/status"}`)
	if d.onToolResult("p2", "running", false) {
		t.Fatal("different output means progress, not a loop")
	}
	d.onToolUse("p3", "Bash", `{"command":"curl -s https://target.test/other"}`)
	if d.onToolResult("p3", "running", false) {
		t.Fatal("a different command is a different poll")
	}
}

// TestPollLoopResetOnWriteAndOnError: a mutating request or a tool error ends the
// streak, so a write followed by re-polling is legitimate.
func TestPollLoopResetOnWriteAndOnError(t *testing.T) {
	d := newPollLoopDetector()
	for i := 0; i < 2; i++ {
		d.onToolUse("s", "Bash", `{"command":"sleep 1"}`)
		d.onToolUse("p", "Bash", `{"command":"curl -s https://t.test/x"}`)
		d.onToolResult("p", "same", false)
	}
	d.onToolUse("w", "Bash", `{"command":"curl -X POST -d a=1 https://t.test/x"}`)
	d.onToolUse("s2", "Bash", `{"command":"sleep 1"}`)
	d.onToolUse("p2", "Bash", `{"command":"curl -s https://t.test/x"}`)
	if d.onToolResult("p2", "same", false) {
		t.Fatal("a mutating POST between polls must reset the detector")
	}
	if !strings.Contains(ErrPollLoopDetected.Error(), "polling loop") {
		t.Fatal("error message must name the polling loop")
	}
}

// Repeated identical error results interleaved with sleep are also a poll
// loop (e.g. spinning on a sandbox refusal); a changing error is progress.
func TestPollLoopDetectedOnRepeatedIdenticalErrors(t *testing.T) {
	d := newPollLoopDetector()
	poll := `{"command":"curl -s https://target.test/status"}`
	sleep := `{"command":"sleep 5"}`
	out := "Error: sandbox requested (uid 20055) but server euid is 501, not root; refusing to run unconfined"
	var detected bool
	for i := 0; i < 4 && !detected; i++ {
		d.onToolUse("s"+string(rune('a'+i)), "Bash", sleep)
		d.onToolUse("p"+string(rune('a'+i)), "Bash", poll)
		if d.onToolResult("p"+string(rune('a'+i)), out, true) {
			detected = true
		}
	}
	if !detected {
		t.Fatal("repeated identical error polls with sleep must be detected as a poll loop")
	}
}

// MCP status pollers are not Bash/WebFetch, so the old detector reset its
// streak on every call. Repeated identical status polls (e.g. waiting on an
// SMS provider) must be detected even when the worker never sleeps.
func TestPollLoopDetectedOnRepeatedMcpStatusPolls(t *testing.T) {
	d := newPollLoopDetector()
	var detected bool
	for i := 0; i < 8 && !detected; i++ {
		id := fmt.Sprintf("status-%d", i)
		d.onToolUse(id, "mcp__grizzly-sms__get_status", `{}`)
		detected = d.onToolResult(id, `{"status":"waiting","number":null}`, false)
	}
	if !detected {
		t.Fatal("repeated identical MCP get_status polls must be detected as a poll loop")
	}
}

// OTP/SMS status is expected to stay WAIT_CODE for a few minutes. Slow polls
// with 20-30s sleeps are the documented SMS workflow, not a tight loop.
func TestPollLoopAllowsSmsWaitCodePollingWithSleep(t *testing.T) {
	for _, status := range []string{"Status: WAIT_CODE", "Status: WAIT_RETRY", "Status: WAIT_RESEND"} {
		d := newPollLoopDetector()
		for i := 0; i < 6; i++ {
			id := fmt.Sprintf("status-%d", i)
			d.onToolUse(fmt.Sprintf("sleep-%d", i), "sleep", `{"seconds":20}`)
			d.onToolUse(id, "mcp__grizzly-sms__get_status", `{"activationId":"813240471"}`)
			if d.onToolResult(id, status, false) {
				t.Fatalf("%s was flagged as a polling loop after %d slow polls; want the OTP wait to continue", status, i+1)
			}
		}
	}
}

// The allowance is bounded: a worker that keeps polling the same WAIT_CODE
// response forever is still stopped as a loop.
func TestPollLoopStillDetectsLongSmsWaitLoop(t *testing.T) {
	d := newPollLoopDetector()
	detected := false
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("status-%d", i)
		d.onToolUse(fmt.Sprintf("sleep-%d", i), "sleep", `{"seconds":20}`)
		d.onToolUse(id, "mcp__grizzly-sms__get_status", `{"activationId":"813240471"}`)
		if d.onToolResult(id, "Status: WAIT_CODE", false) {
			detected = true
			break
		}
	}
	if !detected {
		t.Fatal("a long WAIT_CODE polling loop must still be detected")
	}
}

func TestWorkerExecuteCancelsOnPollLoop(t *testing.T) {
	oldAug := CurrentToolAugment()
	oldRes := CurrentToolResolve()
	t.Cleanup(func() {
		SetToolAugment(oldAug)
		SetToolResolve(oldRes)
	})
	SetToolAugment(nil)
	SetToolResolve(nil)

	var turns atomic.Int32
	prov := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
		n := turns.Add(1)
		// Repeat identical read-only Bash poll + sleep 0 across turns.
		// Without antipoll wiring, this runs until turn 10.
		if n <= 10 {
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("sleep-%d", n), ToolName: "Bash"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"command":"sleep 0"}`}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("poll-%d", n), ToolName: "Bash"}, nil)
			yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"command":"echo status_queued"}`}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil)
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "finally gave up"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}}

	intent := &db.Node{
		ID:      101,
		Kind:    db.KindIntent,
		Payload: json.RawMessage(`{"summary":"poll status endpoint"}`),
	}
	w := NewWorker(prov, "test-model", t.TempDir(), nil, 0, 12)
	_, _, err := w.Execute(context.Background(), "work#1", 55, nil, nil, intent, nil, nil, nil, nil)
	if !errors.Is(err, ErrPollLoopDetected) {
		t.Fatalf("Worker.Execute err = %v, want ErrPollLoopDetected (turns=%d)", err, turns.Load())
	}
	if turns.Load() >= 6 {
		t.Fatalf("worker ran %d turns before stopping poll loop, expected <= 4", turns.Load())
	}
}
