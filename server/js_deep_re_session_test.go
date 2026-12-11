package server

import (
	"context"
	"testing"

	"obsidra-sdk/transcript"
	"obsidra/llmrec"
)

// The JS deep-RE lane calls the model directly, outside an agentcore session, so
// nothing attaches a session id on its own. A profile whose gateway routes by a
// session header (session_header_key, e.g. opencode zen's x-opencode-session)
// then rejects EVERY call with 400 MissingSessionID: the header is only set when
// transcript.SessionIDFrom(ctx) is non-empty (agent/provider.go quotaAwareTransport).
// Observed live: 54 of 54 js_deep_re calls failed on task 44 while the rest of the
// task ran at 0.5% errors.
func TestJSDeepRECallContextAttachesSessionID(t *testing.T) {
	ctx := jsDeepRECallContext(context.Background(), 44, 12553)
	if sid := transcript.SessionIDFrom(ctx); sid == "" {
		t.Fatal("no session id on the call context: gateways keyed on a session header will 400 every call")
	}

	// Stable for the same file so its slices reuse one routing/cache identity.
	a := transcript.SessionIDFrom(jsDeepRECallContext(context.Background(), 44, 12553))
	b := transcript.SessionIDFrom(jsDeepRECallContext(context.Background(), 44, 12553))
	if a != b {
		t.Fatalf("session id must be stable per file: %q vs %q", a, b)
	}

	// Distinct across files and tasks, so two concurrent analyses are not conflated.
	c := transcript.SessionIDFrom(jsDeepRECallContext(context.Background(), 44, 12554))
	d := transcript.SessionIDFrom(jsDeepRECallContext(context.Background(), 45, 12553))
	if c == a || d == a {
		t.Fatalf("session id must differ per file and per task: file=%q otherfile=%q othertask=%q", a, c, d)
	}
}

// The attribution (task/worker) must survive: llm_usage tags these calls so their
// spend is visible per engagement rather than in the unattributed bucket.
func TestJSDeepRECallContextKeepsAttribution(t *testing.T) {
	ctx := jsDeepRECallContext(context.Background(), 44, 1)
	if got := llmrec.TaskIDFrom(ctx); got != "44" {
		t.Fatalf("task attribution lost: %q", got)
	}
	if got := llmrec.WorkerFrom(ctx); got != "js_deep_re" {
		t.Fatalf("worker attribution lost: %q", got)
	}
}
