package sidequestion

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/harness"
	"obsidra-sdk/llm"
)

// GD-26: BuildRequest must not declare tools the side-question model cannot
// execute.
func TestBuildRequestClearsTools(t *testing.T) {
	s := Snapshot{Request: fixture(), Model: Model{WindowTokens: 200000}}
	req, err := BuildRequest(s, nil, "what happened?")
	if err != nil {
		t.Fatal(err)
	}
	if len(req.Tools) != 0 {
		t.Fatalf("side-question request declares %d tools, want 0", len(req.Tools))
	}
}

// GD-26 seam: when a message redactor is installed (server wires
// agent.RedactAccountMessages — sidequestion cannot import agent, which
// imports this package), published snapshots carry redacted messages.
func TestCapturePublishRedacts(t *testing.T) {
	var snapshots []Snapshot
	p := Bind(fakeProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return assistant("finished"), "end_turn", llm.Usage{}, nil
	}}, Model{Model: "actual"})
	ctx0 := WithPublisher(t.Context(), func(s Snapshot) { snapshots = append(snapshots, s) })
	ctx0 = WithMessageRedactor(ctx0, func(msgs []llm.Message) []llm.Message {
		for i := range msgs {
			raw, err := json.Marshal(msgs[i])
			if err != nil {
				continue
			}
			raw = []byte(strings.ReplaceAll(string(raw), "verified asset", "[redacted]"))
			_ = json.Unmarshal(raw, &msgs[i])
		}
		return msgs
	})
	ctx, deps := Attach(ctx0, Parent{ConversationID: 1}, harness.QueryDeps{}, p)
	req := fixture()
	if _, _, _, err := deps.CallModelSync(ctx, req); err != nil {
		t.Fatal(err)
	}
	if len(snapshots) == 0 {
		t.Fatal("no snapshot published")
	}
	rawSnap, _ := json.Marshal(snapshots[0].Request.Messages)
	joined := string(rawSnap)
	if strings.Contains(joined, "verified asset") {
		t.Fatalf("published snapshot carries unredacted tool result:\n%s", joined)
	}
	if !strings.Contains(joined, "[redacted]") {
		t.Fatalf("redactor output missing:\n%s", joined)
	}
}
