package harness

import (
	"context"
	"iter"
	"testing"

	"obsidra-sdk/llm"
	"obsidra-sdk/permission"
	"obsidra-sdk/tool"
)

// captureModel records the exact messages of every model call and answers with
// one plain text turn.
type captureModel struct {
	sent  [][]llm.Message
	turns [][]llm.StreamEvent
	calls int
}

func (m *captureModel) call(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	m.sent = append(m.sent, req.Messages)
	evs := m.turns[m.calls]
	m.calls++
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range evs {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

// lcpMessages returns the length of the longest common message prefix.
func lcpMessages(a, b []llm.Message) int {
	n := 0
	for n < len(a) && n < len(b) {
		if textOf(a[n]) != textOf(b[n]) {
			break
		}
		n++
	}
	return n
}

func textOf(msg llm.Message) string {
	var s string
	for _, c := range msg.Content {
		s += c.Text
	}
	return s
}

// runOnce drives one loop over the given history and returns the message list it
// actually sent to the model.
func runOnce(t *testing.T, reminder string, history []llm.Message) []llm.Message {
	t.Helper()
	m := &captureModel{turns: [][]llm.StreamEvent{usageTextTurn("ok", 10, 1)}}
	in := QueryInput{
		Messages:       append([]llm.Message(nil), history...),
		SystemReminder: reminder,
		Tools:          tool.NewRegistry(),
		PermissionMode: permission.ModeBypass,
		WorkingDir:     t.TempDir(),
	}
	drain(t, in, QueryDeps{CallModel: m.call})
	if len(m.sent) == 0 {
		t.Fatal("model was never called")
	}
	return m.sent[len(m.sent)-1]
}

// TestCachePrefixSurvivesReminderChange is the regression for the cache blowout
// measured in production: consecutive runs on the SAME history must send an
// identical message prefix even when the volatile reminder text changes (date
// rollover, host counters). With the reminder prepended, the prefix differed at
// index 0 and the provider re-billed the whole conversation.
func TestCachePrefixSurvivesReminderChange(t *testing.T) {
	history := []llm.Message{
		llm.UserText("find bugs in the booking flow"),
		llm.UserText("start with the redeem endpoint"),
	}
	before := runOnce(t, "<system-reminder>\nToday's date is 2026-12-11.\n</system-reminder>", history)
	after := runOnce(t, "<system-reminder>\nToday's date is 2026-12-12.\n</system-reminder>", history)

	got := lcpMessages(before, after)
	if got < len(history) {
		t.Fatalf("cached prefix broken by a reminder change: common prefix=%d, history=%d\nfirst differing: before=%q after=%q",
			got, len(history), textOf(before[got]), textOf(after[got]))
	}
	if len(before) <= len(history) || len(after) <= len(history) {
		t.Fatalf("reminder missing from the request: before=%d after=%d msgs", len(before), len(after))
	}
}
