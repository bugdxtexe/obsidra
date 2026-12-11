package harness

import (
	"strings"
	"testing"

	"obsidra-sdk/llm"
)

// The system reminder carries volatile text (today's date, host counters). It
// must sit AFTER the conversation, never before it: prefix caches match from the
// start of the request, so a reminder at messages[0] invalidates the entire
// history whenever its text changes (observed on task 41: a 191K-token prompt
// that reported only 33K cache read — system prompt and tools survived, the
// whole message history did not).
func TestSystemReminderAppendedAfterHistory(t *testing.T) {
	history := []llm.Message{
		llm.UserText("first user turn"),
		llm.UserText("second user turn"),
	}
	reminder := "<system-reminder>\n# currentDate\nToday's date is 2026-12-11.\n</system-reminder>"

	got := placeSystemReminder(history, reminder)
	if len(got) != len(history)+1 {
		t.Fatalf("want %d messages, got %d", len(history)+1, len(got))
	}
	// History must lead, unchanged, so the cached prefix still matches.
	if got[0].Content[0].Text != "first user turn" || got[1].Content[0].Text != "second user turn" {
		t.Fatalf("history was reordered: %+v", got)
	}
	last := ""
	if n := len(got); n > 0 && len(got[n-1].Content) > 0 {
		last = got[n-1].Content[0].Text
	}
	if !strings.Contains(last, "Today's date is 2026-12-11") {
		t.Fatalf("reminder must be the last message, got %q", last)
	}
}

func TestSystemReminderEmptyIsNoop(t *testing.T) {
	if got := placeSystemReminder(nil, ""); len(got) != 0 {
		t.Fatalf("empty reminder must not add a message: %+v", got)
	}
}
