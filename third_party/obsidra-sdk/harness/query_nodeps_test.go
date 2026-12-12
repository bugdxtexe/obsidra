package harness

import (
	"context"
	"strings"
	"testing"
)

// A Query with neither deps.CallModel nor Input.Provider must surface a
// configuration error, not panic in streamAndExecute. Regression: a planner
// goroutine whose LLM provider resolution failed after its DB closed built a
// session with empty deps and crashed the whole server process.
func TestQueryNoProviderReturnsErrorNotPanic(t *testing.T) {
	in := QueryInput{System: []string{"test"}}
	var sawErr string
	for ev, err := range Query(context.Background(), in, QueryDeps{}) {
		if err != nil {
			sawErr = err.Error()
			break
		}
		if ev.Kind == KindResult && ev.Terminal != nil && ev.Terminal.Err != nil {
			sawErr = ev.Terminal.Err.Error()
			break
		}
	}
	if sawErr == "" {
		t.Fatal("expected a no-provider error event, got none (silent success?)")
	}
	if !strings.Contains(sawErr, "no model provider") {
		t.Fatalf("error %q does not mention missing provider", sawErr)
	}
}

func TestQueryNoProviderNonStreamingReturnsErrorNotPanic(t *testing.T) {
	in := QueryInput{System: []string{"test"}, NonStreaming: true}
	var sawErr string
	for ev, err := range Query(context.Background(), in, QueryDeps{}) {
		if err != nil {
			sawErr = err.Error()
			break
		}
		if ev.Kind == KindResult && ev.Terminal != nil && ev.Terminal.Err != nil {
			sawErr = ev.Terminal.Err.Error()
			break
		}
	}
	if sawErr == "" {
		t.Fatal("expected a no-provider error event (non-streaming), got none")
	}
}
