package llmrec

import (
	"context"
	"iter"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
	"obsidra/db"
)

type completeProvider struct{}

func (completeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (completeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role: llm.RoleAssistant,
		Content: []llm.ContentBlock{
			{Type: llm.BlockThinking, Thinking: "reasoning"},
			llm.TextBlock("answer"),
		},
	}, "stop", llm.Usage{InputTokens: 7, OutputTokens: 3}, nil
}

func TestTaskIDContextUsesExplicitRegistryID(t *testing.T) {
	ctx := WithTaskID(context.Background(), " 42 ")
	if got := TaskIDFrom(ctx); got != "42" {
		t.Fatalf("TaskIDFrom()=%q want 42", got)
	}
	if got := TaskIDFrom(WithTaskID(ctx, "   ")); got != "42" {
		t.Fatalf("blank task id should preserve parent context, got %q", got)
	}
	if got := TaskIDFrom(nil); got != "" {
		t.Fatalf("nil context returned %q", got)
	}
}

func TestParseSessionFallbackIsExplorationScoped(t *testing.T) {
	taskID, worker := parseSession("exp12-worker-i99")
	if taskID != "12" || worker != "worker" {
		t.Fatalf("parseSession()=(%q,%q)", taskID, worker)
	}
	if taskID, worker := parseSession("not-a-task"); taskID != "" || worker != "" {
		t.Fatalf("unexpected non-session parse: (%q,%q)", taskID, worker)
	}
}

func TestCompleteForwardsAtomicResponse(t *testing.T) {
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	msg, stopReason, usage, err := recorder.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if got := msg.Text(); got != "answer" {
		t.Fatalf("Complete() text=%q want answer", got)
	}
	if stopReason != "stop" {
		t.Fatalf("Complete() stop reason=%q want stop", stopReason)
	}
	if usage.InputTokens != 7 || usage.OutputTokens != 3 {
		t.Fatalf("Complete() usage=%+v", usage)
	}
}

type meteredStreamProvider struct{ completeProvider }

func (meteredStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 23}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestSideUsageRecordedOnceOnConsumerCancellation(t *testing.T) {
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated OBSIDRA_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	// The metering ledger is created by db.EnsureLLMUsageTable, which production
	// wires through NewManager. A test that opens the database directly must
	// ensure it too, otherwise it only passes when another package happened to
	// create the table in the shared test database.
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure llm usage table: %v", err)
	}
	// The metering ledger is created by db.EnsureLLMUsageTable, which production
	// wires through NewManager. A test that opens the database directly must
	// ensure it too, otherwise it only passes when another package happened to
	// create the table in the shared test database.
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatalf("ensure llm usage table: %v", err)
	}
	for _, early := range []bool{false, true} {
		profile := "btw-metering-" + uuid.NewString()
		ctx, cancel := context.WithCancel(transcript.WithSessionID(t.Context(), "exp0-btw-test"))
		recorder := Wrap(meteredStreamProvider{}, pg, "fixture", profile, "", "", func() bool { return false })
		for event, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
			if err != nil {
				t.Fatal(err)
			}
			if early && event.Type == llm.SEMessageDelta {
				cancel()
				break // Consumer exits before the provider can return a cancellation event.
			}
		}
		cancel()
		var count, input, output int
		var worker, status string
		err = pg.QueryRow(`SELECT count(*),max(input_tokens),max(output_tokens),max(worker),max(status)
FROM llm_usage WHERE profile_name=$1`, profile).Scan(&count, &input, &output, &worker, &status)
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
		if err != nil {
			t.Fatal(err)
		}
		wantStatus := "ok"
		if early {
			wantStatus = "error"
		}
		if count != 1 || input != 23 || output != 5 || worker != "btw" || status != wantStatus {
			t.Fatalf("early=%v: count=%d usage=%d/%d worker=%q status=%q", early, count, input, output, worker, status)
		}
	}
}

// Review finding p1-accounts-01 (llm_records half): a recorded row keeps the full
// message list of every call, so a credential an account tool revealed is stored again
// on each later turn, and exported with the task archive, long after the reveal was
// authorised. The recorder applies the process scrubber to the stored copy only.
// IN-10: Anthropic echoes the input side on both message_start and
// message_delta (verified in obsidra-sdk/llm: parseAnthropicFrame puts the
// input counts on the delta too, and Accumulator folds with MergeEcho).
// Folding with Add double-counted input/cache. The recorder must fold with
// MergeEcho semantics (max-per-field) in both branches.
// Shape mirrors the SDK parser output for a real-Anthropic stream whose delta
// is a partial echo (input repeated, cache fields omitted).
func TestStreamUsageFoldMergeEchoNoDoubleCount(t *testing.T) {
	var usage llm.Usage
	foldStreamUsage(&usage, llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{
		InputTokens: 740, CacheReadTokens: 200, CacheWriteTokens: 40, OutputTokens: 0,
	}})
	foldStreamUsage(&usage, llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{
		InputTokens: 500, OutputTokens: 77,
	}})
	if usage.InputTokens != 740 || usage.CacheReadTokens != 200 || usage.CacheWriteTokens != 40 || usage.OutputTokens != 77 {
		t.Fatalf("folded usage = %+v, want input=740 cacheRead=200 cacheWrite=40 output=77 (echo counted once)", usage)
	}
	// Full echo: delta repeats everything — still counted once, output added once.
	var full llm.Usage
	foldStreamUsage(&full, llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 120, CacheReadTokens: 80}})
	foldStreamUsage(&full, llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{InputTokens: 120, CacheReadTokens: 80, OutputTokens: 34}})
	if full.InputTokens != 120 || full.CacheReadTokens != 80 || full.OutputTokens != 34 {
		t.Fatalf("full-echo folded usage = %+v, want 120/80/34", full)
	}
}

func TestSerializedRequestAppliesTheMessageRedactor(t *testing.T) {
	const secret = "unit-test-password-7d557f70"
	SetMessageRedactor(func(messages []llm.Message) []llm.Message {
		out := make([]llm.Message, len(messages))
		for i, message := range messages {
			out[i] = message
			out[i].Content = make([]llm.ContentBlock, len(message.Content))
			for j, block := range message.Content {
				out[i].Content[j] = block
				out[i].Content[j].Text = strings.ReplaceAll(block.Text, secret, "[withheld]")
			}
		}
		return out
	})
	t.Cleanup(func() { SetMessageRedactor(nil) })

	recorder := &Recorder{}
	request := llm.CompletionRequest{Messages: []llm.Message{
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("password=" + secret)}},
	}}
	encoded := recorder.serializeRequest(request)
	if strings.Contains(encoded, secret) {
		t.Fatalf("the recorded request kept the credential: %s", encoded)
	}
	if !strings.Contains(encoded, "[withheld]") {
		t.Fatalf("the scrubber did not run: %s", encoded)
	}
}

// lateUsageStreamProvider reports token usage and the billed cost on its LAST event,
// the way OpenRouter does. A consumer that stops early (an agent that already has the
// tool call it wanted) used to make the recorder return immediately, so that final
// event was never drained and the call was metered as estimated/unknown while a
// provider figure was still in flight.
type lateUsageStreamProvider struct{ completeProvider }

func (lateUsageStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil) {
			return
		}
		// Delivered even though the downstream consumer already stopped.
		cost := 0.00042
		yield(llm.StreamEvent{
			Type:       llm.SEMessageDelta,
			StopReason: "stop",
			Usage:      llm.Usage{InputTokens: 100, OutputTokens: 20, CostUSD: &cost, GenerationID: "gen-late"},
		}, nil)
	}
}

func TestProviderCostSurvivesAnEarlyConsumerStop(t *testing.T) {
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated OBSIDRA_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM llm_usage`); err != nil {
		t.Fatal(err)
	}

	profile := "late-usage-" + uuid.NewString()
	recorder := Wrap(lateUsageStreamProvider{}, pg, "fixture-model", profile, "", "", func() bool { return false })
	for range recorder.Stream(transcript.WithSessionID(t.Context(), "exp0-btw-test"), llm.CompletionRequest{}) {
		break // consumer stops after the first event, as an agent does on tool_use
	}

	var source string
	var cost *float64
	var gen string
	if err := pg.QueryRow(`SELECT COALESCE(cost_source,''), cost_usd, COALESCE(generation_id,'')
FROM llm_usage WHERE profile_name=$1 ORDER BY id DESC LIMIT 1`, profile).Scan(&source, &cost, &gen); err != nil {
		t.Fatalf("metering row missing: %v", err)
	}
	if source != "provider" || cost == nil || *cost != 0.00042 {
		t.Fatalf("provider cost not recorded: source=%q cost=%v", source, cost)
	}
	if gen != "gen-late" {
		t.Fatalf("generation id not recorded: %q", gen)
	}
}
