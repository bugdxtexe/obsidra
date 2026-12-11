package llmrec

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"obsidra-sdk/llm"
)

// IN-12: capture tee is capped per attempt, truncates with a flag, and never
// alters the stream delivered to the caller.
func TestCaptureTeeTruncatesAtCapAndFlags(t *testing.T) {
	old := maxCaptureAttemptBytes
	maxCaptureAttemptBytes = 64
	t.Cleanup(func() { maxCaptureAttemptBytes = old })

	_, c := NewCapture(context.Background())
	big := strings.Repeat("x", 200)
	body := c.TeeResponse(200, io.NopCloser(strings.NewReader(big)))
	got, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != big {
		t.Fatal("tee cap must not alter the caller stream")
	}
	raw := c.RawResponse()
	if !strings.Contains(raw, captureTruncatedMarker) {
		t.Fatalf("truncated capture lacks marker: %q", raw[:80])
	}
	attempts := c.Attempts()
	if len(attempts) != 1 || !attempts[0].Truncated {
		t.Fatalf("attempts = %+v, want 1 truncated attempt", attempts)
	}
	if len(attempts[0].Body) > 64+len(captureTruncatedMarker)+2 {
		t.Fatalf("captured body %d bytes exceeds cap+marker", len(attempts[0].Body))
	}
}

func TestCaptureAttemptsCap(t *testing.T) {
	old := maxCaptureAttempts
	maxCaptureAttempts = 2
	t.Cleanup(func() { maxCaptureAttempts = old })

	_, c := NewCapture(context.Background())
	for i := 0; i < 4; i++ {
		b := c.TeeResponse(200, io.NopCloser(strings.NewReader("ok")))
		_, _ = io.ReadAll(b)
	}
	if n := len(c.Attempts()); n != 2 {
		t.Fatalf("attempts = %d, want capped at 2", n)
	}
}

func TestCaptureRequestTruncatedAtCap(t *testing.T) {
	old := maxCaptureAttemptBytes
	maxCaptureAttemptBytes = 32
	t.Cleanup(func() { maxCaptureAttemptBytes = old })

	_, c := NewCapture(context.Background())
	c.SetRequest(strings.Repeat("y", 100))
	raw := c.RawRequest()
	if !strings.Contains(raw, captureTruncatedMarker) {
		t.Fatalf("raw request not flagged truncated: %q", raw)
	}
}

// IN-11: raw wire captures, response text and error strings are scrubbed with
// the installed message redactor before they are stored.
func TestBuildRecordScrubsRawResponseAndError(t *testing.T) {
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
	t.Cleanup(func() { SetMessageRedactor(nil); SetStringRedactor(nil) })

	recorder := &Recorder{model: "m", prof: "p"}
	req := llm.CompletionRequest{Messages: []llm.Message{
		{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("password=" + secret)}},
	}}
	_, capt := NewCapture(context.Background())
	capt.SetRequest(`{"messages":[{"text":"password=` + secret + `"}]}`)
	respBody := capt.TeeResponse(200, io.NopCloser(strings.NewReader("SSE password="+secret+"\n")))
	_, _ = io.ReadAll(respBody)

	rec := recorder.buildRecord(req, "sess", "1", "worker", "reqbody", capt, time.Now(),
		"answer with "+secret, "", llm.Usage{InputTokens: 1}, "stop",
		errors.New("upstream echoed password="+secret))
	for name, field := range map[string]string{
		"RawRequest": rec.RawRequest, "RawResponse": rec.RawResponse,
		"ResponseBody": rec.ResponseBody, "Error": rec.Error,
	} {
		if strings.Contains(field, secret) {
			t.Fatalf("%s kept the credential: %q", name, field)
		}
	}
}

// IN-11 (account shape): the production redactor only rewrites tool_result
// blocks that answer an account tool_use. A raw wire string wrapped in a
// synthetic text block would NOT be touched by it, so scrubbing must also
// remove the withheld payloads extracted from the request history itself.
func TestBuildRecordScrubsWithheldToolResultPayload(t *testing.T) {
	const secret = "account-reveal-secret-9911"
	SetMessageRedactor(func(messages []llm.Message) []llm.Message {
		seen := map[string]bool{}
		out := make([]llm.Message, len(messages))
		for i, m := range messages {
			out[i] = m
			out[i].Content = append([]llm.ContentBlock(nil), m.Content...)
			for j := range out[i].Content {
				b := &out[i].Content[j]
				if b.Type == llm.BlockToolUse && b.Name == "account" {
					seen[b.ID] = true
				}
				if b.Type == llm.BlockToolResult && seen[b.ToolUseID] {
					b.Content = []llm.ContentBlock{llm.TextBlock("[withheld]")}
				}
			}
		}
		return out
	})
	t.Cleanup(func() { SetMessageRedactor(nil); SetStringRedactor(nil) })

	recorder := &Recorder{model: "m"}
	req := llm.CompletionRequest{Messages: []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "t1", Name: "account"}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "t1",
			Content: []llm.ContentBlock{llm.TextBlock("the password is " + secret)}}}},
	}}
	_, capt := NewCapture(context.Background())
	capt.SetRequest(`{"tool_result":"the password is ` + secret + `"}`)
	rec := recorder.buildRecord(req, "s", "1", "w", "", capt, time.Now(), "ok", "", llm.Usage{}, "stop", nil)
	if strings.Contains(rec.RawRequest, secret) {
		t.Fatalf("raw request kept withheld tool-result payload: %q", rec.RawRequest)
	}
}

// IN-17: alias resolution is deterministic — exact beats case-insensitive
// beats provider-prefixed, prefixed candidates in sorted order.
func TestLookupRateDeterministicPrecedence(t *testing.T) {
	rates := map[string]Rate{
		"deepseek-chat":          {InputPerM: 1},
		"DEEPSEEK-CHAT":          {InputPerM: 2},
		"provider/deepseek-chat": {InputPerM: 3},
	}
	r, ok := lookupRate(rates, "deepseek-chat")
	if !ok || r.InputPerM != 1 {
		t.Fatalf("exact = %+v want InputPerM=1", r)
	}
	r, ok = lookupRate(rates, "DeepSeek-Chat")
	if !ok || r.InputPerM != 2 {
		t.Fatalf("case-insensitive = %+v want 2 (sorted-first case variant)", r)
	}
	prefixed := map[string]Rate{
		"b/deepseek-chat": {InputPerM: 20},
		"a/deepseek-chat": {InputPerM: 10},
	}
	for i := 0; i < 50; i++ {
		r, ok = lookupRate(prefixed, "deepseek-chat")
		if !ok || r.InputPerM != 10 {
			t.Fatalf("prefixed iteration %d = %+v, want sorted-first a/ (10)", i, r)
		}
	}
}

// IN-17: cache-write tokens are a subset of input (SDK semantics), so they
// are excluded from the miss term instead of being charged twice.
func TestCostExcludesCacheWriteFromMiss(t *testing.T) {
	SetLearnedRates(map[string]Rate{
		"m": {InputPerM: 10, OutputPerM: 10, CacheReadPerM: 1, CacheWritePerM: 2},
	})
	defer SetLearnedRates(map[string]Rate{})
	usage := llm.Usage{InputTokens: 1_000_000, CacheReadTokens: 200_000, CacheWriteTokens: 300_000}
	cost, _ := Cost("m", usage)
	// miss = 1M - 200k(read) - 300k(write) = 500k; 500k*10 + 200k*1 + 300k*2 = 5.0+0.2+0.6
	const want = 5.8
	if cost == nil || *cost < want-1e-9 || *cost > want+1e-9 {
		t.Fatalf("cost = %v, want %v", cost, want)
	}
}
