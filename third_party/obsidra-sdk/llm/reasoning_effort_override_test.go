package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// captureCompleteBody runs one non-streaming Complete against a stub server and
// returns the request body it saw.
func captureCompleteBody(t *testing.T, cfg Config, req CompletionRequest, stub string) map[string]any {
	t.Helper()
	var raw []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ = io.ReadAll(r.Body)
		w.Header().Set("content-type", "application/json")
		w.Write([]byte(stub))
	}))
	defer srv.Close()
	cfg.BaseURL, cfg.APIKey, cfg.Model = srv.URL, "k", "m"
	p, err := NewProvider(cfg)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	if _, _, _, err := p.Complete(context.Background(), req); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, raw)
	}
	return m
}

const responsesStubJSON = `{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":3,"output_tokens":1}}`
const chatStubJSON = `{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":1}}`

// The reviewer/cold-reader bug: on Fireworks' Responses API, Thinking "disabled"
// only OMITS the reasoning field, and the API then defaults to effort "high"
// (raw response of llm_records 75506: reasoning.effort=high, 5000/5000 output
// tokens spent reasoning, no text). A per-request ReasoningEffort override must
// therefore be sent even when Thinking is "disabled".
func TestResponsesReasoningEffortOverrideWinsWhenThinkingDisabled(t *testing.T) {
	body := captureCompleteBody(t, Config{Format: FormatOpenAIResponses, ReasoningEffort: "max"},
		CompletionRequest{Thinking: "disabled", ReasoningEffort: "low", MaxTokens: 8000, Messages: []Message{UserText("go")}}, responsesStubJSON)
	r, ok := body["reasoning"].(map[string]any)
	if !ok || r["effort"] != "low" {
		t.Fatalf("reasoning = %v, want {effort: low} (override must be sent despite Thinking=disabled)", body["reasoning"])
	}
}

func TestResponsesThinkingDisabledWithoutOverrideOmitsReasoning(t *testing.T) {
	body := captureCompleteBody(t, Config{Format: FormatOpenAIResponses, ReasoningEffort: "max"},
		CompletionRequest{Thinking: "disabled", MaxTokens: 8000, Messages: []Message{UserText("go")}}, responsesStubJSON)
	if _, present := body["reasoning"]; present {
		t.Fatalf("reasoning present without override: %v", body["reasoning"])
	}
}

func TestResponsesConfiguredEffortStillSent(t *testing.T) {
	body := captureCompleteBody(t, Config{Format: FormatOpenAIResponses, ReasoningEffort: "max"},
		CompletionRequest{MaxTokens: 8000, Messages: []Message{UserText("go")}}, responsesStubJSON)
	r, ok := body["reasoning"].(map[string]any)
	if !ok || r["effort"] != "max" {
		t.Fatalf("reasoning = %v, want {effort: max} from config", body["reasoning"])
	}
}

func TestOpenAIChatReasoningEffortOverride(t *testing.T) {
	body := captureCompleteBody(t, Config{Format: FormatOpenAI, ReasoningEffort: "max"},
		CompletionRequest{Thinking: "disabled", ReasoningEffort: "low", MaxTokens: 8000, Messages: []Message{UserText("go")}}, chatStubJSON)
	if body["reasoning_effort"] != "low" {
		t.Fatalf("reasoning_effort = %v, want low (per-request override)", body["reasoning_effort"])
	}
}

// A profile with no reasoning effort configured (non-reasoning model) must not
// receive a reasoning field just because a utility call sets an override.
func TestResponsesReasoningEffortOverrideIgnoredWhenProfileHasNone(t *testing.T) {
	body := captureCompleteBody(t, Config{Format: FormatOpenAIResponses},
		CompletionRequest{Thinking: "disabled", ReasoningEffort: "low", MaxTokens: 1000, Messages: []Message{UserText("go")}}, responsesStubJSON)
	if _, present := body["reasoning"]; present {
		t.Fatalf("reasoning sent for a profile with no reasoning effort: %v", body["reasoning"])
	}
}

func TestOpenAIChatReasoningEffortOverrideIgnoredWhenProfileHasNone(t *testing.T) {
	body := captureCompleteBody(t, Config{Format: FormatOpenAI},
		CompletionRequest{Thinking: "disabled", ReasoningEffort: "low", MaxTokens: 1000, Messages: []Message{UserText("go")}}, chatStubJSON)
	if _, present := body["reasoning_effort"]; present {
		t.Fatalf("reasoning_effort sent for a profile with no reasoning effort: %v", body["reasoning_effort"])
	}
}
