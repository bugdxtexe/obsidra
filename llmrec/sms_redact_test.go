package llmrec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"obsidra-sdk/llm"
	"obsidra/smsredact"
)

const smsRawFixture = `{"action":"list","read_only":true,"messages":[{"message_id":"pho_msg_wire","body":"<UNTRUSTED_TARGET_DATA source=\"sms_message:pho_msg_wire\" risk=\"low\">\nVerify https://example.test/verify?token=abc123 code 482913\n</UNTRUSTED_TARGET_DATA>","otp_candidates":["482913"],"sender":"<UNTRUSTED_TARGET_DATA source=\"sms_sender:pho_msg_wire\" risk=\"low\">\n+15551234567\n</UNTRUSTED_TARGET_DATA>"}]}`

func TestBuildRecordScrubsSMSRawWireEchoAndTypedCode(t *testing.T) {
	SetMessageRedactor(func(messages []llm.Message) []llm.Message {
		secrets := smsredact.SecretsFromMessages(messages)
		smsIDs := map[string]bool{}
		for _, msg := range messages {
			for _, block := range msg.Content {
				if block.Type == llm.BlockToolUse && block.Name == "sms_inbox" {
					smsIDs[block.ID] = true
				}
			}
		}
		out := make([]llm.Message, len(messages))
		for i, msg := range messages {
			out[i] = msg
			out[i].Content = append([]llm.ContentBlock(nil), msg.Content...)
			for j := range out[i].Content {
				block := &out[i].Content[j]
				if block.Type == llm.BlockToolResult && smsIDs[block.ToolUseID] {
					block.Content = []llm.ContentBlock{llm.TextBlock("[sms contents withheld from the transcript]")}
					continue
				}
				block.Text = smsredact.Redact(block.Text, secrets)
				block.Thinking = smsredact.Redact(block.Thinking, secrets)
				if len(block.Input) != 0 {
					block.Input = json.RawMessage(smsredact.RedactJSON(string(block.Input), secrets))
				}
			}
		}
		return out
	})
	t.Cleanup(func() { SetMessageRedactor(nil); SetStringRedactor(nil) })

	req := llm.CompletionRequest{Messages: []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "sms-call", Name: "sms_inbox", Input: json.RawMessage(`{"action":"list"}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "sms-call", Content: []llm.ContentBlock{llm.TextBlock(smsRawFixture)}}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			llm.TextBlock("Use code 482913 from +15551234567"),
			{Type: llm.BlockToolUse, ID: "type-call", Name: "mobile_type_keys", Input: json.RawMessage(`{"text":"482913"}`)},
		}},
	}}
	if got := withheldSecrets(req.Messages); !contains(got, "482913") {
		t.Fatalf("withheldSecrets missed SMS code: %v", got)
	}

	// Wire JSON escapes the body, including its quotes, newlines and HTML tags.
	wireObj := map[string]any{"messages": []any{
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "content": smsRawFixture}}},
		map[string]any{"role": "assistant", "content": "echo 482913 https://example.test/verify?token=abc123 +15551234567"},
	}}
	wireBytes, err := json.Marshal(wireObj)
	if err != nil {
		t.Fatal(err)
	}
	wire := string(wireBytes)
	if !strings.Contains(wire, `\u003c`) || !strings.Contains(wire, `482913`) {
		t.Fatalf("wire fixture is not escaped as expected: %s", wire)
	}
	_, capt := NewCapture(context.Background())
	capt.SetRequest(wire)
	respBody := capt.TeeResponse(200, io.NopCloser(strings.NewReader(wire)))
	_, _ = io.ReadAll(respBody)

	recorder := &Recorder{model: "m", prof: "p"}
	rec := recorder.buildRecord(req, "sess", "1", "worker", "{}", capt, time.Now(),
		"answer with 482913 and https://example.test/verify?token=abc123", "thinking 482913", llm.Usage{InputTokens: 1}, "stop",
		errors.New("upstream echoed 482913"))
	for name, field := range map[string]string{
		"RawRequest": rec.RawRequest, "RawResponse": rec.RawResponse,
		"ResponseBody": rec.ResponseBody, "Error": rec.Error,
	} {
		for _, leaked := range []string{"482913", "example.test/verify", "15551234567", "UNTRUSTED_TARGET_DATA"} {
			if strings.Contains(field, leaked) {
				t.Fatalf("%s kept SMS taint %q: %s", name, leaked, field)
			}
		}
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
