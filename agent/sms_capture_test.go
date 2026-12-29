package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	"obsidra/db"
	"obsidra/smsredact"
)

const testSMSToolJSON = `{"action":"list","read_only":true,"messages":[{"message_id":"pho_msg_test","body":"<UNTRUSTED_TARGET_DATA source=\"sms_message:pho_msg_test\" risk=\"low\">\nYour code is 482913\n</UNTRUSTED_TARGET_DATA>","otp_candidates":["482913"],"body_sha256":"abc123","sender":"+15551234567"}]}`

func TestSMSToolResultCaptureRedactsBodyAndOTP(t *testing.T) {
	got := smsToolResultCapture(testSMSToolJSON, false)
	if strings.Contains(got, "482913") {
		t.Fatalf("activity capture leaked OTP: %s", got)
	}
	if strings.Contains(got, "Your code") {
		t.Fatalf("activity capture leaked SMS body: %s", got)
	}
	var parsed struct {
		Messages []struct {
			MessageID  string   `json:"message_id"`
			Body       string   `json:"body"`
			OTP        []string `json:"otp_candidates"`
			BodySHA256 string   `json:"body_sha256"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("captured result is not JSON: %v (%s)", err, got)
	}
	if len(parsed.Messages) != 1 || parsed.Messages[0].MessageID != "pho_msg_test" || parsed.Messages[0].BodySHA256 != "abc123" {
		t.Fatalf("capture lost trace metadata: %s", got)
	}
	if parsed.Messages[0].Body != smsCaptureWithheldBody || len(parsed.Messages[0].OTP) != 1 || parsed.Messages[0].OTP[0] != smsCaptureWithheldOtp {
		t.Fatalf("capture replacements = %+v", parsed.Messages[0])
	}
	// An error result is passed through unchanged (no body there).
	if gotErr := smsToolResultCapture("sms_inbox sync failed: HTTP 401", true); gotErr != "sms_inbox sync failed: HTTP 401" {
		t.Fatalf("error capture changed: %q", gotErr)
	}
}

func TestTranscriptWithholdsSMSToolResults(t *testing.T) {
	messages := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "call-1", Name: smsInboxToolName, Input: json.RawMessage(`{"action":"list","body_contains":"482913","sender_contains":"+15551234567"}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "call-1", Content: []llm.ContentBlock{llm.TextBlock(testSMSToolJSON)}}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			llm.TextBlock("I see code 482913 from +15551234567"),
			{Type: llm.BlockThinking, Thinking: "The code is 482913, type it next"},
			{Type: llm.BlockToolUse, ID: "call-2", Name: "mobile_type_keys", Input: json.RawMessage(`{"text":"482913","note":"482913"}`)},
		}},
	}
	redacted := RedactAccountMessages(messages)
	var resultText string
	var inputText string
	var echoText string
	var typedInput string
	for _, msg := range redacted {
		for _, block := range msg.Content {
			if block.Type == llm.BlockToolUse {
				if block.ID == "call-1" {
					inputText = string(block.Input)
				} else if block.ID == "call-2" {
					typedInput = string(block.Input)
				}
			} else if block.Type == llm.BlockThinking {
				echoText += block.Thinking
			} else if block.Type == llm.BlockText {
				echoText += block.Text
			} else if block.Type == llm.BlockToolResult {
				resultText = blocksText(block.Content)
			}
		}
	}
	if resultText != smsTranscriptWithheld {
		t.Fatalf("transcript result = %q, want withheld", resultText)
	}
	if strings.Contains(resultText, "482913") {
		t.Fatalf("transcript leaked OTP: %q", resultText)
	}
	if strings.Contains(inputText, "482913") || strings.Contains(inputText, "15551234567") {
		t.Fatalf("transcript leaked SMS filter input: %q", inputText)
	}
	if !strings.Contains(inputText, smsCaptureWithheldFilter) {
		t.Fatalf("transcript input did not record withheld filter: %q", inputText)
	}
	if strings.Contains(echoText, "482913") || strings.Contains(echoText, "15551234567") {
		t.Fatalf("transcript leaked SMS echo/thinking: %q", echoText)
	}
	if strings.Contains(typedInput, "482913") {
		t.Fatalf("transcript leaked code typed into follow-up tool: %q", typedInput)
	}
	var typed map[string]any
	if err := json.Unmarshal([]byte(typedInput), &typed); err != nil {
		t.Fatalf("follow-up tool input is invalid JSON: %v (%s)", err, typedInput)
	}
}

func TestApprovalHistoryRedactsSMSCall(t *testing.T) {
	messages := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "call-1", Name: smsInboxToolName, Input: json.RawMessage(`{"action":"list","body_contains":"482913"}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "call-1", Content: []llm.ContentBlock{llm.TextBlock(testSMSToolJSON)}}}},
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			llm.TextBlock("Use code 482913"),
			{Type: llm.BlockToolUse, ID: "call-2", Name: "mobile_type_keys", Input: json.RawMessage(`{"text":"482913"}`)},
		}},
	}
	entries := approvalHistory(messages)
	var typed string
	for _, e := range entries {
		if strings.Contains(e.Text, "482913") || strings.Contains(e.Text, "15551234567") {
			t.Fatalf("approval history leaked OTP: %q", e.Text)
		}
		if e.ToolUseID == "call-2" {
			typed = e.Text
		}
	}
	if !strings.Contains(typed, smsredact.Marker) {
		t.Fatalf("approval follow-up input was not tainted: %q", typed)
	}
}

func TestSMSToolInputCaptureWithholdsFiltersAndKeepsRoutingFields(t *testing.T) {
	got := smsToolInputCapture(`{"action":"wait","account_id":3,"body_contains":"482913","sender_contains":"+15551234567","wait_seconds":20}`)
	for _, leak := range []string{"482913", "15551234567"} {
		if strings.Contains(got, leak) {
			t.Fatalf("input capture leaked %q: %s", leak, got)
		}
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("input capture is not JSON: %v (%s)", err, got)
	}
	if parsed["action"] != "wait" || parsed["account_id"] != float64(3) || parsed["filter_withheld"] != smsCaptureWithheldFilter {
		t.Fatalf("input capture fields = %v", parsed)
	}
	if got := smsToolInputCapture("not json 482913"); strings.Contains(got, "482913") {
		t.Fatalf("malformed input capture leaked content: %s", got)
	}
}

func TestSanitizeSMSActivityScrubsModelEchoAndTypedCodeMetadata(t *testing.T) {
	messages := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "call-1", Name: smsInboxToolName, Input: json.RawMessage(`{"action":"list"}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "call-1", Content: []llm.ContentBlock{llm.TextBlock(testSMSToolJSON)}}}},
	}
	secrets := learnSMSSecrets(messages)
	activity := db.Activity{
		Summary:  "entering 482913 from +15551234567",
		Detail:   `{"action":"type","text":"482913"}`,
		Metadata: json.RawMessage(`{"note":"482913"}`),
	}
	got := sanitizeSMSActivity(activity, secrets)
	encoded, _ := json.Marshal(got)
	for _, leaked := range []string{"482913", "15551234567"} {
		if strings.Contains(string(encoded), leaked) {
			t.Fatalf("activity sanitizer leaked %q: %s", leaked, encoded)
		}
	}
	var metadata map[string]any
	if err := json.Unmarshal(got.Metadata, &metadata); err != nil {
		t.Fatalf("sanitized metadata is invalid JSON: %v (%s)", err, got.Metadata)
	}
}
