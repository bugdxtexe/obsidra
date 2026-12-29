package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/llm"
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
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "call-1", Name: smsInboxToolName, Input: json.RawMessage(`{"action":"list"}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "call-1", Content: []llm.ContentBlock{llm.TextBlock(testSMSToolJSON)}}}},
	}
	redacted := RedactAccountMessages(messages)
	var resultText string
	for _, msg := range redacted {
		for _, block := range msg.Content {
			if block.Type == llm.BlockToolResult {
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
}

func TestApprovalHistoryRedactsSMSCall(t *testing.T) {
	messages := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "call-1", Name: smsInboxToolName, Input: json.RawMessage(`{"action":"list"}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "call-1", Content: []llm.ContentBlock{llm.TextBlock(testSMSToolJSON)}}}},
	}
	entries := approvalHistory(messages)
	for _, e := range entries {
		if e.ToolUseID == "call-1" && strings.Contains(e.Text, "482913") {
			t.Fatalf("approval history leaked OTP: %q", e.Text)
		}
	}
}
