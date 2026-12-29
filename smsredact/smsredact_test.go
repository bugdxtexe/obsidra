package smsredact

import (
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/llm"
)

const smsResultFixture = `{"action":"list","read_only":true,"messages":[{"message_id":"pho_msg_test","body":"<UNTRUSTED_TARGET_DATA source=\"sms_message:pho_msg_test\" risk=\"low\">\nVerify at https://example.test/verify?token=abc123 and use code 482913\n</UNTRUSTED_TARGET_DATA>","otp_candidates":["482913"],"body_sha256":"abc123","sender":"<UNTRUSTED_TARGET_DATA source=\"sms_sender:pho_msg_test\" risk=\"low\">\n+15551234567\n</UNTRUSTED_TARGET_DATA>","recipient":"<UNTRUSTED_TARGET_DATA source=\"sms_recipient:pho_msg_test\" risk=\"low\">\n+16063660099\n</UNTRUSTED_TARGET_DATA>"}]}`

func TestSecretsFromMessagesFindsBodyCodeSenderAndLink(t *testing.T) {
	messages := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "sms-1", Name: "sms_inbox", Input: json.RawMessage(`{"action":"list"}`)}}},
		{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "sms-1", Content: []llm.ContentBlock{llm.TextBlock(smsResultFixture)}}}},
	}
	secrets := SecretsFromMessages(messages)
	for _, want := range []string{"482913", "Verify at https://example.test/verify?token=abc123 and use code 482913", "https://example.test/verify?token=abc123", "+15551234567", "+16063660099"} {
		if !secrets[want] {
			t.Fatalf("taint set missing %q: %v", want, secrets)
		}
	}
	for _, leaked := range []string{"482913", "Verify at", "https://example.test/verify?token=abc123", "15551234567"} {
		if strings.Contains(Redact("echo "+smsResultFixture, secrets), leaked) {
			t.Fatalf("Redact leaked %q", leaked)
		}
	}
}

func TestRedactJSONPreservesValidityAndScrubsEscapedWire(t *testing.T) {
	secrets := map[string]bool{"482913": true}
	in := `{"action":"type","text":"482913","note":"code"}`
	out := RedactJSON(in, secrets)
	if strings.Contains(out, "482913") {
		t.Fatalf("RedactJSON leaked code: %s", out)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("RedactJSON emitted invalid JSON: %v (%s)", err, out)
	}
	if parsed["text"] != Marker {
		t.Fatalf("redacted field = %v", parsed["text"])
	}
	// Wire captures escape quotes and newlines; escaped body variants must match.
	bodySecret := "<UNTRUSTED_TARGET_DATA source=\"sms\">\nYour code is 482913\n</UNTRUSTED_TARGET_DATA>"
	wireEncoded, _ := json.Marshal(bodySecret)
	wire := `{"messages":[{"content":` + string(wireEncoded) + `}]}`
	redacted := Redact(wire, map[string]bool{bodySecret: true})
	if strings.Contains(redacted, "482913") || strings.Contains(redacted, "UNTRUSTED_TARGET_DATA") {
		t.Fatalf("escaped wire body survived redaction: %s", redacted)
	}
}

func TestSecretsFromToolResultIgnoresWithheldPlaceholders(t *testing.T) {
	placeholder := `{"messages":[{"body":"[sms body withheld from activity trace]","otp_candidates":["[otp candidate withheld from activity trace]"]}]}`
	if got := SecretsFromToolResultOutput(placeholder); len(got) != 0 {
		t.Fatalf("placeholder output produced taints: %v", got)
	}
}
