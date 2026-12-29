package agent

import (
	"encoding/json"

	"obsidra-sdk/llm"
	"obsidra/db"
	"obsidra/smsredact"
)

const smsInboxToolName = "sms_inbox"
const smsTranscriptWithheld = "[sms contents withheld from the transcript]"
const smsCaptureWithheldBody = "[sms body withheld from activity trace]"
const smsCaptureWithheldOtp = "[otp candidate withheld from activity trace]"
const smsCaptureWithheldFilter = "[sms search filter withheld from activity trace]"

// smsToolResultCapture returns the copy of an sms_inbox result safe for durable
// activity/audit storage: message bodies and extracted OTP candidates are
// replaced, while message ids/timestamps/hashes remain for traceability. The
// live model turn still receives the original tool result.
func smsToolResultCapture(rawOut string, isError bool) string {
	if isError {
		return rawOut
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(rawOut), &value); err != nil || value == nil {
		return `{"sms_tool_output":"` + "[sms output withheld from activity trace]" + `"}`
	}
	scrubMessage := func(m map[string]any) {
		if m == nil {
			return
		}
		if _, ok := m["body"]; ok {
			m["body"] = smsCaptureWithheldBody
		}
		if _, ok := m["otp_candidates"]; ok {
			m["otp_candidates"] = []string{smsCaptureWithheldOtp}
		}
	}
	if msg, ok := value["message"].(map[string]any); ok {
		scrubMessage(msg)
	}
	if msgs, ok := value["messages"].([]any); ok {
		for _, item := range msgs {
			if m, ok := item.(map[string]any); ok {
				scrubMessage(m)
			}
		}
	}
	out, err := json.Marshal(value)
	if err != nil {
		return `{"sms_tool_output":"[sms output withheld from activity trace]"}`
	}
	return string(out)
}

// smsToolInputCapture reduces an sms_inbox invocation to its non-content fields.
// Agents may pass an OTP or message text in body_contains (or a target number in
// sender_contains); those search terms must not reach durable traces/transcripts.
func smsToolInputCapture(rawInput string) string {
	var value map[string]any
	if err := json.Unmarshal([]byte(rawInput), &value); err != nil || value == nil {
		return `{"sms_tool_input":"[sms tool input withheld from activity trace]"}`
	}
	for _, key := range []string{"body_contains", "sender_contains"} {
		if _, ok := value[key]; ok {
			delete(value, key)
			value["filter_withheld"] = true
		}
	}
	if _, ok := value["filter_withheld"]; ok {
		value["filter_withheld"] = smsCaptureWithheldFilter
	}
	out, err := json.Marshal(value)
	if err != nil {
		return `{"sms_tool_input":"[sms tool input withheld from activity trace]"}`
	}
	return string(out)
}

// sanitizeSMSActivity scrubs SMS taints from every durable activity field,
// including text the model echoes and codes it passes to later tools.
func sanitizeSMSActivity(activity db.Activity, secrets map[string]bool) db.Activity {
	if len(secrets) == 0 {
		return activity
	}
	activity.Summary = smsredact.Redact(activity.Summary, secrets)
	activity.Detail = smsredact.Redact(activity.Detail, secrets)
	if len(activity.Metadata) != 0 {
		activity.Metadata = json.RawMessage(smsredact.RedactJSON(string(activity.Metadata), secrets))
	}
	return activity
}

// learnSMSSecrets seeds the taint set from an existing conversation, matching
// the account-secret seed so resumed sessions cannot echo an earlier SMS code.
func learnSMSSecrets(messages []llm.Message) map[string]bool {
	return smsredact.SecretsFromMessages(messages)
}
