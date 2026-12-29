package agent

import (
	"encoding/json"
)

const smsInboxToolName = "sms_inbox"
const smsTranscriptWithheld = "[sms contents withheld from the transcript]"
const smsCaptureWithheldBody = "[sms body withheld from activity trace]"
const smsCaptureWithheldOtp = "[otp candidate withheld from activity trace]"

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
