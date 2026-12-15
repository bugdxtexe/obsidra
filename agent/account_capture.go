package agent

import (
	"encoding/json"
	"sort"
	"strings"

	"obsidra/db"
)

const (
	accountRevealNotRecorded = "OBSIDRA_TEST_ACCOUNT_REVEAL_NOT_RECORDED"
	accountSecretNotRecorded = "[OBSIDRA_TEST_ACCOUNT_SECRET_NOT_RECORDED]"
)

type accountActivityMetadata struct {
	Action     string `json:"action,omitempty"`
	ID         string `json:"id,omitempty"`
	Host       string `json:"host,omitempty"`
	Owner      string `json:"owner,omitempty"`
	Reveal     bool   `json:"reveal,omitempty"` // credential disclosure: lets the approval gate and card name it
	Disclosure string `json:"disclosure,omitempty"`
}

func accountToolMetadata(in accountToolInput) accountActivityMetadata {
	host, _ := accountToolHost(in)
	return accountActivityMetadata{Action: in.Action, ID: in.ID, Host: host, Owner: in.Owner, Reveal: in.Reveal}
}

// These metadata bytes are shared by capture correlation and the independent
// account approval workflow. No request or response secret is ever included.
func accountToolAuthorizationMetadata(in accountToolInput) json.RawMessage {
	metadata, _ := json.Marshal(accountToolMetadata(in))
	return metadata
}

func accountToolCaptureInput(raw json.RawMessage) string {
	var in accountToolInput
	if json.Unmarshal(raw, &in) != nil {
		encoded, _ := json.Marshal(accountActivityMetadata{Disclosure: "invalid account input withheld"})
		return string(encoded)
	}
	return string(accountToolAuthorizationMetadata(in))
}

func accountToolCaptureOutput(input json.RawMessage) string {
	var in accountToolInput
	_ = json.Unmarshal(input, &in)
	metadata := accountToolMetadata(in)
	if in.Reveal {
		metadata.Disclosure = accountRevealNotRecorded
	}
	encoded, _ := json.Marshal(metadata)
	return string(encoded)
}

// accountToolResultCapture is the activity-capture view of one account tool
// result. Successful outputs stay secret-free metadata (never the session
// cookie), but an error result must keep its redacted error message: replacing
// every failed call with an echo of its input made 22.7% tool errors invisible
// in the transcript ("{"action":"register","host":"..."}").
func accountToolResultCapture(input json.RawMessage, rawOut string, isError bool, known map[string]bool) string {
	if !isError {
		return accountToolCaptureOutput(input)
	}
	out := redactAccountSecrets(rawOut, known)
	if strings.TrimSpace(out) == "" {
		return `{"error":"account tool failed without a message"}`
	}
	return out
}

// collectAccountSecrets recognizes credential and verification fields
// structurally, including nested account/accounts and verification envelopes.
func collectAccountSecrets(raw []byte) []string {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return nil
	}
	seen := map[string]bool{}
	var walk func(any, string)
	walk = func(candidate any, parent string) {
		switch current := candidate.(type) {
		case map[string]any:
			for key, child := range current {
				lower := strings.ToLower(key)
				if text, ok := child.(string); ok && text != "" &&
					(lower == "password" || lower == "provider_token" ||
						lower == "session_cookie" || lower == "session_auth_header" || lower == "session_csrf_token" ||
						(parent == "verification" && (lower == "value" || lower == "link"))) {
					seen[text] = true
				}
				walk(child, lower)
			}
		case []any:
			for _, child := range current {
				walk(child, parent)
			}
		}
	}
	walk(value, "")
	out := make([]string, 0, len(seen))
	for secret := range seen {
		out = append(out, secret)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func redactAccountSecrets(text string, secrets map[string]bool) string {
	if text == "" || len(secrets) == 0 {
		return text
	}
	ordered := make([]string, 0, len(secrets))
	for secret := range secrets {
		if secret != "" {
			ordered = append(ordered, secret)
		}
	}
	sort.Slice(ordered, func(i, j int) bool {
		if len(ordered[i]) != len(ordered[j]) {
			return len(ordered[i]) > len(ordered[j])
		}
		return ordered[i] < ordered[j]
	})
	for _, secret := range ordered {
		text = strings.ReplaceAll(text, secret, accountSecretNotRecorded)
	}
	return text
}

func recordAccountSecrets(raw []byte, known map[string]bool) {
	for _, secret := range collectAccountSecrets(raw) {
		known[secret] = true
	}
}

func sanitizeAccountActivity(activity db.Activity, known map[string]bool) db.Activity {
	activity.Summary = redactAccountSecrets(activity.Summary, known)
	activity.Detail = redactAccountSecrets(activity.Detail, known)
	if len(activity.Metadata) != 0 {
		activity.Metadata = json.RawMessage(redactAccountSecrets(string(activity.Metadata), known))
	}
	return activity
}
