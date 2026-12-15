package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestAuthorizationMetadataNamesCredentialReveal: the approval card and the
// auto-approve gate must be able to tell a plain get from a password reveal.
func TestAuthorizationMetadataNamesCredentialReveal(t *testing.T) {
	raw := accountToolAuthorizationMetadata(accountToolInput{Action: "get", ID: "acct-1", Reveal: true})
	if !strings.Contains(string(raw), `"reveal":true`) {
		t.Fatalf("metadata does not carry reveal: %s", raw)
	}
	plain := accountToolAuthorizationMetadata(accountToolInput{Action: "get", ID: "acct-1"})
	var decoded map[string]any
	if err := json.Unmarshal(plain, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, present := decoded["reveal"]; present {
		t.Fatalf("plain get metadata must not claim a reveal: %s", plain)
	}
}

func TestAccountToolErrorResultKeepsRedactedMessage(t *testing.T) {
	input := json.RawMessage(`{"action":"register","host":"target.example","role":"buyer"}`)
	known := map[string]bool{}
	recordAccountSecrets([]byte(`{"session_cookie":"super-secret-session-value-123","password":"hunter2-password"}`), known)
	errText := `obsidra_test_account: registration cooldown active for 55s on target.example (cookie=super-secret-session-value-123, password=hunter2-password)`
	got := accountToolResultCapture(input, errText, true, known)
	if !strings.Contains(got, "registration cooldown active") || !strings.Contains(got, "target.example") {
		t.Fatalf("error message lost from account tool capture: %q", got)
	}
	if strings.Contains(got, "super-secret-session-value-123") || strings.Contains(got, "hunter2-password") {
		t.Fatalf("account error capture leaked secret: %q", got)
	}
	if strings.Contains(got, `"action":"register"`) && !strings.Contains(got, "cooldown") {
		t.Fatalf("error capture fell back to input echo: %q", got)
	}
	// Successful outputs remain secret-free metadata, never the cookie body.
	okOut := accountToolResultCapture(input, `{"session_cookie":"super-secret-session-value-123"}`, false, known)
	if strings.Contains(okOut, "super-secret-session-value-123") || !strings.Contains(okOut, `"action":"register"`) {
		t.Fatalf("successful account capture wrong: %q", okOut)
	}
}
