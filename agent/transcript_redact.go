package agent

import (
	"encoding/json"
	"sync"

	"obsidra-sdk/llm"
	"obsidra/smsredact"
)

// AccountTranscriptRedactor keeps revealed account credentials out of the durable
// conversation transcript.
//
// The live turn necessarily shows a `reveal` result to the model, but the transcript
// outlives the run and the task that revealed it: it is written to disk, exported with
// task archives, and read back by later agents. Path guards keep the file tools away
// from it, which stops the cross-task read; this stops the secret being at rest at all.
//
// The redactor is stateful because a tool result arrives in a different message from
// the call it answers: it remembers which tool_use ids were account calls, in the order
// the transcript writes them.
type AccountTranscriptRedactor struct {
	mu         sync.Mutex
	calls      map[string]bool
	smsCalls   map[string]bool
	smsSecrets map[string]bool
}

// NewAccountTranscriptRedactor returns a redactor for one session's transcript.
func NewAccountTranscriptRedactor() *AccountTranscriptRedactor {
	return &AccountTranscriptRedactor{calls: map[string]bool{}, smsCalls: map[string]bool{}, smsSecrets: map[string]bool{}}
}

// transcriptWithheld is what replaces a redacted account payload.
const transcriptWithheld = "[account credentials withheld from the transcript]"

// Redact rewrites one message in place. It is safe for concurrent use: the transcript
// store serializes appends, and the mutex keeps the id set consistent if that changes.
func (r *AccountTranscriptRedactor) Redact(message *llm.Message) {
	if r == nil || message == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range message.Content {
		block := &message.Content[i]
		switch block.Type {
		case llm.BlockToolUse:
			if block.Name == smsInboxToolName {
				r.smsCalls[block.ID] = true
				block.Input = json.RawMessage(smsToolInputCapture(string(block.Input)))
			} else if block.Name == accountToolName {
				r.calls[block.ID] = true
				// The input can carry a credential too: `import` takes a password and a
				// provider token. Keep the fields an audit needs, drop the rest.
				block.Input = accountToolAuditInput(block.Input)
			}
		case llm.BlockToolResult:
			if r.smsCalls[block.ToolUseID] {
				smsredact.RecordFromToolResultOutput(blocksText(block.Content), r.smsSecrets)
				block.Content = []llm.ContentBlock{llm.TextBlock(smsTranscriptWithheld)}
				block.IsError = false
			} else if r.calls[block.ToolUseID] {
				block.Content = []llm.ContentBlock{llm.TextBlock(transcriptWithheld)}
				block.IsError = false
			}
		}
	}
	scrubSMSBlocks(message.Content, r.smsSecrets)
}

// scrubSMSBlocks removes SMS taints from text, thinking, tool inputs and nested
// content. JSON inputs are rewritten structurally so the transcript stays valid
// JSON even when a code was passed to a follow-up tool.
func scrubSMSBlocks(blocks []llm.ContentBlock, secrets map[string]bool) {
	if len(secrets) == 0 {
		return
	}
	for i := range blocks {
		block := &blocks[i]
		block.Text = smsredact.Redact(block.Text, secrets)
		block.Thinking = smsredact.Redact(block.Thinking, secrets)
		if len(block.Input) != 0 {
			block.Input = json.RawMessage(smsredact.RedactJSON(string(block.Input), secrets))
		}
		if len(block.Content) != 0 {
			scrubSMSBlocks(block.Content, secrets)
		}
	}
}

// accountToolAuditInput reduces an account tool invocation to its non-secret fields:
// the action and the account id. Anything else the model passed (a password, a token,
// free text) is dropped rather than pattern-matched.
func accountToolAuditInput(input json.RawMessage) json.RawMessage {
	var parsed map[string]any
	if err := json.Unmarshal(input, &parsed); err != nil {
		return json.RawMessage(`{"redacted":true}`)
	}
	audit := map[string]any{"redacted": true}
	for _, key := range []string{"action", "id"} {
		if value, exists := parsed[key]; exists {
			if text, ok := value.(string); ok && text != "" {
				audit[key] = text
			}
		}
	}
	encoded, err := json.Marshal(audit)
	if err != nil {
		return json.RawMessage(`{"redacted":true}`)
	}
	return encoded
}

// RedactAccountMessages returns a copy of messages with account-tool payloads
// withheld. Unlike the stateful redactor used for the transcript, this rebuilds the
// account-call set from the list itself, which is what llm_records needs: each entry
// stores a whole request, so the history that identifies the calls is right there.
func RedactAccountMessages(messages []llm.Message) []llm.Message {
	if len(messages) == 0 {
		return messages
	}
	redactor := NewAccountTranscriptRedactor()
	out := make([]llm.Message, len(messages))
	for i := range messages {
		clone := messages[i]
		clone.Content = append([]llm.ContentBlock(nil), messages[i].Content...)
		redactor.Redact(&clone)
		out[i] = clone
	}
	return out
}
