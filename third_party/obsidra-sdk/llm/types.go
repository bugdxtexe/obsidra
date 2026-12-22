// Package llm defines a vendor-neutral message model and a pluggable Provider
// interface, with adapters that speak the Anthropic Messages API and the OpenAI
// Chat Completions API. The internal model mirrors Anthropic's content-block
// shape (the richer superset, including thinking and structured tool results);
// the OpenAI adapter translates at its boundary. This lets the harness be
// written once against a single representation while remaining compatible with
// any model reachable through either wire format.
package llm

import "encoding/json"

// Role identifies the author of a message.
type Role string

const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
)

// BlockType enumerates the kinds of content a message block may carry.
type BlockType string

const (
	BlockText       BlockType = "text"
	BlockThinking   BlockType = "thinking"
	BlockToolUse    BlockType = "tool_use"
	BlockToolResult BlockType = "tool_result"
)

// ContentBlock is one piece of message content. Which fields are populated
// depends on Type. This is the Anthropic content-block union.
type ContentBlock struct {
	Type BlockType `json:"type"`

	// Text block.
	Text string `json:"text,omitempty"`

	// Thinking block (extended thinking). Anthropic requires the field to be
	// named "thinking" (not "text") and requires "signature" when replaying
	// the block in multi-turn history.
	Thinking  string `json:"thinking,omitempty"`
	Signature string `json:"signature,omitempty"`
	// ThoughtSignature is Gemini's opaque per-tool-call token, present on a tool_use
	// block only when the model was reached through Gemini's OpenAI-compatible endpoint.
	// A Gemini thinking model requires it echoed back verbatim on the same tool call when
	// the turn is replayed, or the API rejects the request with "Function call is missing
	// a thought_signature in functionCall parts". The Anthropic wire must never carry it
	// (stripThoughtSignatures clears it), while OpenAI-compatible gateways replay it
	// unconditionally rather than sniffing for Google's host.
	ThoughtSignature string `json:"thought_signature,omitempty"`

	// ToolUse: a model request to invoke a tool.
	ID    string          `json:"id,omitempty"`
	Name  string          `json:"name,omitempty"`
	Input json.RawMessage `json:"input,omitempty"`

	// ToolResult: the outcome of a tool, fed back to the model.
	ToolUseID string         `json:"tool_use_id,omitempty"`
	Content   []ContentBlock `json:"content,omitempty"`
	IsError   bool           `json:"is_error,omitempty"`
}

// TextBlock builds a text content block.
func TextBlock(s string) ContentBlock { return ContentBlock{Type: BlockText, Text: s} }

// ToolResultText builds a tool_result block carrying a single text block.
func ToolResultText(toolUseID, text string, isError bool) ContentBlock {
	return ContentBlock{
		Type:      BlockToolResult,
		ToolUseID: toolUseID,
		Content:   []ContentBlock{TextBlock(text)},
		IsError:   isError,
	}
}

// Message is a single conversation turn.
type Message struct {
	Role    Role           `json:"role"`
	Content []ContentBlock `json:"content"`
}

// UserText builds a user message with one text block.
func UserText(s string) Message {
	return Message{Role: RoleUser, Content: []ContentBlock{TextBlock(s)}}
}

// ToolUses returns the tool_use blocks of a message.
func (m Message) ToolUses() []ContentBlock {
	var out []ContentBlock
	for _, b := range m.Content {
		if b.Type == BlockToolUse {
			out = append(out, b)
		}
	}
	return out
}

// Text concatenates all text blocks of a message.
func (m Message) Text() string {
	var s string
	for _, b := range m.Content {
		if b.Type == BlockText {
			s += b.Text
		}
	}
	return s
}

// Usage reports token accounting, including prompt-cache tokens (FR-03.8).
type Usage struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`

	// InputTokens INCLUDES the cached subset (OpenAI semantics: prompt_tokens covers
	// cached tokens, and cache_read reports how many of them were cached). A cost that
	// multiplies InputTokens by the full input rate therefore overcharges by the cached
	// share, which is most of the volume. Subtract CacheReadTokens before applying the
	// input rate.

	// Provider-reported billing metadata, when the provider sends it. A generation id lets
	// the host ask the provider what it actually charged; ActualModel is the model that
	// served the request (routers and aliases resolve to something else than requested);
	// CostUSD is the provider's own figure, nil when it does not report one.
	GenerationID string
	ActualModel  string
	CostUSD      *float64
}

// Add accumulates token counts from another Usage.
func (u *Usage) Add(o Usage) {
	u.InputTokens += o.InputTokens
	u.OutputTokens += o.OutputTokens
	u.CacheReadTokens += o.CacheReadTokens
	u.CacheWriteTokens += o.CacheWriteTokens
	// Billing metadata is reported once per call (usually on the final event) and is
	// not additive: keep the newest non-empty value, or folding the stream would throw
	// away the provider's own cost and force the host to estimate from a rate table.
	if o.CostUSD != nil {
		u.CostUSD = o.CostUSD
	}
	if o.GenerationID != "" {
		u.GenerationID = o.GenerationID
	}
	if o.ActualModel != "" {
		u.ActualModel = o.ActualModel
	}
}

// MergeEcho folds a usage report that ECHOES earlier fields rather than partitioning
// them. Anthropic reports input tokens on both message_start and message_delta, so Add
// double-counts the input side (and with it the cost of every streaming call); taking the
// max per echoed field keeps it exact for both the echo and the partition style, because
// only the output side is additive either way.
func (u *Usage) MergeEcho(o Usage) {
	u.OutputTokens += o.OutputTokens
	if o.InputTokens > u.InputTokens {
		u.InputTokens = o.InputTokens
	}
	if o.CacheReadTokens > u.CacheReadTokens {
		u.CacheReadTokens = o.CacheReadTokens
	}
	if o.CacheWriteTokens > u.CacheWriteTokens {
		u.CacheWriteTokens = o.CacheWriteTokens
	}
	// Billing metadata is reported once and is not additive: keep the newest non-empty
	// value so the provider's own cost survives folding the stream.
	if o.CostUSD != nil {
		u.CostUSD = o.CostUSD
	}
	if o.GenerationID != "" {
		u.GenerationID = o.GenerationID
	}
	if o.ActualModel != "" {
		u.ActualModel = o.ActualModel
	}
}

// ToolSchema is a tool definition exposed to the model.
type ToolSchema struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

// CompletionRequest is a single, provider-neutral model invocation.
type CompletionRequest struct {
	// System is the host-controlled system prompt, in segments. The SDK injects
	// no presets (design decision 1). Segments are joined with blank lines.
	System []string
	// DynamicBoundary is the index in System separating cacheable static prefix
	// from per-request dynamic content; providers may set a cache breakpoint
	// there (FR-02.2). 0 disables.
	DynamicBoundary int
	Messages        []Message
	Tools           []ToolSchema
	MaxTokens       int
	Temperature     *float64
	Stop            []string
	// Thinking overrides the provider's thinking mode for THIS request only:
	// "" inherits Config.ThinkingType; "enabled"/"disabled" force that mode.
	// Compaction's summary call sets "disabled" so the summarizer never spends
	// tokens on reasoning and never replays thinking blocks (which Anthropic
	// rejects when thinking is off).
	Thinking string
	// ReasoningEffort overrides Config.ReasoningEffort for THIS request only
	// (e.g. "low" for utility calls on a profile configured with "max").
	// "" inherits Config.ReasoningEffort. Unlike Thinking "disabled" - which on
	// the OpenAI Responses wire only OMITS the reasoning field, after which
	// Fireworks defaults to effort "high" and a reasoning model can spend the
	// whole output budget thinking without emitting text (llm_records 75506) -
	// an explicit override is sent as reasoning.effort / reasoning_effort.
	ReasoningEffort string
}
