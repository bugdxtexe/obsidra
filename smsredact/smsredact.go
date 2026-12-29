// Package smsredact derives durable-redaction taints from read-only SMS tool
// results. The live model turn still receives message text and codes, but any
// later echo, code typed into another tool, or JSON-escaped raw LLM wire copy
// must not survive in activity traces, transcripts, approval history or
// llm_records.
package smsredact

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"obsidra-sdk/llm"
)

const (
	toolName = "sms_inbox"
	// Marker is safe inside both plain text and JSON string values.
	Marker = "[sms content withheld]"
)

var smsURLRe = regexp.MustCompile(`https?://[^\s<>"']+`)

// SecretsFromMessages scans the live message history for sms_inbox results and
// returns the message text, OTP candidates, sender/recipient handles and URLs
// that must be scrubbed from durable stores.
func SecretsFromMessages(messages []llm.Message) map[string]bool {
	ids := map[string]bool{}
	for _, msg := range messages {
		for _, block := range msg.Content {
			if block.Type == llm.BlockToolUse && block.Name == toolName && block.ID != "" {
				ids[block.ID] = true
			}
		}
	}
	secrets := map[string]bool{}
	for _, msg := range messages {
		for _, block := range msg.Content {
			if block.Type == llm.BlockToolResult && ids[block.ToolUseID] {
				RecordFromToolResultOutput(blocksText(block.Content), secrets)
			}
		}
	}
	return secrets
}

// RecordFromToolResultOutput adds the sensitive values of one sms_inbox result
// to the taint set.
func RecordFromToolResultOutput(raw string, known map[string]bool) {
	for _, secret := range SecretsFromToolResultOutput(raw) {
		known[secret] = true
	}
}

// SecretsFromToolResultOutput parses one sms_inbox JSON result. It handles both
// list (messages[]) and get/wait (message) shapes and returns sorted values.
func SecretsFromToolResultOutput(raw string) []string {
	var value map[string]any
	if json.Unmarshal([]byte(raw), &value) != nil || value == nil {
		return nil
	}
	seen := map[string]bool{}
	add := func(text string) {
		text = strings.TrimSpace(text)
		if len([]rune(text)) < 4 || seen[text] || isWithheldPlaceholder(text) {
			return
		}
		seen[text] = true
	}
	var addMessage func(map[string]any)
	addMessage = func(message map[string]any) {
		if body, ok := message["body"].(string); ok {
			add(body)
			rawBody := unwrapTargetData(body)
			add(rawBody)
			for _, link := range smsURLRe.FindAllString(rawBody, -1) {
				add(strings.TrimRight(link, ".,;:!?"))
			}
		}
		if candidates, ok := message["otp_candidates"].([]any); ok {
			for _, candidate := range candidates {
				if code, ok := candidate.(string); ok {
					add(code)
				}
			}
		}
		for _, field := range []string{"sender", "recipient"} {
			if value, ok := message[field].(string); ok {
				add(value)
				add(unwrapTargetData(value))
			}
		}
	}
	if message, ok := value["message"].(map[string]any); ok {
		addMessage(message)
	}
	if messages, ok := value["messages"].([]any); ok {
		for _, item := range messages {
			if message, ok := item.(map[string]any); ok {
				addMessage(message)
			}
		}
	}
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

func isWithheldPlaceholder(text string) bool {
	switch text {
	case "[withheld]",
		"[sms content withheld]",
		"[sms body withheld from activity trace]",
		"[otp candidate withheld from activity trace]",
		"[sms contents withheld from the transcript]",
		"[sms output withheld from activity trace]":
		return true
	default:
		return false
	}
}

func unwrapTargetData(s string) string {
	trimmed := strings.TrimSpace(s)
	open := strings.Index(trimmed, "<UNTRUSTED_TARGET_DATA")
	if open < 0 {
		return trimmed
	}
	close := strings.LastIndex(strings.ToLower(trimmed), "</untrusted_target_data>")
	if close <= open {
		return ""
	}
	rest := trimmed[open:]
	nl := strings.IndexByte(rest, '\n')
	if nl < 0 {
		return ""
	}
	bodyStart := open + nl + 1
	if bodyStart >= close {
		return ""
	}
	return strings.TrimSpace(trimmed[bodyStart:close])
}

// JSONVariants returns a secret as written plus the escaped forms used inside
// raw JSON wire captures (both html-escaped, as encoding/json emits by default,
// and unescaped).
func JSONVariants(secret string) []string {
	if secret == "" {
		return nil
	}
	seen := map[string]bool{}
	var variants []string
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		variants = append(variants, s)
	}
	add(secret)
	if encoded, err := json.Marshal(secret); err == nil && len(encoded) >= 2 {
		add(string(encoded[1 : len(encoded)-1]))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(secret); err == nil {
		encoded := strings.TrimSuffix(buf.String(), "\n")
		if len(encoded) >= 2 && encoded[0] == '"' && encoded[len(encoded)-1] == '"' {
			add(encoded[1 : len(encoded)-1])
		}
	}
	return variants
}

// Redact replaces every tainted value (and its JSON-escaped forms) with Marker.
func Redact(text string, known map[string]bool) string {
	if text == "" || len(known) == 0 {
		return text
	}
	seen := map[string]bool{}
	var variants []string
	for secret := range known {
		for _, variant := range JSONVariants(secret) {
			if len([]rune(variant)) < 4 || seen[variant] {
				continue
			}
			seen[variant] = true
			variants = append(variants, variant)
		}
	}
	sort.Slice(variants, func(i, j int) bool {
		if len(variants[i]) != len(variants[j]) {
			return len(variants[i]) > len(variants[j])
		}
		return variants[i] < variants[j]
	})
	for _, variant := range variants {
		text = strings.ReplaceAll(text, variant, Marker)
	}
	return text
}

// RedactJSON scrubs string values in a JSON document while preserving valid
// JSON; malformed input falls back to plain text redaction.
func RedactJSON(raw string, known map[string]bool) string {
	if raw == "" || len(known) == 0 {
		return raw
	}
	var value any
	if json.Unmarshal([]byte(raw), &value) != nil {
		return Redact(raw, known)
	}
	var scrub func(any) any
	scrub = func(v any) any {
		switch current := v.(type) {
		case string:
			return Redact(current, known)
		case []any:
			for i := range current {
				current[i] = scrub(current[i])
			}
			return current
		case map[string]any:
			out := make(map[string]any, len(current))
			for key, child := range current {
				out[Redact(key, known)] = scrub(child)
			}
			return out
		default:
			return v
		}
	}
	value = scrub(value)
	encoded, err := json.Marshal(value)
	if err != nil {
		return Redact(raw, known)
	}
	return string(encoded)
}

func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, block := range blocks {
		if block.Text != "" {
			b.WriteString(block.Text)
		}
	}
	return b.String()
}
