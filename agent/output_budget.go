package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"obsidra-sdk/llm"
	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
)

// DefaultSinglePageToolBytes caps any single tool response injected into model
// context (~3K tokens) so a single verbose Bash/traffic/graph call cannot inflate
// every subsequent turn in steps × context. Full output is preserved byte-exact
// on disk in the intent's spill directory.
const DefaultSinglePageToolBytes = 12 * 1024

var safeSpillNameRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

// singlePageTool wraps an actool.CoreTool with two deterministic context-diet
// invariants:
//  1. Single-page ceiling with byte-exact spill-to-disk for oversized results.
//  2. Consecutive identical-result delta collapse for polling/read tools so
//     re-reading unchanged state costs ~25 tokens instead of thousands.
type singlePageTool struct {
	inner      actool.CoreTool
	spillDir   string
	maxBytes   int
	deltaGuard *deltaTracker
}

type deltaTracker struct {
	mu       sync.Mutex
	lastHash map[string]string // key = tool + "\x00" + canonicalInput
}

func newDeltaTracker() *deltaTracker {
	return &deltaTracker{lastHash: map[string]string{}}
}

func (d *deltaTracker) checkAndUpdate(toolName string, input json.RawMessage, outputHash string) bool {
	if d == nil || outputHash == "" {
		return false
	}
	key := toolName + "\x00" + strings.TrimSpace(string(input))
	d.mu.Lock()
	defer d.mu.Unlock()
	if prev, ok := d.lastHash[key]; ok && prev == outputHash {
		return true
	}
	d.lastHash[key] = outputHash
	return false
}

// isDeltaEligibleTool lists read/polling tools where an identical consecutive
// output for the exact same input carries zero new information.
func isDeltaEligibleTool(name string) bool {
	switch name {
	case "oob_hits", "traffic_search", "list_assets", "list_facts", "list_goals",
		"canonical_surface_matrix", "graph_overview", "js_inventory",
		"coverage_worklist", "authz_sweep_plan", "threat_model", "assumption_ledger",
		"hunt_memory", "recall_learnings", "get_worker_trace":
		return true
	}
	return false
}

// WrapSinglePageOutputBudget wraps a worker's tool list with single-page output
// capping (byte-exact spill to spillDir) and consecutive unchanged-poll delta collapse.
func WrapSinglePageOutputBudget(tools []actool.CoreTool, spillDir string, maxBytes int) []actool.CoreTool {
	if maxBytes <= 0 {
		maxBytes = DefaultSinglePageToolBytes
	}
	tracker := newDeltaTracker()
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		if t == nil {
			continue
		}
		out[i] = &singlePageTool{
			inner:      t,
			spillDir:   spillDir,
			maxBytes:   maxBytes,
			deltaGuard: tracker,
		}
	}
	return out
}

func (w *singlePageTool) Name() string                       { return w.inner.Name() }
func (w *singlePageTool) Description() string                { return w.inner.Description() }
func (w *singlePageTool) Prompt() string                     { return w.inner.Prompt() }
func (w *singlePageTool) InputSchema() map[string]any        { return w.inner.InputSchema() }
func (w *singlePageTool) IsReadOnly(in json.RawMessage) bool { return w.inner.IsReadOnly(in) }
func (w *singlePageTool) IsConcurrencySafe(in json.RawMessage) bool {
	return w.inner.IsConcurrencySafe(in)
}
func (w *singlePageTool) CheckPermissions(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
	return w.inner.CheckPermissions(ctx, in, pc)
}

// runeBoundaryHead clips s to at most n bytes without splitting a UTF-8
// rune (AG-16): byte-based truncation otherwise emitted invalid UTF-8 and
// mid-JSON fragments.
func runeBoundaryHead(s string, n int) string {
	if n >= len(s) {
		return s
	}
	head := s[:n]
	for len(head) > 0 && !utf8.ValidString(head) {
		head = head[:len(head)-1]
	}
	return head
}

// runeBoundaryTail keeps the last at most n bytes of s on a rune boundary.
func runeBoundaryTail(s string, n int) string {
	if n >= len(s) {
		return s
	}
	tail := s[len(s)-n:]
	for len(tail) > 0 && !utf8.ValidString(tail) {
		tail = tail[1:]
	}
	return tail
}

// withText replaces a result's text, preserving its error/extra annotations.
func withText(res actool.Result, text string) actool.Result {
	out := actool.Text(text)
	out.IsError = res.IsError
	out.Extra = res.Extra
	return out
}

func (w *singlePageTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := w.inner.Call(ctx, input, tc)
	if err != nil || len(res.Content) == 0 {
		return res, err
	}
	// Only transform pure text blocks (leave images/binary untouched).
	var combined strings.Builder
	textOnly := true
	for _, blk := range res.Content {
		if blk.Type != llm.BlockText {
			textOnly = false
			break
		}
		combined.WriteString(blk.Text)
	}
	if !textOnly {
		return res, nil
	}
	raw := combined.String()
	if len(raw) == 0 {
		return res, nil
	}

	sum := sha256.Sum256([]byte(raw))
	shortHash := hex.EncodeToString(sum[:6])

	// 1. Consecutive unchanged-poll delta collapse for eligible read/poll tools.
	// Error results skip the collapse (a repeating error can still be
	// changing underneath) but NOT the size budget below (AG-16).
	if !res.IsError && isDeltaEligibleTool(w.inner.Name()) && len(raw) > 256 {
		if w.deltaGuard.checkAndUpdate(w.inner.Name(), input, shortHash) {
			collapsed := fmt.Sprintf("[delta: unchanged since previous identical %s call (%d bytes, sha256=%s) — 0 new entries; do not re-poll without new target activity]",
				w.inner.Name(), len(raw), shortHash)
			return actool.Text(collapsed), nil
		}
	}

	// 2. Single-page ceiling with byte-exact spill-to-disk pointer.
	if len(raw) <= w.maxBytes {
		// Fence target/provider-controlled output, including errors from tools
		// whose error text can embed untrusted content (web_search, WebFetch).
		// Errors proven to be platform-only (traffic_get "no captured row") stay
		// readable as plain tool errors instead of looking like fetched content.
		if shouldFenceUntrustedResult(w.inner.Name(), res.IsError) {
			return withText(res, WrapUntrustedTargetData(w.inner.Name(), raw)), nil
		}
		return res, nil
	}
	spilled := SpillOversizedOutput(raw, w.spillDir, w.inner.Name(), shortHash, w.maxBytes)
	if shouldFenceUntrustedResult(w.inner.Name(), res.IsError) {
		spilled = WrapUntrustedTargetData(w.inner.Name(), spilled)
	}
	return withText(res, spilled), nil
}

// SpillOversizedOutput writes the complete byte-exact text to spillDir and returns
// a single-page head+tail summary carrying the exact file path and line count.
func SpillOversizedOutput(raw, spillDir, toolName, shortHash string, maxBytes int) string {
	if maxBytes < 2048 {
		maxBytes = 2048
	}
	safeTool := safeSpillNameRe.ReplaceAllString(toolName, "_")
	if safeTool == "" {
		safeTool = "tool"
	}
	if shortHash == "" {
		s := sha256.Sum256([]byte(raw))
		shortHash = hex.EncodeToString(s[:6])
	}
	spillNote := fmt.Sprintf("[output capped at %d bytes; original was %d bytes]", maxBytes, len(raw))
	if strings.TrimSpace(spillDir) != "" {
		fname := fmt.Sprintf("%s-%s.txt", safeTool, shortHash)
		fullPath := filepath.Join(spillDir, fname)
		// A failed spill must name the path and error (AG-16): silently
		// degrading to a bare cap note reads as clean truncation when the
		// full output was actually lost.
		switch err := spillErr(spillDir, fullPath, raw); {
		case err != nil:
			spillNote = fmt.Sprintf("[output capped at %d bytes; original was %d bytes; spill to %s failed: %v]", maxBytes, len(raw), fullPath, err)
		default:
			totalLines := strings.Count(raw, "\n") + 1
			spillNote = fmt.Sprintf("[single-page budget: full %d bytes (%d lines) saved byte-exact to %s — inspect slices with Read/grep instead of re-running]",
				len(raw), totalLines, fullPath)
		}
	}
	headLen := (maxBytes * 7) / 10
	tailLen := (maxBytes * 2) / 10
	if headLen+tailLen >= len(raw) {
		return raw
	}
	return runeBoundaryHead(raw, headLen) + "\n\n... " + spillNote + " ...\n\n" + runeBoundaryTail(raw, tailLen)
}

func spillErr(spillDir, fullPath, raw string) error {
	if err := os.MkdirAll(spillDir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(fullPath, []byte(raw), 0o600); err != nil {
		return err
	}
	inheritParentSandboxOwner(spillDir, fullPath)
	return nil
}
