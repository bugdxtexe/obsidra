package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"obsidra-sdk/llm"
	"obsidra-sdk/permission"
)

// Deferred tools: a mechanism to keep a tool callable while withholding its schema
// from the model's tool list (saving context tokens). Only the tool NAME surfaces
// (via RenderDeferredToolsBlock, placed by the host in the cached system prompt).
// The model discovers a deferred tool's schema with SearchExtraTools, then invokes
// it with ExecuteExtraTool. Both access tools stay in the model's list (never
// deferred). See docs/mcp-deferred-tools-design.md.

// Fixed names of the two always-loaded access tools.
const (
	SearchExtraToolsName = "SearchExtraTools"
	ExecuteExtraToolName = "ExecuteExtraTool"
)

// UnlockSet is a session-scoped, concurrency-safe set of deferred-tool names that
// are currently callable via ExecuteExtraTool. Globally-available deferred tools
// are seeded at construction; skill-gated ones are added at runtime when their
// skill loads. Withholding the schema (deferred) is separate from gating the call
// (unlock): a name may be listed yet locked until its skill is invoked.
type UnlockSet struct {
	mu    sync.RWMutex
	names map[string]bool
}

// NewUnlockSet builds an unlock set seeded with the given tool names.
func NewUnlockSet(initial ...string) *UnlockSet {
	s := &UnlockSet{names: make(map[string]bool, len(initial))}
	for _, n := range initial {
		s.names[n] = true
	}
	return s
}

// Add unlocks the given tool names (idempotent).
func (s *UnlockSet) Add(names ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		s.names[n] = true
	}
}

// Has reports whether name is currently unlocked (callable).
func (s *UnlockSet) Has(name string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.names[name]
}

// List returns the unlocked names, sorted.
func (s *UnlockSet) List() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.names))
	for n := range s.names {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// PromoteSet is a session-scoped, concurrency-safe ordered set of deferred tool
// names that have been discovered (via SearchExtraTools or a failed wrapper
// call) and should be appended to the model's direct tool schema list on the
// next turn. Insertion order is preserved so appending newly promoted tools
// never reorders existing tool schemas (preserving provider KV-cache prefixes).
type PromoteSet struct {
	mu    sync.RWMutex
	names map[string]bool
	order []string
}

// NewPromoteSet returns an empty PromoteSet.
func NewPromoteSet(initial ...string) *PromoteSet {
	s := &PromoteSet{names: make(map[string]bool, len(initial))}
	s.Add(initial...)
	return s
}

// Add marks the given tool names as promoted (idempotent, preserves first-seen order).
func (s *PromoteSet) Add(names ...string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		if n == "" || s.names[n] {
			continue
		}
		s.names[n] = true
		s.order = append(s.order, n)
	}
}

// Has reports whether name has been promoted into the direct tool list.
func (s *PromoteSet) Has(name string) bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.names[name]
}

// List returns promoted tool names in insertion order.
func (s *PromoteSet) List() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, len(s.order))
	copy(out, s.order)
	return out
}

// RenderDeferredToolsBlock renders the <available-deferred-tools> block: the given
// tool names (one per line, sorted) plus the fixed usage instruction. Returns "" if
// names is empty. Hosts place this in the CACHED system-prompt prefix (a SystemPrompt
// segment before DynamicBoundary) — see design doc §2.1 / C1.
func RenderDeferredToolsBlock(names []string) string {
	if len(names) == 0 {
		return ""
	}
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	var b strings.Builder
	b.WriteString("<available-deferred-tools>\n")
	for _, n := range sorted {
		b.WriteString(n)
		b.WriteByte('\n')
	}
	b.WriteString("</available-deferred-tools>\n")
	b.WriteString("IMPORTANT: The tools listed above are deferred — they are NOT in your tool list yet. ")
	b.WriteString("To use one you MUST first discover it via " + SearchExtraToolsName +
		" (returns its schema and loads it into your tool list so you can call it directly by name on your next turn, or via " + ExecuteExtraToolName + ").\n")
	b.WriteString("Tool priority: use core tools for core tasks (e.g. bash/curl for HTTP); " +
		"only load a deferred tool when the task truly needs it.")
	return b.String()
}

// NewSearchExtraTools builds the always-loaded discovery tool without dynamic
// schema promotion (backwards-compatible wrapper).
func NewSearchExtraTools(reg *Registry, deferred []string) CoreTool {
	return NewSearchExtraToolsWithPromote(reg, deferred, nil, nil)
}

// NewSearchExtraToolsWithPromote builds the always-loaded discovery tool.
// deferred is the set of tool names whose schemas are withheld; when promoted
// is non-nil, every unlocked matched deferred tool is promoted so the harness
// appends its real flat schema to req.Tools on the next turn (eliminating
// nested ExecuteExtraTool wrapper-argument drops).
func NewSearchExtraToolsWithPromote(reg *Registry, deferred []string, unlock *UnlockSet, promoted *PromoteSet) CoreTool {
	deferredSet := make(map[string]bool, len(deferred))
	for _, n := range deferred {
		deferredSet[n] = true
	}
	ordered := append([]string(nil), deferred...)
	sort.Strings(ordered)
	return Build(Spec{
		Name: SearchExtraToolsName,
		Description: "Discover deferred tools (not in your tool list) and get their schemas, then invoke via " +
			ExecuteExtraToolName + ". Query forms: \"select:Name\" exact, \"select:A,B\" multiple, or free keywords to match name/description.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"query": map[string]any{
					"type":        "string",
					"description": "\"select:<name>\" exact (comma-separated for multiple), or keywords.",
				},
			},
			"required": []any{"query"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(_ context.Context, in json.RawMessage, _ *ToolContext) (Result, error) {
			var args struct {
				Query string `json:"query"`
			}
			_ = json.Unmarshal(in, &args)
			q := strings.TrimSpace(args.Query)
			if q == "" {
				return Errorf("Error: query is required"), nil
			}
			var matches []CoreTool
			seen := map[string]bool{}
			// Build searchable catalog covering deferred tools first, then any
			// directly-loaded tools in reg (excluding the meta tools themselves)
			// so searching for a direct tool like "android_stealth_browse" or
			// "http_request" returns its schema instead of claiming it doesn't exist.
			allSearchable := make([]string, 0, len(ordered)+16)
			allSearchable = append(allSearchable, ordered...)
			if reg != nil {
				var directNames []string
				for _, t := range reg.List() {
					n := t.Name()
					if deferredSet[n] || n == SearchExtraToolsName || n == ExecuteExtraToolName {
						continue
					}
					directNames = append(directNames, n)
				}
				sort.Strings(directNames)
				allSearchable = append(allSearchable, directNames...)
			}
			searchableSet := make(map[string]bool, len(allSearchable))
			for _, n := range allSearchable {
				searchableSet[n] = true
			}
			addByFullName := func(name string) {
				if seen[name] || !searchableSet[name] {
					return
				}
				if t, ok := reg.Get(name); ok {
					seen[name] = true
					matches = append(matches, t)
				}
			}
			// addByQuery resolves one query token: exact full-name first, then
			// case-insensitive suffix match against each searchable tool name so that
			// short MCP tool names like "list_projects" also find
			// "mcp__playwright__browser_navigate".
			addByQuery := func(token string) {
				token = strings.TrimSpace(token)
				if token == "" {
					return
				}
				// 1. exact match
				addByFullName(token)
				if seen[token] {
					return
				}
				// 2. suffix / substring match (case-insensitive) for short names
				lower := strings.ToLower(token)
				for _, name := range allSearchable {
					lname := strings.ToLower(name)
					// match if full name equals, ends with __token, or contains token
					if lname == lower ||
						strings.HasSuffix(lname, "__"+lower) ||
						strings.Contains(lname, lower) {
						addByFullName(name)
					}
				}
			}
			if strings.HasPrefix(q, "select:") {
				for _, part := range strings.Split(strings.TrimPrefix(q, "select:"), ",") {
					addByQuery(part)
				}
			} else {
				// Multi-token keyword search: every space-separated token must appear
				// in the normalised haystack (__ replaced by space for MCP tool names).
				tokens := strings.Fields(strings.ToLower(q))
				for _, name := range allSearchable {
					t, ok := reg.Get(name)
					if !ok {
						continue
					}
					// normalise __ → space so "playwright browser_navigate" finds
					// "mcp__playwright__browser_navigate".
					haystack := strings.ReplaceAll(
						strings.ToLower(t.Name()+" "+t.Description()), "__", " ")
					allMatch := true
					for _, tok := range tokens {
						if !strings.Contains(haystack, tok) {
							allMatch = false
							break
						}
					}
					if allMatch {
						addByFullName(name)
					}
				}
			}
			if len(matches) == 0 {
				return Text("No matching deferred tools for query: " + q), nil
			}
			var b strings.Builder
			if promoted != nil {
				fmt.Fprintf(&b, "Found %d tool(s). Unlocked tools are now loaded into your tool list — call them directly by name with flat arguments on your next turn (or via %s with params / params_json):\n",
					len(matches), ExecuteExtraToolName)
			} else {
				fmt.Fprintf(&b, "Found %d tool(s). Invoke deferred tools with %s({\"tool_name\":\"<name>\",\"params\":{...}}) (or call direct tools directly):\n",
					len(matches), ExecuteExtraToolName)
			}
			for _, t := range matches {
				schemaJSON, _ := json.Marshal(t.InputSchema())
				note := ""
				if !deferredSet[t.Name()] {
					note = " (already directly callable — call directly or via " + ExecuteExtraToolName + ")"
				} else if unlock != nil && !unlock.Has(t.Name()) {
					note = " (locked — load the skill that provides it first)"
				} else if promoted != nil {
					promoted.Add(t.Name())
					note = " (loaded into your tool list — call directly by name with flat arguments on your next turn)"
				}
				fmt.Fprintf(&b, "\n## %s%s\n%s\nparams schema: %s\n", t.Name(), note, t.Description(), string(schemaJSON))
			}
			return Text(b.String()), nil
		},
	})
}

// NewExecuteExtraTool builds the always-loaded invoker for deferred tools
// without dynamic promotion (backwards-compatible wrapper).
func NewExecuteExtraTool(reg *Registry, unlock *UnlockSet) CoreTool {
	return NewExecuteExtraToolWithPromote(reg, unlock, nil)
}

// NewExecuteExtraToolWithPromote builds the always-loaded invoker for deferred
// tools. It runs the named tool from reg, but only if it is currently in the
// unlock set. Schema is validated before the call. unlock may be nil (no
// gating). When promoted is non-nil and a wrapped call loses its params, the
// unlocked target tool is promoted into the direct tool list so the next turn
// can call it directly with flat arguments.
func NewExecuteExtraToolWithPromote(reg *Registry, unlock *UnlockSet, promoted *PromoteSet) CoreTool {
	return Build(Spec{
		Name: ExecuteExtraToolName,
		Description: "Invoke a deferred tool discovered via " + SearchExtraToolsName +
			". tool_name is the deferred tool's exact name; pass arguments in params (object) or params_json (JSON string).",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tool_name": map[string]any{
					"type":        "string",
					"description": "Exact name of the deferred tool (from " + SearchExtraToolsName + " / <available-deferred-tools>).",
				},
				"params": map[string]any{
					"type":                 "object",
					"additionalProperties": true,
					"description":          "Parameters for the tool, matching its schema.",
				},
				"params_json": map[string]any{
					"type":        "string",
					"description": "Alternative to params: JSON-encoded parameter object string (use if your tool caller drops nested objects).",
				},
			},
			"required": []any{"tool_name"},
		},
		// RawInput opts out of outer schema validation so Run can unwrap
		// stringified params (params="{\"k\":\"v\"}"), params_json, and
		// flat sibling keys before validating against the inner tool's schema.
		RawInput: true,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *ToolContext) (Result, error) {
			toolName, params, err := ResolveExtraToolParams(in)
			if err != nil {
				return Errorf("Error: " + err.Error()), nil
			}
			argsToolName := toolName
			t, ok := reg.Get(argsToolName)
			if !ok {
				return Errorf("Error: unknown tool " + argsToolName), nil
			}
			if unlock != nil && !unlock.Has(argsToolName) {
				return Errorf("Error: tool " + argsToolName +
					" is not unlocked in this session — load the skill that provides it first."), nil
			}
			paramsAbsent := len(params) == 0
			directHint := func() string {
				if promoted != nil {
					promoted.Add(argsToolName)
					return argsToolName + " is now loaded in your tool list — call " + argsToolName + " directly by name with flat arguments on your next turn (or pass params_json as a JSON string to " + ExecuteExtraToolName + ")"
				}
				return "call " + argsToolName + " directly by name with flat arguments or pass params_json as a JSON string to " + ExecuteExtraToolName
			}
			if paramsAbsent {
				if req, _ := t.InputSchema()["required"].([]any); len(req) > 0 {
					return Errorf("Error: invalid params for " + argsToolName + ": params arrived EMPTY (your wrapped call lost its arguments) — " + directHint()), nil
				}
				params = json.RawMessage("{}")
			}
			if err := ValidateInput(t.InputSchema(), params); err != nil {
				return Errorf("Error: invalid params for " + argsToolName + ": " + err.Error()), nil
			}
			result, callErr := t.Call(ctx, params, tc)
			if paramsAbsent && callErr == nil && result.IsError {
				hint := " (your wrapped call arrived without params — " + directHint() + ")"
				if len(result.Content) > 0 {
					result.Content[len(result.Content)-1].Text += hint
				} else {
					result.Content = append(result.Content, llm.ContentBlock{Type: "text", Text: strings.TrimSpace(hint)})
				}
			}
			return result, callErr
		},
	})
}

// ResolveExtraToolParams is the single resolver for an ExecuteExtraTool envelope:
// it returns the inner tool name and its resolved parameter object for every
// form the invoker accepts. Both deferred execution (above) and host policy
// gates (e.g. Obsidra's guard, which must judge the real call before it runs)
// call this, so the call the gate judged is exactly the call that executes.
// Guarding a narrower envelope than the executor accepts is a bypass: the
// params-as-string, params_json, and flat-sibling forms would run ungated.
//
// Accepted forms, in precedence order (see extractExtraToolParams):
//  1. {"tool_name":T,"params":{...}} (params may also be a JSON-encoded string);
//  2. {"tool_name":T,"params_json":"{...}"};
//  3. {"tool_name":T, ...flat sibling keys...} when params/params_json are absent.
//
// params is nil when the envelope carries no parameters at all (callers decide
// whether that is an error or {}). An error is returned when the payload is not
// a JSON object or tool_name is missing/not a string.
func ResolveExtraToolParams(rawIn json.RawMessage) (toolName string, params json.RawMessage, err error) {
	var args struct {
		ToolName   string          `json:"tool_name"`
		Params     json.RawMessage `json:"params"`
		ParamsJSON string          `json:"params_json"`
	}
	if err := json.Unmarshal(rawIn, &args); err != nil {
		return "", nil, fmt.Errorf("malformed deferred tool call: %w", err)
	}
	if args.ToolName == "" {
		return "", nil, fmt.Errorf("malformed deferred tool call: tool_name is required")
	}
	return args.ToolName, extractExtraToolParams(rawIn, args.Params, args.ParamsJSON), nil
}

// extractExtraToolParams resolves the inner tool's JSON object from ExecuteExtraTool
// input, tolerating the three common emission workarounds models use when a
// provider drops nested untyped objects:
//  1. params as an object (standard) or JSON-encoded string (unwrapped);
//  2. params_json as a JSON-encoded string;
//  3. flat sibling keys alongside tool_name when params/params_json are absent.
func extractExtraToolParams(rawIn, rawParams json.RawMessage, paramsJSON string) json.RawMessage {
	trimmed := strings.TrimSpace(string(rawParams))
	if trimmed != "" && trimmed != "null" {
		if strings.HasPrefix(trimmed, `"`) {
			var s string
			if json.Unmarshal([]byte(trimmed), &s) == nil {
				if st := strings.TrimSpace(s); st != "" && json.Valid([]byte(st)) {
					return json.RawMessage(st)
				}
			}
		}
		return json.RawMessage(trimmed)
	}
	if pj := strings.TrimSpace(paramsJSON); pj != "" {
		return json.RawMessage(pj)
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(rawIn, &top) == nil {
		delete(top, "tool_name")
		delete(top, "params")
		delete(top, "params_json")
		if len(top) > 0 {
			if b, err := json.Marshal(top); err == nil {
				return b
			}
		}
	}
	return nil
}
