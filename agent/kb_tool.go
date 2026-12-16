package agent

import (
	"context"
	"encoding/json"
	"strings"

	actool "obsidra-sdk/tool"

	"obsidra/db"
)

// Experiential KB tools (P1 port from sapper-v2's kb): agent-writable
// technique playbooks with two-stage retrieval. kb_search returns briefs
// only (title/description/tags/counts — never detail), kb_show fetches the
// full entry, kb_add records a newly learned technique so later tasks do
// not rediscover it. This complements hunt_memory (per-host outcome
// counters) and knowledge_lookup (stable taxonomy): the KB holds reusable
// HOW, hunt memory holds per-host priors, knowledge_lookup holds references.

// KBStore is the experiential playbook store a ToolSet can use.
type KBStore interface {
	SearchKBEntries(ctx context.Context, query, tag string, limit int) ([]db.KBBrief, error)
	GetKBEntry(ctx context.Context, id int64) (*db.KBEntry, error)
	AddKBEntry(ctx context.Context, e db.KBEntry) (int64, error)
}

// SetKB wires the experiential KB. Without it the kb tools are absent
// rather than empty (same contract as hunt memory).
func (t *ToolSet) SetKB(m KBStore) { t.kb = m }

// kbTools returns nil when the KB is not wired.
func (t *ToolSet) kbTools() []actool.CoreTool {
	if t.kb == nil || t.ts == nil {
		return nil
	}
	return []actool.CoreTool{t.kbSearchTool(), t.kbShowTool(), t.kbAddTool()}
}

func (t *ToolSet) kbSearchTool() actool.CoreTool {
	return t.readExpTool("kb_search",
		"Search the experiential playbook KB for reusable techniques before improvising. Returns briefs only (id, title, one-line description, tags, score) — call kb_show for the full detail and commands. Prefer it when a direction resembles a known technique class (ssrf, idor, xxe, jwt, sqli, xss, auth bypass); the KB also accumulates entries your own earlier tasks recorded. A good query names the mechanism, not the host.",
		obj(map[string]any{
			"query": str("keywords describing the technique/mechanism (required)"),
			"tag":   str("optional exact tag filter (web, ssrf, idor, authz, ...)"),
			"limit": intp("maximum briefs, default 5, max 20"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query string `json:"query"`
				Tag   string `json:"tag"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Query) == "" {
				return actool.Text(`{"error":"query is required"}`), nil
			}
			hits, err := t.kb.SearchKBEntries(ctx, a.Query, a.Tag, a.Limit)
			if err != nil {
				return actool.Text(`{"error":` + jsonString(err.Error()) + `}`), nil
			}
			// Usage ledger: record search hits (hashed query fingerprint, never raw
			// query text) when the KB store supports it; counters update atomically.
			if logger, ok := t.kb.(interface {
				RecordKBUsage(ctx context.Context, u db.KBUsage) (db.KBUsage, error)
			}); ok {
				for _, h := range hits {
					_, _ = logger.RecordKBUsage(ctx, db.KBUsage{
						KBID: h.ID, TaskID: t.taskID, ExplorationID: t.ts.ID(), AgentKey: t.worker,
						EventKind: "search_hit", QueryFingerprint: db.KBQueryFingerprint(a.Query), Score: h.Score,
					})
				}
			}
			out := map[string]any{"query": strings.TrimSpace(a.Query), "count": len(hits), "entries": hits}
			if len(hits) == 0 {
				out["note"] = "no KB entry matched; if you learn a reusable technique on this task, record it with kb_add"
			}
			raw, _ := json.Marshal(out)
			return actool.Text(string(raw)), nil
		})
}

func (t *ToolSet) kbShowTool() actool.CoreTool {
	return t.readExpTool("kb_show",
		"Fetch one KB entry in full (detail + example commands) by the id from kb_search. Use the detail to execute the technique faithfully instead of improvising parameters from the brief.",
		obj(map[string]any{
			"id": intp("KB entry id from kb_search (required)"),
		}, "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID int64 `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			if a.ID <= 0 {
				return actool.Text(`{"error":"id is required"}`), nil
			}
			e, err := t.kb.GetKBEntry(ctx, a.ID)
			if err != nil {
				return actool.Text(`{"error":` + jsonString(err.Error()) + `}`), nil
			}
			if e == nil || e.Status == "retired" {
				// F13: retired entries are not served by id (history remains in DB).
				return actool.Text(`{"error":"kb entry not found"}`), nil
			}
			raw, _ := json.Marshal(e)
			return actool.Text(string(raw)), nil
		})
}

func (t *ToolSet) kbAddTool() actool.CoreTool {
	return t.writeExpTool("kb_add",
		"Record a reusable technique you just learned or proved on this task so future tasks (any host) can reuse it. Write for a stranger: title naming the mechanism, one-line description, detail with the exact confirmation discipline (baseline vs proof, what counts as evidence), and example commands when safe. Titles are append-only — if the title already exists, search first and add a distinct angle instead of overwriting. Do not record host-specific facts (those belong in hunt memory / findings) or secrets.",
		obj(map[string]any{
			"title":       str("short technique name (required, unique)"),
			"description": str("one-line summary of when to use it (required)"),
			"detail":      str("full technique: steps, confirmation discipline, caveats (required)"),
			"commands":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional example commands with placeholders, never real secrets"},
			"tags":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "lowercase tags, e.g. [\"web\",\"ssrf\",\"oob\"]"},
			"source":      str("optional provenance (default: agent:<worker>)"),
		}, "title", "description", "detail"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Title       string   `json:"title"`
				Description string   `json:"description"`
				Detail      string   `json:"detail"`
				Commands    []string `json:"commands"`
				Tags        []string `json:"tags"`
				Source      string   `json:"source"`
			}
			_ = json.Unmarshal(in, &a)
			source := strings.TrimSpace(a.Source)
			if source == "" {
				source = "agent:" + t.worker
			}
			id, err := t.kb.AddKBEntry(ctx, db.KBEntry{
				Title: a.Title, Description: a.Description, Detail: a.Detail,
				Commands: a.Commands, Tags: a.Tags, Source: source, TaskID: t.taskID,
			})
			if err != nil {
				return actool.Text(`{"error":` + jsonString(err.Error()) + `}`), nil
			}
			raw, _ := json.Marshal(map[string]any{"id": id, "title": strings.TrimSpace(a.Title), "recorded": true})
			return actool.Text(string(raw)), nil
		})
}
