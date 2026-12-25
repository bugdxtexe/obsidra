package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// thread_index is a read model over existing research ledgers: one compact row
// per open hypothesis, open/running intent, open triage-feedback item, and
// recorded lead. It is deliberately not another write ledger — thread_detail
// resolves the source record on demand.
func (t *ToolSet) threadIndex() actool.CoreTool {
	return t.readExpTool("thread_index",
		"Compact research thread index projected from existing state: one row per open hypothesis, open/running intent, open triage feedback and recorded lead, with status, question, next_action, evidence_refs and reopen_condition. Use this before drilling into raw graph/traces; call thread_detail(id) for the source record.",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			return jsonResult(t.threadIndexData())
		})
}

func (t *ToolSet) threadDetail() actool.CoreTool {
	return t.readExpTool("thread_detail",
		"Resolve one research thread id from thread_index (hypothesis:<id>, intent:<id>, triage:<finding_id>, lead:<fact_id>) to its source record and structured claim/evidence fields.",
		obj(map[string]any{
			"id": str("thread id from thread_index, e.g. hypothesis:12, intent:34, triage:56, lead:78"),
		}, "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t == nil || t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("thread_detail needs a task context"), nil
			}
			var a struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.ID) == "" {
				return actool.Errorf("id is required (e.g. hypothesis:12, intent:34, triage:56, lead:78)"), nil
			}
			kind, rawID, ok := strings.Cut(strings.TrimSpace(a.ID), ":")
			if !ok {
				return actool.Errorf("id must be kind:number (hypothesis|intent|triage|lead)"), nil
			}
			id, err := strconv.ParseInt(strings.TrimSpace(rawID), 10, 64)
			if err != nil || id <= 0 {
				return actool.Errorf("invalid thread numeric id"), nil
			}
			switch kind {
			case "hypothesis":
				h, err := t.ts.DB().GetHypothesisForTask(ctx, t.taskID, id)
				if err != nil {
					return actool.Errorf("hypothesis not found: " + err.Error()), nil
				}
				return jsonResult(map[string]any{"id": a.ID, "kind": "hypothesis", "hypothesis": h})
			case "triage":
				f, err := t.ts.DB().GetFinding(id)
				if err != nil || f == nil {
					return actool.Errorf("finding not found"), nil
				}
				if f.TaskID != nil && *f.TaskID != t.taskID {
					return actool.Errorf("finding belongs to another task"), nil
				}
				out := map[string]any{
					"id": a.ID, "kind": "triage_feedback", "finding_id": f.ID,
					"status": f.Status, "summary": f.Summary, "evidence": f.Evidence,
					"report": f.Report, "missing_evidence": f.MissingEvidence,
				}
				if f.NodeID != nil {
					if node, nerr := t.ts.GetNode(*f.NodeID); nerr == nil && node != nil {
						var payload map[string]any
						if json.Unmarshal(node.Payload, &payload) == nil {
							if claim, ok := payload["claim"]; ok {
								out["claim"] = claim
							}
						}
					}
				}
				if hints := t.allNodesOfKind(db.KindHint); len(hints) > 0 {
					for _, fb := range t.triageFeedbackEntries(hints) {
						if payloadInt64(fb["finding_id"]) == f.ID {
							out["feedback"] = fb
							break
						}
					}
				}
				return jsonResult(out)
			case "intent", "lead", "fact":
				node, err := t.ts.GetNode(id)
				if err != nil || node == nil {
					return actool.Errorf("thread source node not found"), nil
				}
				if kind == "intent" && node.Kind != db.KindIntent {
					return actool.Errorf("thread id is not an intent"), nil
				}
				if kind == "lead" && node.Kind != db.KindFact {
					return actool.Errorf("thread id is not a lead fact"), nil
				}
				return jsonResult(map[string]any{
					"id": a.ID, "kind": kind, "node_id": node.ID, "state": node.State,
					"payload": json.RawMessage(node.Payload),
				})
			default:
				return actool.Errorf(fmt.Sprintf("unknown thread kind %q (want hypothesis|intent|triage|lead)", kind)), nil
			}
		})
}

func (t *ToolSet) threadIndexData() map[string]any {
	out := map[string]any{
		"threads": []map[string]any{}, "thread_count": 0,
		"counts": map[string]int{},
		"note":   "One row per open thread projected from existing ledgers; use thread_detail(id) for the source record and evidence.",
	}
	if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return out
	}
	ctx := context.Background()
	var threads []map[string]any
	counts := map[string]int{}
	add := func(kind string, row map[string]any) {
		counts[kind]++
		threads = append(threads, row)
	}
	// Open triage feedback first: it is the triager's explicit next-test request.
	if hints := t.allNodesOfKind(db.KindHint); len(hints) > 0 {
		for _, fb := range t.triageFeedbackEntries(hints) {
			if disp, _ := fb["disposition"].(string); disp != "" && disp != "open" {
				continue
			}
			fid := payloadInt64(fb["finding_id"])
			next, _ := fb["suggested_next_test"].(string)
			if strings.TrimSpace(next) == "" {
				if miss, ok := fb["missing_evidence"]; ok {
					b, _ := json.Marshal(miss)
					next = "provide: " + string(b)
				}
			}
			if strings.TrimSpace(next) == "" {
				next = "resolve triage feedback on the finding"
			}
			verdict, _ := fb["verdict"].(string)
			add("triage_feedback", map[string]any{
				"id": fmt.Sprintf("triage:%d", fid), "kind": "triage_feedback",
				"status": verdict, "question": fmt.Sprintf("Resolve triage feedback on finding #%d", fid),
				"next_action": next, "evidence_refs": []string{fmt.Sprintf("finding:%d", fid)},
				"reopen_condition": "",
			})
		}
	}
	// Recorded leads not yet derived into an intent.
	if facts := t.allNodesOfKind(db.KindFact); len(facts) > 0 {
		derivedFrom := map[int64]bool{}
		if edges, eerr := t.ts.Edges(5000); eerr == nil {
			for _, e := range edges {
				if e.Rel == db.RelDerivedFrom || e.Rel == db.RelSpawns {
					derivedFrom[e.From] = true
				}
			}
		}
		for _, l := range leadFacts(facts, derivedFrom) {
			fid := payloadInt64(l["fact_id"])
			summary, _ := l["summary"].(string)
			add("lead", map[string]any{
				"id": fmt.Sprintf("lead:%d", fid), "kind": "lead", "status": "open",
				"question":      clipCoverageRunes(summary, 320),
				"next_action":   "dispatch one bounded intent with parent_ids=[fact_id], or record why it is dismissed",
				"evidence_refs": []string{fmt.Sprintf("fact:%d", fid)}, "reopen_condition": "",
			})
		}
	}
	// Open hypotheses.
	if hyps, err := t.ts.DB().TaskHypotheses(ctx, t.taskID, 100); err == nil {
		for _, h := range hyps {
			if h.State == "refuted" || h.State == "blocked" || h.State == "confirmed" {
				continue
			}
			refs := []string{}
			if h.PreconditionExchangeID != "" {
				refs = append(refs, "exchange:"+h.PreconditionExchangeID)
			}
			if h.RouteID != nil {
				refs = append(refs, fmt.Sprintf("route:%d", *h.RouteID))
			}
			if h.InputID != nil {
				refs = append(refs, fmt.Sprintf("input:%d", *h.InputID))
			}
			reopen := strings.TrimSpace(h.Falsifier)
			if reopen == "" {
				reopen = strings.TrimSpace(h.ReopenReason)
			}
			add("hypothesis", map[string]any{
				"id": fmt.Sprintf("hypothesis:%d", h.ID), "kind": "hypothesis",
				"status": h.State, "class": h.VulnClass,
				"question":      clipCoverageRunes(h.ClaimSummary, 320),
				"next_action":   "test/prove the claim, then close or update it with upsert_hypothesis",
				"evidence_refs": refs, "reopen_condition": clipCoverageRunes(reopen, 240),
			})
		}
	}
	// Open/running intents.
	if intents := t.allIntentNodes(); len(intents) > 0 {
		for _, n := range intents {
			if n.State != "open" && n.State != "running" {
				continue
			}
			var p struct {
				Summary   string `json:"summary"`
				VulnClass string `json:"vuln_class"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			next := "worker will claim it"
			if n.State == "running" {
				next = "inspect its trace/output; steer or let it finish and bank findings"
			}
			add("intent", map[string]any{
				"id": fmt.Sprintf("intent:%d", n.ID), "kind": "intent", "status": n.State,
				"class": p.VulnClass, "question": clipCoverageRunes(p.Summary, 240),
				"next_action": next, "evidence_refs": []string{fmt.Sprintf("intent:%d", n.ID)},
				"reopen_condition": "",
			})
		}
	}
	out["counts"] = counts
	out["thread_count"] = len(threads)
	out["threads_total"] = len(threads)
	const capN = 25
	if len(threads) > capN {
		out["threads"] = threads[:capN]
		out["truncated"] = true
		out["threads_omitted"] = len(threads) - capN
	} else {
		out["threads"] = threads
	}
	return out
}

// renderThreadIndex injects the compact index into the planner wake-up. It is
// omitted when no open threads exist, so an empty task pays nothing.
func renderThreadIndex(data map[string]any) string {
	if data == nil {
		return ""
	}
	if n, _ := data["thread_count"].(int); n == 0 {
		return ""
	}
	b, err := json.Marshal(data)
	if err != nil || len(b) == 0 {
		return ""
	}
	env := newDataEnvelope()
	return "\n\n" + env.intro() + "\n\n[Research thread index (one row per open thread; use thread_detail(id) for the source record/evidence)]:\n" + env.wrap("thread_index", string(b))
}
