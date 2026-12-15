package agent

import (
	"context"
	"iter"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	"obsidra/db"
	"obsidra/llmrec"
)

func TestBuildPlannerBlindspotAuditDetectsClassMonocultureAndBlockedHypotheses(t *testing.T) {
	overview := map[string]any{
		"findings_total": 0,
		"class_coverage": map[string]any{
			"dispatched_by_class": map[string]int{
				"auth-bypass": 12,
				"idor":        8,
				"xss":         2,
			},
			"recommended_untested_classes": []map[string]string{
				{"class": "oauth-oidc", "reason": "OAuth routes observed"},
				{"class": "race-condition", "reason": "Billing redeem route observed"},
			},
		},
		"closed_hypotheses": []map[string]any{
			{"id": int64(5), "state": "blocked", "vuln_class": "idor", "close_reason": "waf_filtered on JSON"},
		},
		"sites_without_endpoints": []string{"https://partner.example.com"},
	}

	audit := BuildPlannerBlindspotAudit(overview, 3)
	if audit == "" {
		t.Fatal("expected blindspot audit to fire on severe class monoculture (91% top-2)")
	}
	for _, want := range []string{
		"Blindspot & Divergence Audit",
		"auth-bypass",
		"oauth-oidc",
		"race-condition",
		"waf_filtered",
		"partner.example.com",
		"alt_vendor",
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("blindspot audit missing %q:\n%s", want, audit)
		}
	}

	// Balanced early round with no monoculture and no plateau should stay quiet.
	quiet := BuildPlannerBlindspotAudit(map[string]any{
		"findings_total": 2,
		"class_coverage": map[string]any{
			"dispatched_by_class": map[string]int{"idor": 2, "xss": 2, "ssrf": 2, "oauth-oidc": 2},
		},
	}, 2)
	if quiet != "" {
		t.Fatalf("expected quiet audit on balanced non-periodic round, got:\n%s", quiet)
	}
}

func TestBlindspotQuarantinePileAndStallStorm(t *testing.T) {
	overview := map[string]any{
		"findings_total": 4,
		"finding_health": map[string]any{
			"counts":                 map[string]any{"quarantined": 5, "needs_evidence": 2, "confirmed": 4},
			"oldest_unresolved_days": 9,
			"stuck_high": []any{
				map[string]any{"finding_id": 2231, "node_id": 901, "status": "quarantined", "severity": "critical", "age_days": 9},
				map[string]any{"finding_id": 2232, "node_id": 902, "status": "needs_evidence", "severity": "high", "age_days": 4},
			},
		},
		"activity_health": map[string]any{
			"stall_blocks": 14,
			"stall_by_worker": []any{
				map[string]any{"worker": "work#6", "count": 9},
				map[string]any{"worker": "work#5", "count": 5},
			},
			"top_tool_errors": []any{
				map[string]any{"tool": "ExecuteExtraTool", "errors": 40, "sample_id": 777, "sample": "CDP timeout"},
			},
		},
	}

	sig := computeBlindspot(overview, 3)
	if sig.text == "" {
		t.Fatal("expected audit to fire on quarantine pile + stall storm")
	}
	for _, want := range []string{"Triage pile stuck", "finding #2231", "Worker stall blocks (14)", "work#6=9", "ExecuteExtraTool", "blindspot-waiver"} {
		if !strings.Contains(sig.text, want) {
			t.Errorf("audit missing %q:\n%s", want, sig.text)
		}
	}
	for _, trig := range []string{"quarantine_pile", "stall_storm", "tool_failure"} {
		found := false
		for _, got := range sig.triggers {
			if got == trig {
				found = true
			}
		}
		if !found {
			t.Errorf("expected trigger %q in %v", trig, sig.triggers)
		}
	}
	for _, id := range []int64{2231, 901, 777} {
		if !sig.ids[id] {
			t.Errorf("expected evidence id %d registered for LLM citation validation", id)
		}
	}
	if !strings.Contains(sig.evidence, "stuck_finding #2231") {
		t.Errorf("evidence pack missing stuck finding line:\n%s", sig.evidence)
	}
	for _, want := range []string{"stall_by_worker: work#6=9", "stall_by_worker: work#5=5"} {
		if !strings.Contains(sig.evidence, want) {
			t.Errorf("evidence pack missing %q:\n%s", want, sig.evidence)
		}
	}

	// Ex wrapper must surface the same triggers for the planner firing log.
	text, triggers := BuildPlannerBlindspotAuditEx(overview, 3)
	if text == "" || len(triggers) == 0 {
		t.Fatalf("Ex wrapper returned empty text/triggers")
	}
}

func TestParseActivityHealthStallByWorker(t *testing.T) {
	// In-process typed shape placed by graphOverviewData.
	stall, _, byWorker := parseActivityHealth(map[string]any{
		"stall_blocks":    14,
		"stall_by_worker": []db.WorkerStall{{Worker: "work#6", Count: 9}, {Worker: "work#5", Count: 5}},
	})
	if stall != 14 || len(byWorker) != 2 || byWorker[0].Worker != "work#6" || byWorker[0].Count != 9 {
		t.Fatalf("typed stall_by_worker not parsed: stall=%d byWorker=%+v", stall, byWorker)
	}
	// Map shape (tests / JSON round-trip), empty worker normalised.
	_, _, byWorker = parseActivityHealth(map[string]any{
		"stall_by_worker": []any{map[string]any{"worker": "", "count": 3}},
	})
	if len(byWorker) != 1 || byWorker[0].Worker != "(unknown)" || byWorker[0].Count != 3 {
		t.Fatalf("map stall_by_worker not parsed/normalised: %+v", byWorker)
	}
	// Absent key stays nil (older overview shapes).
	if _, _, byWorker = parseActivityHealth(map[string]any{"stall_blocks": 1}); byWorker != nil {
		t.Fatalf("absent stall_by_worker must stay nil, got %+v", byWorker)
	}
}

func TestValidateBlindspotLLM(t *testing.T) {
	ids := map[int64]bool{2231: true, 777: true}
	if _, ok := validateBlindspotLLM("- Revive finding #2231 with a deepen intent", ids); !ok {
		t.Fatal("cited output should validate")
	}
	if _, ok := validateBlindspotLLM("- Try other vulnerability classes", ids); ok {
		t.Fatal("uncited output must be rejected")
	}
	if _, ok := validateBlindspotLLM("- Revive finding #9999", ids); ok {
		t.Fatal("output citing an unknown id must be rejected")
	}
	if _, ok := validateBlindspotLLM("", ids); ok {
		t.Fatal("empty output must be rejected")
	}
	if _, ok := validateBlindspotLLM("- #2231 "+strings.Repeat("x", blindspotLLMMaxRunes), ids); ok {
		t.Fatal("overlong output must be rejected")
	}
}

type blindspotAttributionProvider struct {
	worker string
	taskID string
	calls  int
}

func (p *blindspotAttributionProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	p.worker = llmrec.WorkerFrom(ctx)
	p.taskID = llmrec.TaskIDFrom(ctx)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("- Re-test blocked route #1 with a different class")}}, "end_turn", llm.Usage{}, nil
}

func (p *blindspotAttributionProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestBlindspotLLMAttributesWorkerAndTask(t *testing.T) {
	prov := &blindspotAttributionProvider{}
	p := &Planner{prov: prov}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 82, ExplorationID: 82})
	sig := blindspotSignals{
		text:     "audit",
		triggers: []string{"stall_storm"},
		evidence: "1: blocked route",
		ids:      map[int64]bool{1: true},
	}
	if out := p.blindspotLLMSection(ctx, 82, 1, sig); !strings.Contains(out, "Re-test blocked route #1") {
		t.Fatalf("blindspot LLM output missing: %q", out)
	}
	if prov.calls != 1 || prov.worker != "blindspot_llm" || prov.taskID != "82" {
		t.Fatalf("attribution calls=%d worker=%q task=%q; want 1, blindspot_llm, 82", prov.calls, prov.worker, prov.taskID)
	}
}
