package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// F-L10: the skill catalog index must refresh in-process when skills are added,
// deleted or edited; a forever cache made new skills invisible and deleted ones
// still routable until restart.
func TestLearningR12SkillCatalogIndexRefreshesOnAddDeleteEdit(t *testing.T) {
	root := t.TempDir()
	writeSkill := func(slug, body string) {
		dir := filepath.Join(root, slug)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", slug, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: "+slug+"\ndescription: "+body+"\n---\nplaybook body\n"), 0o644); err != nil {
			t.Fatalf("write %s: %v", slug, err)
		}
	}
	writeSkill("alpha-existing", "ordinary scanning playbook")
	writeSkill("beta-existing", "ordinary verification playbook")
	SetSkillRoot(root)
	t.Cleanup(func() { SetSkillRoot("") })
	// Prime the cache with the existing catalog.
	_ = dynamicMatchCatalogSkills(root, "", "anything", 4)

	// Add a new skill in-process: dynamic fallback must find it immediately.
	writeSkill("quantumwidget-guard", "handles quantumwidget flows")
	got := dynamicMatchCatalogSkills(root, "", "quantumwidget", 4)
	found := false
	for _, s := range got {
		if s == "quantumwidget-guard" {
			found = true
		}
	}
	if !found {
		t.Fatalf("newly added skill not visible after add (cache stale): %v", got)
	}

	// Edit a SKILL.md in place: the cached index haystack must reflect the new
	// description on the next load (cache keyed by mtime/size, not forever).
	writeSkill("gamma-existing", "ordinary notes")
	_ = loadSkillCatalogIndex(root) // prime cache including gamma-existing
	writeSkill("gamma-existing", "ordinary notes deltafeature inventory")
	idx := loadSkillCatalogIndex(root)
	edited := false
	for _, item := range idx {
		if item.Slug == "gamma-existing" && strings.Contains(item.Haystack, "deltafeature") {
			edited = true
		}
	}
	if !edited {
		t.Fatalf("edited SKILL.md description not reflected in index (cache stale): %+v", idx)
	}

	// Delete the added skill: it must disappear from dynamic routing.
	if err := os.RemoveAll(filepath.Join(root, "quantumwidget-guard")); err != nil {
		t.Fatal(err)
	}
	got = dynamicMatchCatalogSkills(root, "", "quantumwidget", 4)
	for _, s := range got {
		if s == "quantumwidget-guard" {
			t.Fatalf("deleted skill still selected from stale cache: %v", got)
		}
	}
}

// F-L07: compact agent-visible fact views must keep confidence/provenance and
// conflict/retraction markers instead of flattening everything to state:confirmed.
func TestLearningR12CompactFactsCarryConfidenceProvenanceAndConflictMarkers(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"summary": "inferred claim", "confidence": db.FactConfidenceInferred, "provenance": "unverified",
		"conflicts_with": []int64{5, 6}, "contradicted_by": []int64{7}, "retracted": true,
		"detail": "SENTINEL_R12_DETAIL_SHOULD_NOT_LEAK",
	})
	n := &db.Node{ID: 11, Kind: db.KindFact, State: "confirmed", Payload: payload}
	m := compactFact(n)
	if m["confidence"] != db.FactConfidenceInferred || m["provenance"] != "unverified" {
		t.Fatalf("compact fact lost confidence/provenance: %+v", m)
	}
	for _, k := range []string{"conflicts_with", "contradicted_by", "retracted"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("compact fact lost %q marker: %+v", k, m)
		}
	}
	blob, _ := json.Marshal(m)
	if strings.Contains(string(blob), "SENTINEL_R12_DETAIL_SHOULD_NOT_LEAK") {
		t.Fatalf("compact fact leaked detail: %s", blob)
	}
	// An observed worker claim must remain distinguishable from an inferred writeback.
	observed, _ := json.Marshal(map[string]any{"summary": "observed claim", "confidence": db.FactConfidenceObserved, "provenance": "tool_output"})
	om := compactFact(&db.Node{ID: 12, Kind: db.KindFact, State: "confirmed", Payload: observed})
	if om["confidence"] != db.FactConfidenceObserved || om["provenance"] != "tool_output" {
		t.Fatalf("observed compact fact = %+v", om)
	}
	// A legacy/origin fact without confidence must not be silently labelled verified.
	legacy, _ := json.Marshal(map[string]any{"summary": "origin task goal"})
	lm := compactFact(&db.Node{ID: 13, Kind: db.KindFact, State: "origin", Payload: legacy})
	if lm["confidence"] == db.FactConfidenceVerified {
		t.Fatalf("legacy fact labelled verified: %+v", lm)
	}
}

// F-L07 list_facts path: an inferred Dreamer/proposal fact must expose its
// confidence/provenance in the primary agent recall surface (not only node_detail).
func TestLearningR12ListFactsShowsInferredConfidenceAndProvenance(t *testing.T) {
	ts, d, task := rsiMemoryTools(t)
	ctx := context.Background()
	inferred, err := d.RecordFactMemory(ctx, db.FactMemoryInput{
		ExplorationID: task.ExplorationID, Summary: "r12 inferred dreamer advice fact",
		ClaimKey: "r12-inferred-claim", Confidence: db.FactConfidenceInferred, Provenance: "unverified",
	})
	if err != nil {
		t.Fatalf("record inferred fact: %v", err)
	}
	_ = inferred
	res, err := ts.listFacts().Call(ctx, json.RawMessage(`{"limit":50}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("list_facts failed: %v %s", err, res.Flatten())
	}
	var out struct {
		Facts []map[string]any `json:"facts"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("list_facts output not JSON: %v %s", err, res.Flatten())
	}
	var found map[string]any
	for _, f := range out.Facts {
		if s, _ := f["summary"].(string); strings.Contains(s, "r12 inferred dreamer advice fact") {
			found = f
			break
		}
	}
	if found == nil {
		t.Fatalf("inferred fact missing from list_facts: %v", out.Facts)
	}
	if found["confidence"] != db.FactConfidenceInferred || found["provenance"] != "unverified" {
		t.Fatalf("list_facts dropped confidence/provenance for inferred fact: %+v", found)
	}
	if found["state"] == "" {
		t.Fatalf("list_facts fact state missing: %+v", found)
	}
}

// F-L06: an agent must preview the complete draft (detail/commands/tags/basis)
// before applying, and only the owner-facing agent run may apply. Planner/worker
// bundles may list/preview but never promote unseen drafts into global KB.
func TestLearningR12LegislationPreviewRequiredAndOwnerOnlyApply(t *testing.T) {
	store := newFakeLegislationStore()
	p := seedPendingProposal(store)
	p.Basis = map[string]any{"failures": 3, "attempts": 3, "successes": 0, "dead_ends": 3}
	store.proposals[len(store.proposals)-1] = p
	seedBasisMarker := "R12_BASIS_CLUSTER_EVIDENCE"
	p.Basis["cluster_marker"] = seedBasisMarker
	store.proposals[len(store.proposals)-1] = p

	workerTS := NewToolSet(&db.ExplorationStore{}, "work#1")
	workerTS.SetLegislation(store)
	workerNames := map[string]bool{}
	for _, tool := range workerTS.legislationTools() {
		workerNames[tool.Name()] = true
	}
	if !workerNames["legislation_list"] || !workerNames["legislation_preview"] {
		t.Fatalf("worker legislation tools missing list/preview: %v", workerNames)
	}
	if workerNames["legislation_apply"] {
		t.Fatalf("worker bundle still offers legislation_apply: %v", workerNames)
	}
	// Even calling the apply handler directly must be refused for a worker actor.
	workerPreview := findLegislationTool(t, workerTS.legislationTools(), "legislation_preview")
	res, err := workerPreview.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("worker preview: %v", err)
	}
	res, err = workerTS.legislationApplyTool().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("worker apply call: %v", err)
	}
	if !strings.Contains(res.Flatten(), `"error"`) || !strings.Contains(strings.ToLower(res.Flatten()), "owner") {
		t.Fatalf("worker apply = %s, want owner-required error", res.Flatten())
	}
	if len(store.kbAdded) != 0 || store.applyCalls != 0 {
		t.Fatalf("worker apply created KB/applied: kb=%d applyCalls=%d", len(store.kbAdded), store.applyCalls)
	}

	ownerTS := NewToolSet(&db.ExplorationStore{}, "human")
	ownerTS.SetLegislation(store)
	var ownerNames []string
	for _, tool := range ownerTS.legislationTools() {
		ownerNames = append(ownerNames, tool.Name())
	}
	ownerTools := map[string]bool{}
	for _, n := range ownerNames {
		ownerTools[n] = true
	}
	if !ownerTools["legislation_list"] || !ownerTools["legislation_preview"] || !ownerTools["legislation_apply"] {
		t.Fatalf("owner bundle tools = %v, want list/preview/apply", ownerNames)
	}
	apply := findLegislationTool(t, ownerTS.legislationTools(), "legislation_apply")
	// Owner cannot apply a blind draft: no preview -> refused, no KB, no apply store call.
	res, err = apply.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("owner blind apply: %v", err)
	}
	if !strings.Contains(res.Flatten(), `"error"`) || !strings.Contains(strings.ToLower(res.Flatten()), "preview") {
		t.Fatalf("blind apply = %s, want preview-required error", res.Flatten())
	}
	if store.applyCalls != 0 || len(store.kbAdded) != 0 {
		t.Fatalf("blind apply reached store: applyCalls=%d kb=%d", store.applyCalls, len(store.kbAdded))
	}
	// Preview exposes the complete draft + cluster basis.
	preview := findLegislationTool(t, ownerTS.legislationTools(), "legislation_preview")
	res, err = preview.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("owner preview: %v", err)
	}
	body := res.Flatten()
	for _, want := range []string{"SECRETDETAILMARKER", `"commands"`, "curl -s", seedBasisMarker, `"tags"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("legislation_preview missing %q: %s", want, body)
		}
	}
	// Draft changed after preview -> apply must refuse until re-previewed.
	store.proposals[0].Detail = "SECRETDETAILMARKER changed after review"
	res, err = apply.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("apply after draft change: %v", err)
	}
	if !strings.Contains(res.Flatten(), `"error"`) || store.applyCalls != 0 {
		t.Fatalf("changed draft applied without new preview: %s", res.Flatten())
	}
	// Re-preview then apply succeeds once.
	res, _ = preview.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if res.IsError || !strings.Contains(res.Flatten(), "SECRETDETAILMARKER changed after review") {
		t.Fatalf("re-preview failed: %s", res.Flatten())
	}
	res, err = apply.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, p.ID)), nil)
	if err != nil {
		t.Fatalf("owner apply after preview: %v", err)
	}
	if !strings.Contains(res.Flatten(), `"applied":true`) || store.applyCalls != 1 || len(store.kbAdded) != 1 {
		t.Fatalf("owner apply after preview = %s applyCalls=%d kb=%d", res.Flatten(), store.applyCalls, len(store.kbAdded))
	}
}

// F-L13: record_blindspot must derive provenance from the calling agent context,
// never accept model-supplied operator/dreamer spoofing.
func TestLearningR12RecordBlindspotDerivesSourceFromCaller(t *testing.T) {
	ts, d, task := rsiMemoryTools(t)
	ctx := context.Background()
	// Worker attempts to spoof operator provenance.
	res, err := ts.recordBlindspot().Call(ctx, json.RawMessage(`{"summary":"r12 spoofed provenance blindspot","category":"missing_evidence","source":"operator"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_blindspot failed: %v %s", err, res.Flatten())
	}
	bs, _, err := d.ListBlindspots(ctx, db.BlindspotFilter{TaskID: task.ID}, 10, 0)
	if err != nil || len(bs) == 0 {
		t.Fatalf("list blindspots: %+v %v", bs, err)
	}
	var row db.Blindspot
	for _, b := range bs {
		if b.Summary == "r12 spoofed provenance blindspot" {
			row = b
		}
	}
	if row.ID == 0 {
		t.Fatalf("blindspot not found: %+v", bs)
	}
	if row.Source != db.BlindspotSourceWorker {
		t.Fatalf("worker blindspot source = %q, want truthful worker (spoof ignored)", row.Source)
	}
	// Try spoofing dreamer too.
	res, err = ts.recordBlindspot().Call(ctx, json.RawMessage(`{"summary":"r12 spoofed dreamer blindspot","category":"gap","source":"dreamer"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("record_blindspot dreamer spoof failed: %v %s", err, res.Flatten())
	}
	bs2, _, _ := d.ListBlindspots(ctx, db.BlindspotFilter{TaskID: task.ID}, 10, 0)
	for _, b := range bs2 {
		if b.Summary == "r12 spoofed dreamer blindspot" && b.Source != db.BlindspotSourceWorker {
			t.Fatalf("worker-spoofed dreamer source accepted: %q, want worker", b.Source)
		}
	}
	// Planner caller provenance is planner; owner-facing caller derives operator.
	plannerTS := NewToolSet(d.Exploration(task.ExplorationID), "planner")
	plannerTS.SetTaskID(task.ID)
	res, err = plannerTS.recordBlindspot().Call(ctx, json.RawMessage(`{"summary":"r12 planner provenance blindspot","category":"gap","source":"dreamer"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("planner record_blindspot: %v %s", err, res.Flatten())
	}
	plannerRow, _, _ := d.ListBlindspots(ctx, db.BlindspotFilter{TaskID: task.ID, Source: db.BlindspotSourcePlanner}, 10, 0)
	foundPlanner := false
	for _, b := range plannerRow {
		if b.Summary == "r12 planner provenance blindspot" {
			foundPlanner = true
		}
	}
	if !foundPlanner {
		t.Fatalf("planner-sourced blindspot not attributed to planner: %+v", plannerRow)
	}
	ownerTS := NewToolSet(d.Exploration(task.ExplorationID), "human")
	ownerTS.SetTaskID(task.ID)
	res, err = ownerTS.recordBlindspot().Call(ctx, json.RawMessage(`{"summary":"r12 owner provenance blindspot","category":"gap"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("owner record_blindspot: %v %s", err, res.Flatten())
	}
	ownerRows, _, _ := d.ListBlindspots(ctx, db.BlindspotFilter{TaskID: task.ID, Source: db.BlindspotSourceOperator}, 10, 0)
	foundOwner := false
	for _, b := range ownerRows {
		if b.Summary == "r12 owner provenance blindspot" {
			foundOwner = true
		}
	}
	if !foundOwner {
		t.Fatalf("owner-sourced blindspot not attributed to operator: %+v", ownerRows)
	}
	_ = time.Now
}
