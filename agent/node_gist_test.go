package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
)

// P3 3-layer contract: the gist (intent summary / hint text) is required,
// single-line, and at most 280 runes. Full detail belongs in the detail
// field, so an over-long or multi-line gist is rejected before any write.
func TestValidateGistTable(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		wantSub string // "" = valid
	}{
		{"empty", "", "cannot be empty"},
		{"whitespace only", "   ", "cannot be empty"},
		{"normal gist", "Probe /orders for IDOR on api.example.com", ""},
		{"exactly 280 runes", strings.Repeat("a", 280), ""},
		{"281 runes", strings.Repeat("a", 281), "280"},
		{"280 multibyte runes ok (runes, not bytes)", strings.Repeat("é", 280), ""},
		{"281 multibyte runes", strings.Repeat("é", 281), "280"},
		{"newline rejected", "first line\nsecond line", "single line"},
		{"CRLF rejected", "first line\r\nsecond line", "single line"},
		{"bare CR rejected", "first\rsecond", "single line"},
	}
	for _, tc := range cases {
		err := validateGist("summary", tc.in)
		if tc.wantSub == "" {
			if err != nil {
				t.Errorf("%s: unexpected error: %v", tc.name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: expected error containing %q, got nil", tc.name, tc.wantSub)
		} else if !strings.Contains(err.Error(), tc.wantSub) {
			t.Errorf("%s: error %q must contain %q", tc.name, err, tc.wantSub)
		}
	}
}

// addOneIntent must fail on an empty gist before touching the store (nil store
// proves the fail-before-write ordering: a write attempt would panic). An
// over-long or multi-line summary is folded into detail by foldHintGist (the
// full brief is preserved) instead of failing the tool call — see
// TestAddIntentAutoSplitsLongSummaryIntoDetail.
func TestAddOneIntentRejectsBadGistBeforeWrite(t *testing.T) {
	ts := &ToolSet{}
	if _, _, err := ts.addOneIntent(intentItem{Summary: ""}); err == nil {
		t.Errorf("empty: addOneIntent accepted an empty gist")
	} else if !strings.Contains(err.Error(), "summary") {
		t.Errorf("empty: error must name the field: %v", err)
	}
	if g, d := foldHintGist(strings.Repeat("a", 281), ""); len([]rune(g)) > gistMaxRunes || len(d) < 281 {
		t.Fatalf("foldHintGist must fold an over-long summary into detail: gist=%d runes detail=%d", len([]rune(g)), len(d))
	}
}

// addOneHint still refuses an empty text; over-long or multi-line text is
// folded into detail by foldHintGist (the full brief is preserved) instead of
// failing the tool call.
func TestAddOneHintRejectsBadGistBeforeWrite(t *testing.T) {
	ts := &ToolSet{}
	if _, _, err := ts.addOneHint(hintItem{Text: ""}); err == nil {
		t.Error("empty: addOneHint accepted an empty gist")
	} else if !strings.Contains(err.Error(), "text") {
		t.Errorf("empty: error must name the field: %v", err)
	}
	long := strings.Repeat("word ", 100)
	gist, detail := foldHintGist(long, "")
	if gist == "" || strings.ContainsAny(gist, "\r\n") || len([]rune(gist)) > gistMaxRunes {
		t.Fatalf("foldHintGist produced invalid gist (%d runes): %q", len([]rune(gist)), gist)
	}
	if !strings.Contains(detail, "word word word") || len(detail) < len(strings.TrimSpace(long)) {
		t.Fatalf("foldHintGist lost the full brief: %q", detail)
	}
	multi := "first line\nsecond line"
	gist, detail = foldHintGist(multi, "existing detail")
	if strings.ContainsAny(gist, "\r\n") || !strings.Contains(gist, "first line second line") || !strings.Contains(detail, "first line\nsecond line") || !strings.Contains(detail, "existing detail") {
		t.Fatalf("foldHintGist multi-line wrong: gist=%q detail=%q", gist, detail)
	}
	if g, d := foldHintGist("short gist", "keep"); g != "short gist" || d != "keep" {
		t.Fatalf("valid short gist changed: %q %q", g, d)
	}
}

// Live workers sometimes send the gist under "hint" instead of "text"
// (task 84 work#7 854699: add_hint {"hint":"...","asset_ids":[...]} failed with
// "text cannot be empty"). Accept the natural alias instead of dropping it.
func TestAddHintAcceptsHintAlias(t *testing.T) {
	ts, st := addIntentFixture(t)
	var notified []string
	ts.SetNotifyHint(func(hints []string) { notified = append(notified, hints...) })
	res, err := ts.addHint().Call(context.Background(), json.RawMessage(`{"hint":"alias hint gist","detail":"full alias detail","asset_ids":[]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("add_hint with hint alias failed: %s", res.Flatten())
	}
	hints, err := st.ListByKind(db.KindHint, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hints) != 1 {
		t.Fatalf("hint nodes = %d, want 1", len(hints))
	}
	var payload map[string]any
	if err := json.Unmarshal(hints[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["text"] != "alias hint gist" || payload["detail"] != "full alias detail" {
		t.Fatalf("hint payload = %+v, want alias text/detail preserved", payload)
	}
	// The alias is normalized inside addOneHint; the planner notification must
	// carry that normalized gist, not the caller's empty Text field.
	if len(notified) != 1 || notified[0] != "alias hint gist" {
		t.Fatalf("notifyHint received %q, want [alias hint gist]", notified)
	}
}

// A multi-line/over-long brief folded by addOneHint must notify with the
// normalized gist (the same single-line text persisted on the node), not the
// raw multi-line input.
func TestAddHintNotifyCarriesFoldedGist(t *testing.T) {
	ts, _ := addIntentFixture(t)
	var notified []string
	ts.SetNotifyHint(func(hints []string) { notified = append(notified, hints...) })
	raw := strings.Repeat("word ", 100)
	res, err := ts.addHint().Call(context.Background(), json.RawMessage(`{"text":`+strconv.Quote(raw)+`}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("add_hint failed: %v %s", err, res.Flatten())
	}
	if len(notified) != 1 {
		t.Fatalf("notifyHint calls = %q, want one gist", notified)
	}
	gist := notified[0]
	if gist == "" || strings.ContainsAny(gist, "\r\n") || len([]rune(gist)) > gistMaxRunes {
		t.Fatalf("notified gist is not folded: %q", gist)
	}
}

// Overview contract (pure half): compact rendering shows the gist only. A
// payload detail sentinel must never leak into compactIntents/compactNode.
func TestCompactRenderingExcludesDetailSentinel(t *testing.T) {
	const sentinel = "SENTINEL_DETAIL_XYZ"
	raw, _ := json.Marshal(map[string]any{
		"summary": "gist only summary",
		"detail":  sentinel,
		"text":    "hint gist text",
	})
	intent := &db.Node{ID: 7, Kind: db.KindIntent, State: "open", Payload: raw}
	out, _ := json.Marshal(compactIntents([]*db.Node{intent}, nil, nil))
	if strings.Contains(string(out), sentinel) {
		t.Fatalf("compactIntents leaked payload detail: %s", out)
	}
	if !strings.Contains(string(out), "gist only summary") {
		t.Fatalf("compactIntents must still show the gist: %s", out)
	}
	out2, _ := json.Marshal(compactNode(intent))
	if strings.Contains(string(out2), sentinel) {
		t.Fatalf("compactNode leaked payload detail: %s", out2)
	}
}

// Prompt contract: planner and worker default prompts state the 3-layer
// discipline (short single-line gist, detail in the detail field, full text
// fetched via node_detail).
func TestPromptsStateThreeLayerContract(t *testing.T) {
	for name, tmpl := range map[string]string{
		"planner": plannerDefaultTmpl,
		"worker":  workerDefaultTmpl,
	} {
		for _, want := range []string{"280", "node_detail", "detail"} {
			if !strings.Contains(tmpl, want) {
				t.Errorf("%s prompt missing %q (3-layer gist contract)", name, want)
			}
		}
	}
}

// PG-gated: the full overview JSON must exclude intent/hint payload detail
// sentinels while keeping their gists, and a tool-written detail must persist
// on the node (reachable via node_detail) without entering the overview.
func TestGraphOverviewExcludesDetailSentinels(t *testing.T) {
	ts, st := addIntentFixture(t)
	const intentSentinel = "SENTINEL_INTENT_DETAIL"
	const hintSentinel = "SENTINEL_HINT_DETAIL"
	if _, err := st.AddNode(db.KindIntent, map[string]any{
		"summary": "overview gist intent", "detail": intentSentinel,
	}, 5, "open", "planner", nil); err != nil {
		t.Fatalf("seed intent: %v", err)
	}
	if _, err := st.AddNode(db.KindHint, map[string]any{
		"text": "overview gist hint", "detail": hintSentinel,
	}, 0, "active", "human", nil); err != nil {
		t.Fatalf("seed hint: %v", err)
	}
	data := ts.graphOverviewData()
	blob, _ := json.Marshal(data)
	for _, sentinel := range []string{intentSentinel, hintSentinel} {
		if strings.Contains(string(blob), sentinel) {
			t.Fatalf("overview leaked %q:\n%s", sentinel, blob)
		}
	}
	for _, gist := range []string{"overview gist intent", "overview gist hint"} {
		if !strings.Contains(string(blob), gist) {
			t.Fatalf("overview must keep gist %q:\n%s", gist, blob)
		}
	}
	// The escalation/handover sections exist (or stay empty-safe) on a live graph.
	if section, ok := data["escalation"].(string); !ok || !strings.Contains(section, "ESCALATION") {
		t.Fatalf("overview escalation section = %v", data["escalation"])
	}
	if section, ok := data["handover"].(string); !ok || !strings.Contains(section, "HANDOVER") {
		t.Fatalf("overview handover section = %v", data["handover"])
	}
}

// PG-gated: add_intent carries a valid detail field onto the payload; a bad
// gist through the tool surface returns a tool error and writes nothing.
func TestAddIntentToolDetailFieldAndGistRejection(t *testing.T) {
	ts, st := addIntentFixture(t)
	id := callAddIntent(t, ts, map[string]any{
		"summary": "Probe the invoice export for broken access control",
		"detail":  "Full detail: export endpoint accepts tenant ids without a membership check; replay steps in the linked fact.",
	})
	payload := intentPayload(t, st, id)
	if got, _ := payload["detail"].(string); !strings.Contains(got, "Full detail:") {
		t.Fatalf("detail not persisted on intent payload: %v", payload)
	}

	res, err := ts.addIntent().Call(context.Background(),
		json.RawMessage(`{"summary":"`+strings.Repeat("a", 281)+`"}`), nil)
	if err != nil {
		t.Fatalf("tool call error: %v", err)
	}
	if !res.IsError && !strings.Contains(res.Flatten(), "280") {
		t.Fatalf("over-long gist must be a tool error naming the cap, got: %s", res.Flatten())
	}
	count := 0
	if nodes, lerr := st.ListByKind(db.KindIntent, 50); lerr == nil {
		count = len(nodes)
	}
	if count != 1 {
		t.Fatalf("rejected intent must not be written: %d intents in store, want 1", count)
	}
}

// PG-gated: add_hint carries detail onto the payload; multi-line and over-long
// text is folded into detail instead of rejected (the full brief survives).
func TestAddHintToolDetailFieldAndFolding(t *testing.T) {
	ts, st := addIntentFixture(t)
	res, err := ts.addHint().Call(context.Background(), json.RawMessage(
		`{"text":"focus on post-auth endpoints","detail":"Longer rationale that must not enter the gist line."}`), nil)
	if err != nil {
		t.Fatalf("add_hint call: %v", err)
	}
	var created int64
	for _, f := range strings.Fields(res.Flatten()) {
		if n, perr := strconv.ParseInt(strings.TrimRight(f, ".,"), 10, 64); perr == nil {
			created = n
		}
	}
	if created == 0 {
		t.Fatalf("hint not created: %s", res.Flatten())
	}
	node, err := st.GetNode(created)
	if err != nil || node == nil {
		t.Fatalf("load hint: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if got, _ := payload["detail"].(string); !strings.Contains(got, "Longer rationale") {
		t.Fatalf("hint detail not persisted: %v", payload)
	}

	res, _ = ts.addHint().Call(context.Background(), json.RawMessage(`{"text":"line one\nline two"}`), nil)
	if res.IsError {
		t.Fatalf("multiline hint must be folded into detail, not rejected: %s", res.Flatten())
	}
	nodes, lerr := st.ListByKind(db.KindHint, 50)
	if lerr != nil || len(nodes) != 2 {
		t.Fatalf("folded hint must be written: %d hints, err %v", len(nodes), lerr)
	}
	var folded map[string]any
	for _, n := range nodes {
		if n.ID != created {
			_ = json.Unmarshal(n.Payload, &folded)
		}
	}
	if gist, _ := folded["text"].(string); strings.ContainsAny(gist, "\r\n") || len([]rune(gist)) > gistMaxRunes {
		t.Fatalf("folded hint gist invalid: %q", gist)
	}
	if detail, _ := folded["detail"].(string); !strings.Contains(detail, "line one") || !strings.Contains(detail, "line two") {
		t.Fatalf("folded hint detail lost original text: %v", folded)
	}
}
