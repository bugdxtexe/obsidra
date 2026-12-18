package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	actool "obsidra-sdk/tool"

	"obsidra/db"
)

func kbTestToolSet(t *testing.T) (*ToolSet, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database: %v", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("kb tool test", "roundtrip")
	if err != nil {
		t.Fatal(err)
	}
	ts := NewToolSet(d.Exploration(expID), "worker")
	ts.SetKB(d)
	return ts, d
}

func findKBTool(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("tool %s not offered in %v", name, tools)
	return nil
}

func TestKBToolsAbsentWhenUnwired(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	if got := ts.kbTools(); got != nil {
		t.Fatalf("unwired KB offered %d tools, want none", len(got))
	}
}

func TestKBToolRoundTripAddSearchShow(t *testing.T) {
	ts, d := kbTestToolSet(t)
	title := fmt.Sprintf("kb roundtrip %d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM kb_entries WHERE title=$1`, title) })

	tools := ts.kbTools()
	if len(tools) != 3 {
		t.Fatalf("kbTools = %d tools, want 3 (search/show/add)", len(tools))
	}
	add := findKBTool(t, tools, "kb_add")
	search := findKBTool(t, tools, "kb_search")
	show := findKBTool(t, tools, "kb_show")

	// kb_add records the entry.
	in, _ := json.Marshal(map[string]any{
		"title":       title,
		"description": "roundtrip technique for kb tools",
		"detail":      "UNIQUEDETAILMARKER steps for the roundtrip technique",
		"commands":    []string{"curl -s <url>"},
		"tags":        []string{"web", "roundtrip"},
	})
	res, err := add.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("kb_add call: %v", err)
	}
	if res.IsError || !strings.Contains(res.Flatten(), `"recorded":true`) {
		t.Fatalf("kb_add result: %s", res.Flatten())
	}

	// kb_search returns a brief WITHOUT the detail body (two-stage retrieval).
	res, err = search.Call(context.Background(), json.RawMessage(`{"query":"roundtrip technique","tag":"roundtrip"}`), nil)
	if err != nil {
		t.Fatalf("kb_search call: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, title) {
		t.Fatalf("kb_search missing entry: %s", out)
	}
	if strings.Contains(out, "UNIQUEDETAILMARKER") {
		t.Fatalf("kb_search leaked detail body (must be briefs only): %s", out)
	}

	// kb_show returns the full entry.
	marker := fmt.Sprintf("%s", title)
	_ = marker
	res, err = show.Call(context.Background(), json.RawMessage(`{"id":99999999}`), nil)
	if err != nil {
		t.Fatalf("kb_show miss call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "not found") {
		t.Fatalf("kb_show unknown id = %s, want not found", res.Flatten())
	}
	var id int64
	if err := d.QueryRow(`SELECT id FROM kb_entries WHERE title=$1`, title).Scan(&id); err != nil {
		t.Fatalf("lookup id: %v", err)
	}
	res, err = show.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d}`, id)), nil)
	if err != nil {
		t.Fatalf("kb_show call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "UNIQUEDETAILMARKER") || !strings.Contains(res.Flatten(), "curl -s") {
		t.Fatalf("kb_show missing detail/commands: %s", res.Flatten())
	}

	// Duplicate title is rejected (append-only semantics).
	res, err = add.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("kb_add dup call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "already exists") {
		t.Fatalf("duplicate kb_add = %s, want already-exists error", res.Flatten())
	}

	// Invalid tag is rejected by validation.
	bad, _ := json.Marshal(map[string]any{
		"title": title + " badtag", "description": "x", "detail": "y", "tags": []string{"Bad Tag"},
	})
	res, err = add.Call(context.Background(), bad, nil)
	if err != nil {
		t.Fatalf("kb_add badtag call: %v", err)
	}
	if !strings.Contains(res.Flatten(), "invalid tag") {
		t.Fatalf("kb_add bad tag = %s, want invalid-tag error", res.Flatten())
	}
}
