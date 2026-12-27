package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "obsidra-sdk/tool"
)

func TestDynamicToolDeferralWithholdsOnlyPresentUnlockedNames(t *testing.T) {
	oldAug, oldRes, oldDef := CurrentToolAugment(), CurrentToolResolve(), CurrentToolDeferral()
	t.Cleanup(func() {
		SetToolAugment(oldAug)
		SetToolResolve(oldRes)
		SetToolDeferral(oldDef)
	})
	SetToolAugment(nil)
	SetToolResolve(nil)
	SetToolDeferral(func(_ context.Context, _ string, _ []actool.CoreTool) []string {
		return []string{"mobile_pipeline", "not_present"}
	})
	tool := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name: name,
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		})
	}
	out, def, cleanup := AugmentTools(context.Background(), "worker", []actool.CoreTool{tool("Bash"), tool("mobile_pipeline")})
	if cleanup != nil {
		defer cleanup()
	}
	if len(out) != 2 {
		t.Fatalf("deferral removed callable tools: got %d, want 2", len(out))
	}
	found := false
	for _, n := range def.Deferred {
		if n == "mobile_pipeline" {
			found = true
		}
		if n == "not_present" {
			t.Fatal("deferral advertised a tool that is not in the final tool set")
		}
	}
	if !found {
		t.Fatalf("mobile_pipeline not added to Deferred: %+v", def)
	}
	if def.Unlock == nil || !def.Unlock.Has("mobile_pipeline") {
		t.Fatal("dynamically deferred tool was not unlocked for ExecuteExtraTool")
	}
	global := false
	for _, n := range def.GlobalNames {
		if n == "mobile_pipeline" {
			global = true
		}
	}
	if !global {
		t.Fatalf("mobile_pipeline missing from deferred prompt block: %+v", def.GlobalNames)
	}
}

func TestDynamicDeferredToolCanBeDiscoveredExecutedAndPromoted(t *testing.T) {
	oldAug, oldRes, oldDef := CurrentToolAugment(), CurrentToolResolve(), CurrentToolDeferral()
	t.Cleanup(func() {
		SetToolAugment(oldAug)
		SetToolResolve(oldRes)
		SetToolDeferral(oldDef)
	})
	SetToolAugment(nil)
	SetToolResolve(nil)
	SetToolDeferral(func(_ context.Context, _ string, _ []actool.CoreTool) []string {
		return []string{"mobile_pipeline"}
	})
	called := false
	tool := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{
			Name:        name,
			Description: "test tool " + name,
			Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
				if name == "mobile_pipeline" {
					called = true
					return actool.Text("mobile ok"), nil
				}
				return actool.Text("ok"), nil
			},
		})
	}
	out, def, cleanup := AugmentTools(context.Background(), "worker", []actool.CoreTool{tool("Bash"), tool("mobile_pipeline")})
	if cleanup != nil {
		defer cleanup()
	}
	reg := actool.NewRegistry(out...)
	promoted := actool.NewPromoteSet()
	search := actool.NewSearchExtraToolsWithPromote(reg, def.Deferred, def.Unlock, promoted)
	exec := actool.NewExecuteExtraToolWithPromote(reg, def.Unlock, promoted)
	ctx := context.Background()
	res, err := search.Call(ctx, json.RawMessage(`{"query":"select:mobile_pipeline"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "mobile_pipeline") {
		t.Fatalf("deferred tool not discoverable: err=%v result=%q", err, res.Flatten())
	}
	if !promoted.Has("mobile_pipeline") {
		t.Fatal("deferred tool was not promoted after SearchExtraTools")
	}
	res, err = exec.Call(ctx, json.RawMessage(`{"tool_name":"mobile_pipeline","params":{}}`), nil)
	if err != nil || res.IsError || !called || !strings.Contains(res.Flatten(), "mobile ok") {
		t.Fatalf("deferred tool not callable through ExecuteExtraTool: err=%v called=%v result=%q", err, called, res.Flatten())
	}
}
