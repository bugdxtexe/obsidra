package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "obsidra-sdk/tool"
)

// Tool-side errors from an untrusted target tool are platform/tool messages,
// not target-controlled content. They must not be wrapped in the untrusted
// target boundary (task 84: traffic_get miss reported as
// <UNTRUSTED_TARGET_DATA ...>traffic: no captured row...).
func TestSinglePageBudgetDoesNotWrapUntrustedToolErrors(t *testing.T) {
	errTool := actool.Build(actool.Spec{
		Name: "traffic_get", Description: "x", Schema: obj(nil),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Errorf(`traffic: no captured row with id "missing" (re-run traffic_search)`), nil
		},
	})
	res, err := WrapSinglePageOutputBudget([]actool.CoreTool{errTool}, t.TempDir(), 4096)[0].
		Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("error flag lost")
	}
	text := res.Flatten()
	if strings.Contains(text, "<UNTRUSTED_TARGET_DATA") || strings.Contains(text, "untrusted") {
		t.Fatalf("tool error wrongly wrapped as untrusted target data: %q", text)
	}
	if !strings.Contains(text, "no captured row") {
		t.Fatalf("error text lost: %q", text)
	}

	okTool := actool.Build(actool.Spec{
		Name: "traffic_get", Description: "x", Schema: obj(nil),
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("target response body"), nil
		},
	})
	okRes, err := WrapSinglePageOutputBudget([]actool.CoreTool{okTool}, t.TempDir(), 4096)[0].
		Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if okRes.IsError || !strings.Contains(okRes.Flatten(), "<UNTRUSTED_TARGET_DATA") {
		t.Fatalf("successful target data still needs the untrusted boundary: %q", okRes.Flatten())
	}
}
