package tool

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// echoTool is a trivial deferred tool that echoes its "msg" param.
func echoTool() CoreTool {
	return Build(Spec{
		Name:        "echo",
		Description: "Echoes the msg parameter back.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"msg": map[string]any{"type": "string"}},
			"required":   []any{"msg"},
		},
		Run: func(_ context.Context, in json.RawMessage, _ *ToolContext) (Result, error) {
			var a struct {
				Msg string `json:"msg"`
			}
			_ = json.Unmarshal(in, &a)
			return Text("echo:" + a.Msg), nil
		},
	})
}

func TestUnlockSet(t *testing.T) {
	s := NewUnlockSet("a", "b")
	if !s.Has("a") || !s.Has("b") || s.Has("c") {
		t.Fatalf("seed wrong: %v", s.List())
	}
	s.Add("c")
	if !s.Has("c") {
		t.Fatal("Add failed")
	}
	if got := s.List(); len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("List not sorted/complete: %v", got)
	}
}

func TestRenderDeferredToolsBlock(t *testing.T) {
	if RenderDeferredToolsBlock(nil) != "" {
		t.Fatal("empty names should render empty")
	}
	out := RenderDeferredToolsBlock([]string{"mcp__b__y", "mcp__a__x"})
	if !strings.Contains(out, "<available-deferred-tools>") ||
		!strings.Contains(out, "mcp__a__x") || !strings.Contains(out, "mcp__b__y") ||
		!strings.Contains(out, ExecuteExtraToolName) {
		t.Fatalf("block missing parts:\n%s", out)
	}
	// sorted: a before b
	if strings.Index(out, "mcp__a__x") > strings.Index(out, "mcp__b__y") {
		t.Fatal("names not sorted")
	}
}

func TestSearchExtraTools(t *testing.T) {
	reg := NewRegistry(echoTool())
	search := NewSearchExtraTools(reg, []string{"echo"})

	// exact select
	r, _ := search.Call(context.Background(), json.RawMessage(`{"query":"select:echo"}`), nil)
	txt := r.Content[0].Text
	if !strings.Contains(txt, "## echo") || !strings.Contains(txt, "params schema") {
		t.Fatalf("select:echo missing schema:\n%s", txt)
	}
	// keyword
	r, _ = search.Call(context.Background(), json.RawMessage(`{"query":"echoes"}`), nil)
	if !strings.Contains(r.Content[0].Text, "## echo") {
		t.Fatalf("keyword search failed:\n%s", r.Content[0].Text)
	}
	// non-deferred direct tool in registry surfaces with a clear "already directly callable"
	// note so models searching SearchExtraTools("android_stealth_browse") never think it's missing.
	reg2 := NewRegistry(echoTool())
	search2 := NewSearchExtraTools(reg2, []string{"other"})
	r, _ = search2.Call(context.Background(), json.RawMessage(`{"query":"select:echo"}`), nil)
	if !strings.Contains(r.Content[0].Text, "## echo") || !strings.Contains(r.Content[0].Text, "already directly callable") {
		t.Fatalf("direct tool should surface with direct-callable note:\n%s", r.Content[0].Text)
	}
	r, _ = search2.Call(context.Background(), json.RawMessage(`{"query":"select:nonexistent"}`), nil)
	if !strings.Contains(r.Content[0].Text, "No matching") {
		t.Fatalf("unknown tool should still return no match:\n%s", r.Content[0].Text)
	}
}

func TestExecuteExtraTool(t *testing.T) {
	reg := NewRegistry(echoTool())
	unlock := NewUnlockSet("echo")
	exec := NewExecuteExtraTool(reg, unlock)

	// unlocked → runs
	r, _ := exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":{"msg":"hi"}}`), nil)
	if r.IsError || r.Content[0].Text != "echo:hi" {
		t.Fatalf("expected echo:hi, got %+v", r)
	}

	// locked → rejected
	locked := NewExecuteExtraTool(reg, NewUnlockSet())
	r, _ = locked.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":{"msg":"hi"}}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "not unlocked") {
		t.Fatalf("locked tool should be rejected, got %+v", r)
	}

	// unknown tool
	r, _ = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"nope","params":{}}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "unknown tool") {
		t.Fatalf("unknown tool should error, got %+v", r)
	}

	// invalid params (missing required msg) → schema validation error
	r, _ = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":{}}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "invalid params") {
		t.Fatalf("invalid params should error, got %+v", r)
	}

	// params absent entirely (provider/model emission dropped the nested
	// object — live evidence: workers retrying the wrapper shape forever)
	// → error must redirect to a direct call, which carries flat args.
	r, _ = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo"}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "call echo directly") {
		t.Fatalf("empty params should redirect to a direct call, got %+v", r)
	}

	// Handler-validated tools (no schema-required fields, like
	// android_stealth_browse whose handler checks url itself): absent
	// params reach the handler with {}, the handler errors, and the
	// error must STILL carry the direct-call redirect. Tools that
	// legitimately succeed on {} must pass through untouched.
	needURL := Build(Spec{
		Name:        "needurl",
		Description: "Opens a URL; handler validates url itself.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"url": map[string]any{"type": "string"}},
		},
		Run: func(_ context.Context, in json.RawMessage, _ *ToolContext) (Result, error) {
			var a struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(in, &a)
			if a.URL == "" {
				return Errorf("url is required"), nil
			}
			return Text("opened:" + a.URL), nil
		},
	})
	anyOK := Build(Spec{
		Name:        "anyok",
		Description: "Succeeds on empty params.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"q": map[string]any{"type": "string"}},
		},
		Run: func(_ context.Context, in json.RawMessage, _ *ToolContext) (Result, error) {
			return Text("ok"), nil
		},
	})
	reg2 := NewRegistry(needURL, anyOK)
	exec2 := NewExecuteExtraTool(reg2, NewUnlockSet("needurl", "anyok"))

	r, _ = exec2.Call(context.Background(), json.RawMessage(`{"tool_name":"needurl"}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "url is required") || !strings.Contains(r.Content[0].Text, "call needurl directly") {
		t.Fatalf("handler error on absent params must append direct-call redirect, got %+v", r)
	}

	r, _ = exec2.Call(context.Background(), json.RawMessage(`{"tool_name":"anyok"}`), nil)
	if r.IsError || r.Content[0].Text != "ok" {
		t.Fatalf("bare call that succeeds on {} must pass through untouched, got %+v", r)
	}
}

// TestResolveExtraToolParamsAllEnvelopeForms pins the shared resolver host
// gates rely on: every form ExecuteExtraTool executes must resolve here to the
// same tool name and parameter object.
func TestResolveExtraToolParamsAllEnvelopeForms(t *testing.T) {
	for name, raw := range map[string]string{
		"params object":      `{"tool_name":"echo","params":{"msg":"obj"}}`,
		"params JSON string": `{"tool_name":"echo","params":"{\"msg\":\"str\"}"}`,
		"params_json string": `{"tool_name":"echo","params_json":"{\"msg\":\"pj\"}"}`,
		"flat sibling keys":  `{"tool_name":"echo","msg":"flat"}`,
		"params null + flat": `{"tool_name":"echo","params":null,"msg":"flat-null"}`,
	} {
		t.Run(name, func(t *testing.T) {
			toolName, params, err := ResolveExtraToolParams(json.RawMessage(raw))
			if err != nil {
				t.Fatalf("ResolveExtraToolParams(%s): %v", raw, err)
			}
			if toolName != "echo" {
				t.Fatalf("toolName = %q, want echo", toolName)
			}
			var got struct {
				Msg string `json:"msg"`
			}
			if err := json.Unmarshal(params, &got); err != nil || got.Msg == "" {
				t.Fatalf("params = %s (err %v), want an object carrying msg", params, err)
			}
		})
	}
	// No parameters anywhere resolves to nil params (not an error): the invoker
	// decides whether the target tool tolerates {}.
	if toolName, params, err := ResolveExtraToolParams(json.RawMessage(`{"tool_name":"echo"}`)); err != nil || toolName != "echo" || len(params) != 0 {
		t.Fatalf("bare envelope = (%q, %s, %v), want (echo, nil, nil)", toolName, params, err)
	}
	for _, raw := range []string{`not-json`, `null`, `{}`, `{"tool_name":""}`, `{"tool_name":42}`, `{"params":{}}`} {
		if _, _, err := ResolveExtraToolParams(json.RawMessage(raw)); err == nil {
			t.Errorf("malformed envelope %q resolved without error", raw)
		}
	}
}

func TestExecuteExtraToolFlexibleParamFormsAndSchema(t *testing.T) {
	reg := NewRegistry(echoTool())
	unlock := NewUnlockSet("echo")
	exec := NewExecuteExtraTool(reg, unlock)

	// Schema must declare additionalProperties: true on params (strict/OpenRouter
	// gateways strip keys from untyped object schemas without it) and expose a
	// flat params_json string fallback.
	props, _ := exec.InputSchema()["properties"].(map[string]any)
	paramsSchema, _ := props["params"].(map[string]any)
	if ap, ok := paramsSchema["additionalProperties"].(bool); !ok || !ap {
		t.Fatalf("params schema must declare additionalProperties: true, got %+v", paramsSchema)
	}
	if pj, ok := props["params_json"].(map[string]any); !ok || pj["type"] != "string" {
		t.Fatalf("schema must declare params_json string fallback, got %+v", props["params_json"])
	}

	// 1. params passed as a JSON-encoded string (models often stringify nested objects).
	r, _ := exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":"{\"msg\":\"from-str\"}"}`), nil)
	if r.IsError || r.Content[0].Text != "echo:from-str" {
		t.Fatalf("JSON-string params must unwrap, got %+v", r)
	}

	// 2. params_json string fallback.
	r, _ = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params_json":"{\"msg\":\"from-pj\"}"}`), nil)
	if r.IsError || r.Content[0].Text != "echo:from-pj" {
		t.Fatalf("params_json string must work, got %+v", r)
	}

	// 3. Flat sibling keys alongside tool_name when params is absent.
	r, _ = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","msg":"from-flat"}`), nil)
	if r.IsError || r.Content[0].Text != "echo:from-flat" {
		t.Fatalf("flat sibling args must be recovered when params absent, got %+v", r)
	}
}
