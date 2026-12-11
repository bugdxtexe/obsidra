package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"iter"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra-sdk/llm"
	"obsidra-sdk/tool"
	"obsidra/account"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/guard"
	"obsidra/intercept"
)

type accountApprovalProvider struct {
	input       json.RawMessage
	preToolText string
	mu          sync.Mutex
	turn        int
}

func (p *accountApprovalProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.mu.Lock()
	p.turn++
	turn := p.turn
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		if turn == 1 {
			beforeTool := "preparing the requested account action"
			if p.preToolText != "" {
				beforeTool = p.preToolText
			}
			for _, event := range []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: beforeTool},
				{Type: llm.SEToolUseStart, ToolID: "real-account-call", ToolName: "obsidra_test_account"},
				{Type: llm.SEToolInputJSON, Text: string(p.input)},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			} {
				if !yield(event, nil) {
					return
				}
			}
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "account action completed"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *accountApprovalProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("account approval provider unexpectedly used non-streaming completion")
}

func TestAccountToolRealRuntimeEnableResolveAndApproval(t *testing.T) {
	baseDSN, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	databaseName := fmt.Sprintf("obsidra_account_tool_test_%d", time.Now().UnixNano())
	parsedDSN, err := url.Parse(baseDSN)
	if err != nil || parsedDSN.Scheme == "" {
		t.Fatalf("invalid PostgreSQL test DSN: %v", err)
	}
	parsedDSN.Path = "/" + databaseName
	t.Setenv("OBSIDRA_PG_DSN", parsedDSN.String())
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer func() {
		_ = m.Close()
		adminDSN := *parsedDSN
		adminDSN.Path = "/postgres"
		admin, err := sql.Open("pgx", adminDSN.String())
		if err == nil {
			_, err = admin.Exec(`DROP DATABASE "` + databaseName + `"`)
			_ = admin.Close()
		}
		if err != nil {
			t.Logf("drop isolated test database: %v", err)
		}
	}()
	t.Setenv("HOME", t.TempDir())
	accountsPath, _, err := account.DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	if err := account.NewVault(accountsPath).Save(account.Account{
		ID: "revealed", Host: "target.example", Provider: "mailtm",
		Password: "server-password-canary-f40d20b4", ProviderToken: "server-token-canary-93ee8bd1",
	}); err != nil {
		t.Fatalf("seed real protected account: %v", err)
	}

	priorResolve := agent.CurrentToolResolve()
	priorAuthorization := agent.AuthorizeAccountAction
	t.Cleanup(func() {
		agent.SetToolResolve(priorResolve)
		agent.AuthorizeAccountAction = priorAuthorization
	})
	wireToolsWithAccounts(m)

	accountRow, err := m.pg.GetTool("obsidra_test_account")
	if err != nil || accountRow == nil {
		t.Fatalf("real server wiring did not seed account tool: %v", err)
	}
	if !accountRow.Enabled || !reflect.DeepEqual(accountRow.Agents, []string{"mainagent", "planner", "worker"}) {
		t.Fatalf("account seed enabled=%v agents=%v; want enabled with the default worker bindings", accountRow.Enabled, accountRow.Agents)
	}
	if accountToolFromList(agent.ToolResolve(context.Background(), "worker", nil)) == nil {
		t.Fatal("real runtime did not inject the default-bound account tool")
	}

	if err := m.pg.UpdateTool(accountRow.Key, accountRow.Description, accountRow.Schema, mustJSON([]string{"worker"}), true); err != nil {
		t.Fatalf("enable and bind real account row: %v", err)
	}
	resolved := accountToolFromList(agent.ToolResolve(context.Background(), "worker", nil))
	if resolved == nil {
		t.Fatal("real buildDomainReg/wireTools path did not inject the enabled and bound account tool")
	}

	for _, test := range []struct {
		name        string
		approve     bool
		input       string
		reveal      bool
		preToolText string
	}{
		{name: "human deny", approve: false, input: `{"action":"import","id":"real-runtime-deny","host":"target.example","password":"server-password-canary-f40d20b4","provider_token":"server-token-canary-93ee8bd1"}`},
		{name: "denied pre-tool disclosure", approve: false, input: `{"action":"import","id":"real-runtime-pre-tool","host":"target.example","password":"server-password-canary-f40d20b4"}`, preToolText: "pre-tool secret: server-password-canary-f40d20b4"},
		{name: "human allow", approve: true, input: `{"action":"import","id":"real-runtime-allow","host":"target.example","password":"server-password-canary-f40d20b4","provider_token":"server-token-canary-93ee8bd1"}`},
		{name: "revealed get", approve: true, reveal: true, input: `{"action":"get","id":"revealed","reveal":true}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			task, err := m.CreateTask("account capture "+test.name, "secret metadata only", nil, 0, 0)
			if err != nil {
				t.Fatalf("create activity task: %v", err)
			}
			chat := agent.NewChatAgent(&accountApprovalProvider{input: json.RawMessage(test.input), preToolText: test.preToolText}, "test", t.TempDir(), nil, 10000)
			chat.SetGuard(guard.NewWithInterceptor(m.interceptor))
			type response struct {
				text string
				err  error
			}
			completed := make(chan response, 1)
			ctx, cancel := context.WithCancel(intercept.WithTaskContext(context.Background(), task.ID, "worker", func(activity db.Activity) {
				_, _ = task.Store.AppendActivity(activity)
			}))
			defer cancel()
			go func() {
				text, err := chat.Chat(ctx, "worker", test.name, "perform the requested account action", 2, 0, false, func(activity db.Activity) {
					_, _ = task.Store.AppendActivity(activity)
				})
				completed <- response{text: text, err: err}
			}()

			var pendingID int64
			deadline := time.Now().Add(5 * time.Second)
			for pendingID == 0 && time.Now().Before(deadline) {
				pending, err := m.pg.ListPendingIntercepts()
				if err != nil {
					t.Fatalf("list real pending approvals: %v", err)
				}
				for _, record := range pending {
					if record.TaskID != nil && *record.TaskID == task.ID && record.ToolName == "obsidra_test_account" {
						if strings.Contains(string(record.ToolInput), "server-password-canary") || strings.Contains(string(record.ToolInput), "server-token-canary") {
							t.Fatalf("approval record exposed account secrets: %s", record.ToolInput)
						}
						pendingID = record.ID
						break
					}
				}
				if pendingID == 0 {
					time.Sleep(10 * time.Millisecond)
				}
			}
			if pendingID == 0 {
				t.Fatal("sensitive account call did not enter the real approval workflow")
			}
			if err := m.interceptor.Decide(pendingID, test.approve); err != nil {
				t.Fatalf("decide real approval: %v", err)
			}

			select {
			case got := <-completed:
				if got.err != nil {
					t.Fatalf("production ChatAgent failed: %v", got.err)
				}
				for _, canary := range []string{"server-password-canary", "server-token-canary"} {
					if strings.Contains(got.text, canary) {
						t.Fatalf("chat response exposed secret material: %q", got.text)
					}
				}
			case <-time.After(5 * time.Second):
				t.Fatal("real approval decision did not release the account action")
			}

			persisted, err := m.pg.GetInterceptDetail(pendingID)
			if err != nil || persisted.Audit == nil {
				t.Fatalf("approval has no persisted correlated audit: %v", err)
			}
			if persisted.Audit.Correlation != "exact" {
				t.Fatalf("approval correlation = %q, want exact sanitized correlation", persisted.Audit.Correlation)
			}
			auditJSON, err := json.Marshal(persisted)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(auditJSON), "server-password-canary") || strings.Contains(string(auditJSON), "server-token-canary") {
				t.Fatalf("persisted approval audit exposed secrets: %s", auditJSON)
			}
			activities, _, err := task.Store.ActivityList(nil, 0, 1000)
			if err != nil {
				t.Fatal(err)
			}
			foundMarker := false
			for _, activity := range activities {
				detail, err := task.Store.ActivityDetail(activity.ID)
				if err != nil {
					t.Fatal(err)
				}
				blob, err := json.Marshal(activity)
				if err != nil {
					t.Fatal(err)
				}
				combined := string(blob) + detail
				if strings.Contains(combined, "server-password-canary") || strings.Contains(combined, "server-token-canary") {
					t.Fatalf("persisted %s activity exposed secrets: %s", activity.Kind, combined)
				}
				if strings.Contains(combined, "OBSIDRA_TEST_ACCOUNT_REVEAL_NOT_RECORDED") {
					foundMarker = true
				}
			}
			if test.reveal && !foundMarker {
				t.Fatal("persisted reveal output lacks the disclosure marker")
			}
		})
	}
}

func accountToolFromList(tools []tool.CoreTool) tool.CoreTool {
	for _, candidate := range tools {
		if candidate.Name() == "obsidra_test_account" {
			return candidate
		}
	}
	return nil
}

func TestAccountToolSeedParity(t *testing.T) {
	baseDSN, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	databaseName := fmt.Sprintf("obsidra_account_seed_parity_%d", time.Now().UnixNano())
	parsedDSN, err := url.Parse(baseDSN)
	if err != nil || parsedDSN.Scheme == "" {
		t.Fatalf("invalid PostgreSQL test DSN: %v", err)
	}
	parsedDSN.Path = "/" + databaseName
	t.Setenv("OBSIDRA_PG_DSN", parsedDSN.String())
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer func() {
		_ = m.Close()
		adminDSN := *parsedDSN
		adminDSN.Path = "/postgres"
		admin, err := sql.Open("pgx", adminDSN.String())
		if err == nil {
			_, err = admin.Exec(`DROP DATABASE "` + databaseName + `"`)
			_ = admin.Close()
		}
		if err != nil {
			t.Logf("drop isolated parity database: %v", err)
		}
	}()
	t.Setenv("HOME", t.TempDir())

	priorResolve := agent.CurrentToolResolve()
	priorAuthorization := agent.AuthorizeAccountAction
	t.Cleanup(func() {
		agent.SetToolResolve(priorResolve)
		agent.AuthorizeAccountAction = priorAuthorization
	})

	var seed agent.ToolSeed
	seedCount := 0
	for _, candidate := range agent.BuiltinToolSeeds() {
		if candidate.Key == "obsidra_test_account" {
			seed = candidate
			seedCount++
		}
	}
	if seedCount != 1 {
		t.Fatalf("BuiltinToolSeeds account entries = %d, want exactly one", seedCount)
	}
	if !reflect.DeepEqual(seed.Agents, []string{"mainagent", "planner", "worker"}) {
		t.Fatalf("seed agents = %#v, want mainagent,planner,worker", seed.Agents)
	}

	wireToolsWithAccounts(m)
	codeBound := buildDomainReg(m.Assets(), nil)["obsidra_test_account"]
	if codeBound == nil {
		t.Fatal("production domain registry lacks the code-bound account handler")
	}
	if seed.Desc != codeBound.Description() || !reflect.DeepEqual(seed.Schema, codeBound.InputSchema()) {
		t.Fatal("catalog seed description/schema diverged from the code-bound account handler")
	}

	row, err := m.pg.GetTool("obsidra_test_account")
	if err != nil || row == nil {
		t.Fatalf("seeded account row is unavailable: %v", err)
	}
	if !row.Enabled || row.Kind != "builtin" || !reflect.DeepEqual(row.Agents, []string{"mainagent", "planner", "worker"}) {
		t.Fatalf("account row enabled=%v kind=%q agents=%#v, want enabled builtin with default bindings", row.Enabled, row.Kind, row.Agents)
	}
	if row.Description != seed.Desc {
		t.Fatalf("stored description diverged from BuiltinToolSeeds: %q != %q", row.Description, seed.Desc)
	}
	var storedSchema map[string]any
	if err := json.Unmarshal(row.Schema, &storedSchema); err != nil {
		t.Fatalf("decode stored account schema: %v", err)
	}
	var decodedSeedSchema map[string]any
	if err := json.Unmarshal(mustJSON(seed.Schema), &decodedSeedSchema); err != nil {
		t.Fatalf("normalize seed schema for JSON parity: %v", err)
	}
	if !reflect.DeepEqual(storedSchema, decodedSeedSchema) {
		t.Fatal("stored schema diverged from BuiltinToolSeeds")
	}

	ctx := context.Background()
	for _, agentKey := range []string{"mainagent", "planner", "worker"} {
		if got := accountToolFromList(agent.ToolResolve(ctx, agentKey, []tool.CoreTool{codeBound})); got == nil {
			t.Fatalf("ToolResolve dropped the default-bound account tool for %s", agentKey)
		}
	}
	for _, agentKey := range []string{"auto", "pentest"} {
		if got := accountToolFromList(agent.ToolResolve(ctx, agentKey, []tool.CoreTool{codeBound})); got != nil {
			t.Fatalf("account tool leaked to unbound agent %s", agentKey)
		}
		if got := accountToolFromList(agent.ToolResolve(ctx, agentKey, nil)); got != nil {
			t.Fatalf("ToolResolve injected the account tool for unbound agent %s", agentKey)
		}
	}
	if err := m.pg.UpdateTool(row.Key, row.Description, row.Schema, mustJSON([]string{"worker"}), true); err != nil {
		t.Fatalf("explicitly bind worker: %v", err)
	}
	if got := accountToolFromList(agent.ToolResolve(ctx, "mainagent", []tool.CoreTool{codeBound})); got != nil {
		t.Fatal("worker-only binding leaked into mainagent")
	}
	resolved := accountToolFromList(agent.ToolResolve(ctx, "worker", nil))
	if resolved == nil {
		t.Fatal("ToolResolve did not inject the explicitly bound code handler")
	}
	result, err := resolved.Call(ctx, json.RawMessage(`{"action":"plan","host":"parity.example"}`), nil)
	if err != nil {
		t.Fatalf("call resolved code handler: %v", err)
	}
	if result.IsError || !strings.Contains(result.Flatten(), `"network_requests":0`) {
		t.Fatalf("resolved code handler plan = %q", result.Flatten())
	}
}
