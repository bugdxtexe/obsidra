package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	acperm "obsidra-sdk/permission"
	"obsidra/account"
)

func TestObsidraTestAccountRoleCoverageMergesVaultAndObserved(t *testing.T) {
	prev := CurrentAccountRoleCoverageForTask()
	t.Cleanup(func() { SetAccountRoleCoverageForTask(prev) })

	vault := newFakeAccountVault(
		account.Account{ID: "a1", Host: "target.example", Role: "admin", Email: "admin@example.test", Status: "verified", SessionAuthHeader: "Bearer x"},
		account.Account{ID: "a2", Host: "target.example", Role: "viewer", Email: "viewer@example.test", Status: "verified"},
		account.Account{ID: "a3", Host: "other.example", Role: "admin", Email: "other@example.test", Status: "verified"},
	)
	var gotTask, gotHost string
	SetAccountRoleCoverageForTask(func(_ context.Context, taskID int64, host string) (map[string]any, error) {
		gotTask, gotHost = int64ToString(taskID), host
		return map[string]any{
			"observed_principals": []map[string]any{
				{"id": 7, "role_label": "admin", "tenant_label": "admin@example.test", "vault_account_ref": "a1"},
			},
			"matrix": map[string]any{"total": 4, "untested": 3, "anomaly_candidate": 1},
		}, nil
	})
	tool := newObsidraTestAccountTool(accountToolDependencies{
		loadVault: func() (accountVault, error) { return vault, nil },
	})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42})
	result, err := tool.Call(ctx, json.RawMessage(`{"action":"role_coverage","host":"target.example"}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("role_coverage failed: err=%v result=%s", err, result.Flatten())
	}
	if gotTask != "42" || gotHost != "target.example" {
		t.Fatalf("coverage hook got task=%q host=%q", gotTask, gotHost)
	}
	var out struct {
		RequestedRoles []struct {
			Role  string `json:"role"`
			Count int    `json:"count"`
		} `json:"requested_roles"`
		MissingRoles []string       `json:"missing_roles"`
		Matrix       map[string]any `json:"matrix"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &out); err != nil {
		t.Fatalf("decode role_coverage: %v: %s", err, result.Flatten())
	}
	if len(out.RequestedRoles) != 2 {
		t.Fatalf("requested roles = %+v, want admin and viewer", out.RequestedRoles)
	}
	if len(out.MissingRoles) != 1 || out.MissingRoles[0] != "viewer" {
		t.Fatalf("missing roles = %v, want [viewer]", out.MissingRoles)
	}
	if out.Matrix["total"] != float64(4) {
		t.Fatalf("matrix = %+v", out.Matrix)
	}
}

func TestObsidraTestAccountRegisterRejectsPartialRolesList(t *testing.T) {
	tool := newObsidraTestAccountTool(accountToolDependencies{
		loadVault: func() (accountVault, error) { return newFakeAccountVault(), nil },
		authorize: func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() },
	})
	result := callAccountTool(t, tool, `{"action":"register","host":"target.example","max_accounts":2,"roles":["admin"]}`)
	if !result.IsError || !strings.Contains(result.Flatten(), "roles must match the requested account count") {
		t.Fatalf("partial roles result = %q", result.Flatten())
	}
}

func TestObsidraTestAccountLeaseRetriesNextCandidateAfterRace(t *testing.T) {
	vault := newFakeAccountVault(
		account.Account{ID: "a1", Host: "target.example", Role: "admin", Status: "verified"},
		account.Account{ID: "a2", Host: "target.example", Role: "viewer", Status: "verified"},
	)
	vault.acquireErrAt = 1
	vault.acquireErr = account.ErrLeaseHeld
	tool := newObsidraTestAccountTool(accountToolDependencies{
		loadVault: func() (accountVault, error) { return vault, nil },
	})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7, IntentID: 9})
	result, err := tool.Call(ctx, json.RawMessage(`{"action":"lease","host":"target.example","slots":1}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("lease retry failed: err=%v result=%s", err, result.Flatten())
	}
	var out struct {
		Count      int      `json:"count"`
		SkippedIDs []string `json:"skipped_ids"`
		Accounts   []struct {
			ID string `json:"id"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal([]byte(result.Flatten()), &out); err != nil {
		t.Fatalf("decode lease result: %v", err)
	}
	if out.Count != 1 || len(out.Accounts) != 1 || out.Accounts[0].ID != "a2" {
		t.Fatalf("lease result = %s", result.Flatten())
	}
	if len(out.SkippedIDs) != 1 || out.SkippedIDs[0] != "a1" {
		t.Fatalf("skipped ids = %v, want [a1]", out.SkippedIDs)
	}
}

func int64ToString(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestObsidraTestAccountRoleCoverageScopesVaultToTask is the regression guard
// for the agent-facing side of the "zota1..zota4" bug: the vault is shared by
// every task (466 accounts across dozens of targets). Without a task scope,
// role_coverage listed every vault record as a "requested role" of the current
// task — including 4 unscoped dashboard.metapwn.com accounts (zota1..zota4)
// and accounts linked to other tasks.
func TestObsidraTestAccountRoleCoverageScopesVaultToTask(t *testing.T) {
	prev := CurrentAccountRoleCoverageForTask()
	t.Cleanup(func() { SetAccountRoleCoverageForTask(prev) })

	vault := newFakeAccountVault(
		account.Account{ID: "task-user", Host: "app.basecamp.com", Role: "user", Email: "u@example.test", TaskID: 145},
		account.Account{ID: "other-task-admin", Host: "app.basecamp.com", Role: "admin", Email: "a@example.test", TaskID: 99},
		account.Account{ID: "zota1", Host: "dashboard.metapwn.com", Role: "zota1", Email: "z1@metapwn.com"},
		account.Account{ID: "unscoped-task-host", Host: "mcp.basecamp.com", Role: "guest", Email: "g@example.test"},
	)
	SetAccountRoleCoverageForTask(func(_ context.Context, taskID int64, host string) (map[string]any, error) {
		return map[string]any{
			"observed_principals": []map[string]any{},
			"matrix":              map[string]any{"total": 0},
			"task_hosts":          []string{"app.basecamp.com", "mcp.basecamp.com"},
		}, nil
	})
	tool := newObsidraTestAccountTool(accountToolDependencies{
		loadVault: func() (accountVault, error) { return vault, nil },
	})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 145})

	roleNames := func(raw string) []string {
		var out struct {
			RequestedRoles []struct {
				Role string `json:"role"`
			} `json:"requested_roles"`
		}
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatalf("decode role_coverage: %v: %s", err, raw)
		}
		names := make([]string, 0, len(out.RequestedRoles))
		for _, r := range out.RequestedRoles {
			names = append(names, r.Role)
		}
		return names
	}

	// No host filter: task-linked accounts + unscoped accounts on a task host.
	result, err := tool.Call(ctx, json.RawMessage(`{"action":"role_coverage"}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("role_coverage failed: err=%v result=%s", err, result.Flatten())
	}
	got := roleNames(result.Flatten())
	want := []string{"guest", "user"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("role_coverage roles without host = %v, want %v (zota1 and other-task admin must not appear)", got, want)
	}

	// Host filter: only accounts on that host that belong to this task (or are unscoped).
	result, err = tool.Call(ctx, json.RawMessage(`{"action":"role_coverage","host":"app.basecamp.com"}`), nil)
	if err != nil || result.IsError {
		t.Fatalf("role_coverage with host failed: err=%v result=%s", err, result.Flatten())
	}
	got = roleNames(result.Flatten())
	if !reflect.DeepEqual(got, []string{"user"}) {
		t.Fatalf("role_coverage roles for host=app.basecamp.com = %v, want [user] (other-task admin excluded, guest is on another host)", got)
	}
}
