package agent

import (
	"context"
	"encoding/json"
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

func int64ToString(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
