package server

import (
	"reflect"
	"testing"

	"obsidra/account"
)

// TestMissingVaultRolesOnlyCountsVaultLinkedPrincipals is the regression guard
// for the task-145 "Requested roles with no observed principal yet: user, zota1,
// zota2, zota3, zota4" banner: 227 traffic principals existed, but their
// role_label is the traffic heuristic (member, device). Comparing that with the
// vault role names marked every vault role missing. Only a principal carrying a
// vault_account_ref links a vault role to traffic.
func TestMissingVaultRolesOnlyCountsVaultLinkedPrincipals(t *testing.T) {
	roleNames := []string{"user", "zota1", "zota2"}
	principals := []map[string]any{
		{"id": 1, "role_label": "member", "vault_account_ref": ""},
		{"id": 2, "role_label": "device", "vault_account_ref": ""},
		// An unlinked traffic principal whose heuristic label happens to equal a
		// vault role name must NOT satisfy that vault role.
		{"id": 3, "role_label": "zota1", "vault_account_ref": ""},
		{"id": 4, "role_label": "user", "vault_account_ref": "acct_1"},
	}
	got := missingVaultRoles(roleNames, principals)
	want := []string{"zota1", "zota2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("missing vault roles = %v, want %v (unlinked traffic principals must not satisfy a vault role, a vault-linked one must)", got, want)
	}
	// No linked principal at all -> every vault role is still missing.
	unlinked := missingVaultRoles(roleNames, []map[string]any{
		{"id": 1, "role_label": "member", "vault_account_ref": ""},
	})
	if !reflect.DeepEqual(unlinked, roleNames) {
		t.Fatalf("missing vault roles with no linked principal = %v, want %v", unlinked, roleNames)
	}
}

// TestVaultRecordBelongsToTaskScopesUnscopedAccountsToTaskHosts is the
// regression guard for the "zota1..zota4 / no traffic link" rows on task 145:
// those are the only unscoped (task_id 0) vault records, all on
// dashboard.metapwn.com. The overview calls the auth-matrix endpoint without a
// host filter, and the old filter admitted every task_id 0 record regardless of
// host. An unscoped record is now relevant only when its host is one of the
// task's hosts (exact, or a subdomain of a scoped root domain).
func TestVaultRecordBelongsToTaskScopesUnscopedAccountsToTaskHosts(t *testing.T) {
	basecampHosts := []string{"app.basecamp.com", "mcp.basecamp.com"}
	cases := []struct {
		name      string
		rec       account.PublicAccount
		host      string
		taskHosts []string
		want      bool
	}{
		{"task-linked account on task host", account.PublicAccount{TaskID: 145, Host: "app.basecamp.com"}, "", basecampHosts, true},
		{"unscoped record on unrelated host (zota1 case)", account.PublicAccount{TaskID: 0, Host: "dashboard.metapwn.com"}, "", basecampHosts, false},
		{"unscoped record on task host", account.PublicAccount{TaskID: 0, Host: "app.basecamp.com"}, "", basecampHosts, true},
		{"unscoped record on subdomain of scoped root domain", account.PublicAccount{TaskID: 0, Host: "api.basecamp.com"}, "", []string{"basecamp.com"}, true},
		{"unscoped record on suffix-lookalike host", account.PublicAccount{TaskID: 0, Host: "notbasecamp.com"}, "", []string{"basecamp.com"}, false},
		{"unscoped record on suffix-lookalike host 2", account.PublicAccount{TaskID: 0, Host: "basecamp.com.evil.test"}, "", []string{"basecamp.com"}, false},
		{"record linked to another task", account.PublicAccount{TaskID: 9, Host: "app.basecamp.com"}, "", basecampHosts, false},
		{"explicit host filter still matches unrelated task's record", account.PublicAccount{TaskID: 9, Host: "dashboard.metapwn.com"}, "dashboard.metapwn.com", basecampHosts, false},
		{"explicit host filter excludes task record on other host", account.PublicAccount{TaskID: 145, Host: "app.basecamp.com"}, "mcp.basecamp.com", basecampHosts, false},
		{"explicit host filter matches unscoped record", account.PublicAccount{TaskID: 0, Host: "dashboard.metapwn.com"}, "dashboard.metapwn.com", basecampHosts, true},
	}
	for _, tc := range cases {
		if got := vaultRecordBelongsToTask(tc.rec, 145, tc.host, tc.taskHosts); got != tc.want {
			t.Errorf("%s: vaultRecordBelongsToTask = %v, want %v", tc.name, got, tc.want)
		}
	}
}
