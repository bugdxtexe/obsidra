package server

import (
	"reflect"
	"testing"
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
