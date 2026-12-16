package server

import (
	"os"
	"testing"

	"obsidra/db"
)

// T094/T131 scope-gate regression baseline. The RSI feature set (v62–v69) is
// additive and must not change any pre-feature target-facing scope decision:
// declared hosts allow only what the scope rules cover, undeclared tasks keep
// the documented permissive "not declared yet" semantics, the default egress
// policy stays "warn" (block is opt-in), and a scope lookup error fails closed.
// The RSI diff adds no new target-facing egress path: the only outbound probe is
// the pre-existing worker gateway (which now merely records edge classification
// columns on the same request).
func TestScopeGateBaselineDeclaredUndeclaredWarningAndDBError(t *testing.T) {
	_, pg := rsiTestServerWithDB(t)
	task, err := pg.CreateTask("scope gate regression example.com", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	as := pg.Assets()

	// Undeclared task: TaskAllowsHost is permissive ("not declared yet", the
	// approval/guard gate stays in front of the action), while the authorization
	// check falls back to the task input's explicit targets only.
	if ok, err := as.TaskAllowsHost(task.ID, "other.example.test"); err != nil || !ok {
		t.Fatalf("undeclared TaskAllowsHost = (%v,%v), want (true,nil)", ok, err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "example.com"); err != nil || !ok {
		t.Fatalf("undeclared explicit-target authorized = (%v,%v), want (true,nil)", ok, err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "other.example.test"); err != nil || ok {
		t.Fatalf("undeclared non-target authorized = (%v,%v), want (false,nil)", ok, err)
	}
	// Declared exact host: only that host is authorized, not its subdomains.
	if _, err := as.AddAgentScope(task.ID, "subdomain", "app.example.test", "declared host", "manual"); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "app.example.test"); err != nil || !ok {
		t.Fatalf("declared host denied: (%v,%v)", ok, err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "evil.app.example.test"); err != nil || ok {
		t.Fatalf("sibling of exact host allowed: (%v,%v)", ok, err)
	}
	// Declared root domain covers its tree.
	if _, err := as.AddAgentScope(task.ID, "root_domain", "wild.example.test", "wildcard", "manual"); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "deep.child.wild.example.test"); err != nil || !ok {
		t.Fatalf("root_domain child denied: (%v,%v)", ok, err)
	}
	// Exclusion overrides declaration.
	if _, err := pg.Exec(`INSERT INTO task_scope_exclusion (task_id, domain, reason) VALUES ($1,'app.example.test','explicit exclusion')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if ok, err := as.TaskAllowsHostAuthorized(task.ID, "app.example.test"); err != nil || ok {
		t.Fatalf("excluded host allowed: (%v,%v)", ok, err)
	}
	// Empty host is always denied; no-task context keeps its deliberate sentinel.
	if ok, err := as.TaskAllowsHost(task.ID, "  "); err != nil || ok {
		t.Fatalf("empty host allowed: (%v,%v)", ok, err)
	}
	if ok, err := as.TaskAllowsHost(0, "anything.example"); err != nil || !ok {
		t.Fatalf("no-task sentinel changed: (%v,%v)", ok, err)
	}

	// Warning baseline: egress policy defaults to "warn" (record, do not stall);
	// "block" is opt-in; unknown stored values fall back to warn; validation
	// rejects anything but warn/block.
	prev, hadPrev, prevErr := pg.GetSetting(egressScopeModeSetting)
	t.Cleanup(func() {
		if hadPrev && prevErr == nil {
			_ = pg.SetSetting(egressScopeModeSetting, prev)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, egressScopeModeSetting)
		}
	})
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, egressScopeModeSetting)
	if got := egressScopeModeSettingValue(pg); got != "warn" {
		t.Fatalf("default egress scope mode = %q, want warn", got)
	}
	_ = pg.SetSetting(egressScopeModeSetting, "block")
	if got := egressScopeModeSettingValue(pg); got != "block" {
		t.Fatalf("explicit block mode = %q", got)
	}
	_ = pg.SetSetting(egressScopeModeSetting, "bogus")
	if got := egressScopeModeSettingValue(pg); got != "warn" {
		t.Fatalf("invalid stored mode fell back to %q, want warn", got)
	}
	if m, err := normalizeEgressScopeMode(""); err != nil || m != "warn" {
		t.Fatalf("normalize empty = (%q,%v)", m, err)
	}
	if _, err := normalizeEgressScopeMode("bogus"); err == nil {
		t.Fatal("invalid egress mode accepted")
	}

	// Scope DB error: a failed lookup fails closed and returns the error.
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		t.Skip("OBSIDRA_PG_DSN not set; DB-error baseline not exercised")
	}
	bad, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open scratch handle: %v", err)
	}
	_ = bad.Close()
	if ok, err := bad.Assets().TaskAllowsHost(task.ID, "app.example.test"); err == nil || ok {
		t.Fatalf("closed-DB TaskAllowsHost = (%v,%v), want (false,error)", ok, err)
	}
	if ok, err := bad.Assets().TaskAllowsHostAuthorized(task.ID, "app.example.test"); err == nil || ok {
		t.Fatalf("closed-DB TaskAllowsHostAuthorized = (%v,%v), want (false,error)", ok, err)
	}
}
