package guard

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/hook"
	"obsidra/db"
	"obsidra/intercept"
)

// TestGuardBlocksWhenInterceptRulesFailToLoad (GD-7): when the intercept rule
// store is unreachable, the guard must block the call — previously a load
// error degraded to "no rule matched" and the call was allowed ungated.
func TestGuardBlocksWhenInterceptRulesFailToLoad(t *testing.T) {
	sqlDB, err := sql.Open("pgx", "postgres://invalid:invalid@127.0.0.1:1/obsidra_test")
	if err != nil {
		t.Fatalf("open sql DB: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("close sql DB: %v", err)
	}
	g := NewWithInterceptor(intercept.New(&db.DB{DB: sqlDB}))

	ev := hook.Event{Type: hook.PreToolUse, ToolName: "Bash", Input: json.RawMessage(`{"command":"echo gd7-guard-probe"}`)}
	res := g.preToolUse(context.Background(), ev)
	if res.Decision != "block" {
		t.Fatalf("call was not blocked when intercept rules failed to load: %+v", res)
	}
	if !strings.Contains(res.Message, "failed to load") {
		t.Fatalf("block message does not explain the load failure: %q", res.Message)
	}
}
