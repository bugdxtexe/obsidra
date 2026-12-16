package db

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// T130: a synthetic sentinel present in environment + DB settings must not leak
// through DB-layer RSI outputs (audit list, capability snapshot metrics, memory
// proposal/lesson projections) or JSON encoding of those outputs.
func TestSentinelSecretAbsentFromDBLayerRSIOutputs(t *testing.T) {
	d := openScratchDB(t, "_rsi_sentinel_db_it")
	ctx := context.Background()
	const sentinel = "SENTINEL_DB_LAYER_SECRET_44d1"
	t.Setenv("OBSIDRA_RSI_TEST_SENTINEL", sentinel)
	if err := d.SetSetting("rsi_test_sentinel_secret", sentinel); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key='rsi_test_sentinel_secret'`) })
	if _, err := AppendRSIAudit(ctx, d, RSIAuditEntry{Actor: "operator", Action: "test.sentinel", ObjectKind: "system", ObjectID: "1", Reason: "normal audit row"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	metrics, err := d.ComputeCapabilitySnapshot(ctx, now.Add(-time.Hour), now.Add(time.Hour), "test")
	if err != nil {
		t.Fatal(err)
	}
	audits, _, err := d.ListRSIAudit(ctx, RSIAuditFilter{Action: "test.sentinel"})
	if err != nil {
		t.Fatal(err)
	}
	props, _, err := d.ListMemoryProposals(ctx, MemoryProposalFilter{Status: MemoryProposalStatusPending}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]any{"audit": audits, "metrics": metrics, "proposals": props} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), sentinel) {
			t.Fatalf("%s output leaked DB/environment sentinel", name)
		}
	}
}
