package db

import (
	"strings"
	"testing"
)

func TestNormalizeTrafficRefsRejectsMalformedIDs(t *testing.T) {
	bad := []string{
		"1797324694423924251-7900 role baseline own tx WAIT_PAY 200",
		"1797316341621367703-186\u200b_placeholder_do_not_use",
		"1797316341621367703-186\u200c-186",
		"1797324883431820984-8672.json? no such id",
		"1797\t323-1",
		"1797\n323-1",
	}
	for _, id := range bad {
		_, err := NormalizeTrafficRefs([]TrafficRef{{TrafficID: id, Role: "proof"}})
		if err == nil {
			t.Errorf("NormalizeTrafficRefs accepted malformed traffic_id %q", id)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, "invalid traffic_id") || strings.Contains(msg, "sql: no rows") {
			t.Errorf("malformed id %q error = %q, want actionable invalid traffic_id validation", id, msg)
		}
	}
}

func TestNormalizeTrafficRefsAcceptsRealIDs(t *testing.T) {
	refs := []TrafficRef{
		{TrafficID: "1797323142193253165-4049", Role: "proof"},
		{TrafficID: "browser-abc123", Role: "baseline"},
		{TrafficID: "ex-1"}, // legacy/test exchange id
	}
	got, err := NormalizeTrafficRefs(refs)
	if err != nil {
		t.Fatalf("NormalizeTrafficRefs: %v", err)
	}
	if len(got) != 3 || got[2].Role != "supporting" {
		t.Fatalf("NormalizeTrafficRefs = %+v, want 3 refs and default role supporting", got)
	}
}

func TestNormalizeTrafficRefsAcceptsFlowIDAlias(t *testing.T) {
	got, err := NormalizeTrafficRefs([]TrafficRef{{FlowID: "flow-123", Role: "proof"}})
	if err != nil || len(got) != 1 || got[0].TrafficID != "flow-123" || got[0].FlowID != "flow-123" {
		t.Fatalf("flow_id alias normalization = %+v err=%v", got, err)
	}
	if _, err := NormalizeTrafficRefs([]TrafficRef{{TrafficID: "a", FlowID: "b"}}); err == nil {
		t.Fatal("mismatched traffic_id/flow_id must be rejected")
	}
}
