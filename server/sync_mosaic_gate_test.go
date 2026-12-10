package server

import (
	"fmt"
	"testing"
	"time"
)

// ssTestServer builds a PG-backed Server for tests (relocated from the
// removed legacy asset-sync gate test; shared by all mosaic sync tests).
func ssTestServer(t *testing.T) *Server {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return &Server{m: m}
}

func installGlobalBlockRule(t *testing.T, s *Server, kind, pattern string) {
	t.Helper()
	rule, err := s.m.pg.CreateAssetInterceptRule(kind, pattern, "mosaic gate test", true)
	if err != nil {
		t.Fatalf("create global rule: %v", err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM asset_intercept_rules WHERE id=$1`, rule.ID) })
}

// Mirror of the legacy asset-sync gate test: mosaic-synced assets must pass the
// same shared ingestion gate (global block-list) as every other source.

func TestMosaicSyncHonoursTheGlobalBlockList(t *testing.T) {
	s := ssTestServer(t)
	stamp := time.Now().UnixNano()
	blocked := fmt.Sprintf("blocked-%d.example", stamp)
	allowed := fmt.Sprintf("allowed-%d.example", stamp)
	installGlobalBlockRule(t, s, "exact_domain", blocked)

	as := s.m.Assets()
	synced := map[string]int{}

	reason := s.msIngest(as, msHost{Host: blocked, IPs: []string{"203.0.113.9"}}, synced, map[string]bool{"subdomain": true, "service": true, "ip": true, "endpoint": true})
	if reason == "" {
		t.Fatal("a subdomain on the global block-list must be refused by the mosaic sync, not silently written")
	}
	if synced["subdomain"] != 0 {
		t.Fatalf("a refused subdomain was counted as synced: %v", synced)
	}
	var persisted int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM assets WHERE domain = $1`, blocked).Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatalf("the blocked host was written as an asset anyway (%d rows)", persisted)
	}

	// Control: an allowed host syncs and persists.
	if reason := s.msIngest(as, msHost{Host: allowed, IPs: []string{"203.0.113.10"}}, synced, map[string]bool{"subdomain": true, "service": true, "ip": true, "endpoint": true}); reason != "" {
		t.Fatalf("allowed host refused: %s", reason)
	}
	if synced["subdomain"] != 1 {
		t.Fatalf("allowed host not counted as synced: %v", synced)
	}
}
