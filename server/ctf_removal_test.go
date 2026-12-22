package server

import "testing"

// Old deployments seeded two CTF-only flag-gap ledger tools. The feature is
// removed from the agent code; the one-shot startup cleanup must delete their
// catalog rows so they do not stay visible or bound in existing DBs.
func TestRemoveCTFFlagGapTools(t *testing.T) {
	f := newAPIFixture(t)
	s := &Server{m: &Manager{pg: f.pg}}
	for _, key := range []string{"flag_gap_ledger", "record_flag_gap"} {
		if _, err := f.pg.Exec(`INSERT INTO tools(key) VALUES($1) ON CONFLICT (key) DO NOTHING`, key); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.pg.Exec(`DELETE FROM settings WHERE key='remove_ctf_flag_gap_tools_v1'`); err != nil {
		t.Fatal(err)
	}
	s.removeCTFFlagGapTools()
	var n int
	if err := f.pg.QueryRow(`SELECT count(*) FROM tools WHERE key IN ('flag_gap_ledger','record_flag_gap')`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("flag-gap ledger tool rows were not removed: %d remain", n)
	}
}
