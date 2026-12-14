package agent

import "testing"

// Hidden endpoints and JS-mined inputs are the easiest thing to miss. Their
// backlog must be among the LAST sections sacrificed when the planner overview
// is trimmed, so a tight context never hides untested canonical routes/inputs.
func TestOverviewDropOrderKeepsHiddenEndpointBacklog(t *testing.T) {
	pos := map[string]int{}
	for i, name := range overviewDropOrder {
		pos[name] = i
	}
	for _, keep := range []string{"canonical_surface_backlog", "chain_opportunities", "transfer_opportunities", "coverage_ledger"} {
		p, ok := pos[keep]
		if !ok {
			t.Fatalf("drop order is missing %q", keep)
		}
		for _, ref := range []string{"cold_digests", "capabilities_held", "auth_matrix_summary", "seeded_principals", "our_identities"} {
			rp, rok := pos[ref]
			if !rok {
				continue
			}
			if p < rp {
				t.Errorf("%q is dropped before reference section %q (pos %d < %d); the hidden-endpoint/chain backlog must survive trimming longer than detail sections", keep, ref, p, rp)
			}
		}
	}
}
