package programs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// IN-20: hitting the defensive page cap with a next link still pending is a
// truncated listing, never a silent complete one.
func TestFetchScopesReportsTruncationAtPageCap(t *testing.T) {
	old := hackerOneMaxPages
	hackerOneMaxPages = 2
	t.Cleanup(func() { hackerOneMaxPages = old })

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := fmt.Sprintf("http://%s/v1/hackers/programs/large/structured_scopes?page%%5Bnumber%%5D=2", r.Host)
		_, _ = io.WriteString(w, fmt.Sprintf(`{"data":[{"id":"1","attributes":{"asset_type":"URL","asset_identifier":"one.example","eligible_for_bounty":true,"eligible_for_submission":true}}],"links":{"next":%q}}`, next))
	}))
	defer ts.Close()

	scopes, err := h1TestClient(ts).FetchScopes(context.Background(), "large")
	if !errors.Is(err, ErrScopeListingTruncated) {
		t.Fatalf("error = %v, want ErrScopeListingTruncated at page cap", err)
	}
	if len(scopes) == 0 {
		t.Fatal("pages read before the cap must be preserved")
	}
}

// IN-20: completeness is never the default. A read with neither a positive
// Complete assertion nor a matching source total cannot remove anything.
func TestIncompleteListingByDefaultNeverRemoves(t *testing.T) {
	kept := item("URL", "kept.example.com")
	gone := item("URL", "gone.example.com")
	rows := []StoredScope{stored(1, kept, AddedBaseline, nil), stored(2, gone, AddedBaseline, nil)}
	rows[1].MissingCount = 5

	plan := PlanScopeSync(rows, []ScopeItem{kept, item("URL", "new.example.com")}, SyncOptions{Now: syncNow})
	if len(plan.RemoveIDs) != 0 || len(plan.MissIDs) != 0 {
		t.Fatalf("unverified listing accounted removals: %+v", plan)
	}
	for _, ch := range plan.Changes {
		if ch.Kind == ScopeAdded {
			t.Fatalf("unverified listing claimed an observed add: %+v", ch.Item)
		}
	}
}

// IN-20: a source-provided total positively asserts completeness only when it
// matches the number of items actually read.
func TestSourceTotalMustMatchToComplete(t *testing.T) {
	kept := item("URL", "kept.example.com")
	gone := item("URL", "gone.example.com")
	rows := []StoredScope{stored(1, kept, AddedBaseline, nil), stored(2, gone, AddedBaseline, nil)}
	rows[1].MissingCount = 1
	total := 3

	short := PlanScopeSync(rows, []ScopeItem{kept}, SyncOptions{Now: syncNow, Complete: true, Total: &total})
	if len(short.RemoveIDs) != 0 || len(short.MissIDs) != 0 {
		t.Fatalf("total=3 but read 1 item still accounted: %+v", short)
	}

	total = 1
	full := PlanScopeSync(rows, []ScopeItem{kept}, SyncOptions{Now: syncNow, Total: &total})
	if !reflect.DeepEqual(full.RemoveIDs, []int64{2}) {
		t.Fatalf("total=1 read 1: remove=%v, want [2] (positively complete)", full.RemoveIDs)
	}
}

// IN-21: a legitimately emptied scope clears after >=2 consecutive
// complete-empty reads on a previously-synced program — first empty read is
// only a miss.
func TestEmptyScopeRemovesAfterTwoCompleteEmptyReads(t *testing.T) {
	rows := []StoredScope{
		stored(1, item("URL", "a.example.com"), AddedBaseline, nil),
		stored(2, item("URL", "b.example.com"), AddedBaseline, nil),
	}
	first := PlanScopeSync(rows, nil, SyncOptions{
		Now: syncNow, Complete: true, PreviouslySynced: true, EmptyReads: 1,
	})
	if !reflect.DeepEqual(first.MissIDs, []int64{1, 2}) || len(first.RemoveIDs) != 0 {
		t.Fatalf("first empty read: miss=%v remove=%v, want misses only", first.MissIDs, first.RemoveIDs)
	}

	second := PlanScopeSync(rows, nil, SyncOptions{
		Now: syncNow, Complete: true, PreviouslySynced: true, EmptyReads: 2,
	})
	if !reflect.DeepEqual(second.RemoveIDs, []int64{1, 2}) {
		t.Fatalf("second empty read: remove=%v, want [1 2]", second.RemoveIDs)
	}

	// Never previously synced: empty reads are not evidence of anything.
	never := PlanScopeSync(rows, nil, SyncOptions{
		Now: syncNow, Complete: true, EmptyReads: 5,
	})
	if len(never.RemoveIDs) != 0 || len(never.MissIDs) != 0 {
		t.Fatalf("never-synced empty read accounted: %+v", never)
	}

	// Incomplete empty read: no accounting even when previously synced.
	incomplete := PlanScopeSync(rows, nil, SyncOptions{
		Now: syncNow, PreviouslySynced: true, EmptyReads: 2,
	})
	if len(incomplete.RemoveIDs) != 0 || len(incomplete.MissIDs) != 0 {
		t.Fatalf("incomplete empty read accounted: %+v", incomplete)
	}
}
