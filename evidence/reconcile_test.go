package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type fakeRefResult struct {
	check RefCheck
	err   error
}

// fakeReconcileResolver is a read-only RefResolver for pure tests. Unknown IDs
// return the zero RefCheck (Found=false), i.e. a missing exchange.
type fakeReconcileResolver struct {
	results map[string]fakeRefResult
	calls   []string
}

func (f *fakeReconcileResolver) CheckRef(_ context.Context, trafficID string) (RefCheck, error) {
	f.calls = append(f.calls, trafficID)
	res, ok := f.results[trafficID]
	if !ok {
		return RefCheck{}, nil
	}
	return res.check, res.err
}

type fakeSnapshotChecker struct {
	bad   map[string]error
	calls []string
}

func (f *fakeSnapshotChecker) CheckSnapshot(_ context.Context, snapshotID string) error {
	f.calls = append(f.calls, snapshotID)
	return f.bad[snapshotID]
}

func refOK(id string) fakeRefResult {
	return fakeRefResult{check: RefCheck{Found: true, BodyPresent: true}}
}

func reconcileBaseSource() FindingEvidenceSource {
	return FindingEvidenceSource{
		FindingID:             41,
		TaskID:                7,
		ExplorationID:         9,
		FindingNodeID:         301,
		EvidenceHintNodeID:    201,
		EvidenceVersion:       3,
		ReportEvidenceVersion: 2,
		ReportPresent:         true,
		Bound: []BoundRef{
			{BindingID: 1, SnapshotID: "snap-1", SourceTrafficID: "t-bound", Role: "proof", Position: 0},
		},
		Hint: &HintProvenance{NodeID: 201, Refs: []HintRef{
			{TrafficID: "t-hint-proof", Role: "proof", Note: "hint proof"},
			{TrafficID: "t-bound", Role: "proof", Note: "already bound"},
			{TrafficID: "t-missing", Role: "verification", Note: "stale"},
		}},
		// Deliberately out of node order: capabilities must be ordered by node id.
		Capabilities: []CapabilityProvenance{
			{NodeID: 402, Summary: "second cap", ProvingIDs: []int64{301}, Refs: []string{"t-cap-b"}},
			{NodeID: 401, Summary: "read victim order", ProvingIDs: []int64{301}, Refs: []string{"t-cap-a", "t-empty"}},
		},
	}
}

func TestReconcileRestoresHintAndCapabilityInDeterministicOrder(t *testing.T) {
	src := reconcileBaseSource()
	before, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	buildResolver := func() *fakeReconcileResolver {
		return &fakeReconcileResolver{results: map[string]fakeRefResult{
			"t-hint-proof": refOK("t-hint-proof"),
			"t-missing":    {check: RefCheck{Detail: "pruned by retention"}},
			"t-cap-a":      refOK("t-cap-a"),
			"t-empty":      {check: RefCheck{Found: true, BodyPresent: false, Detail: "response body pruned"}},
			"t-cap-b":      refOK("t-cap-b"),
		}}
	}
	resolver := buildResolver()
	got := Reconcile(context.Background(), src, resolver, nil)

	wantRestored := []RestoredRef{
		{TrafficID: "t-hint-proof", Role: "proof", Note: "hint proof", Source: "hint:201", Sources: []string{"hint:201"}},
		{TrafficID: "t-cap-a", Role: "supporting", Note: "cited by capability #401: read victim order", Source: "capability:401", Sources: []string{"capability:401"}},
		{TrafficID: "t-cap-b", Role: "supporting", Note: "cited by capability #402: second cap", Source: "capability:402", Sources: []string{"capability:402"}},
	}
	if !reflect.DeepEqual(got.Restored, wantRestored) {
		t.Fatalf("Restored = %#v, want %#v", got.Restored, wantRestored)
	}
	if len(got.Stripped) != 2 {
		t.Fatalf("Stripped = %#v, want 2 entries", got.Stripped)
	}
	if got.Stripped[0].TrafficID != "t-missing" || got.Stripped[0].Reason != ReconcileReasonMissingExchange || got.Stripped[0].Detail != "pruned by retention" {
		t.Fatalf("missing-exchange classification = %#v", got.Stripped[0])
	}
	if got.Stripped[1].TrafficID != "t-empty" || got.Stripped[1].Reason != ReconcileReasonMissingBody || got.Stripped[1].Detail != "response body pruned" {
		t.Fatalf("missing-body classification = %#v", got.Stripped[1])
	}
	if !reflect.DeepEqual(got.AlreadyBound, []string{"t-bound"}) {
		t.Fatalf("AlreadyBound = %#v", got.AlreadyBound)
	}
	if len(got.Ambiguous) != 0 || len(got.BoundStripped) != 0 {
		t.Fatalf("unexpected ambiguous/bound entries: %#v %#v", got.Ambiguous, got.BoundStripped)
	}
	if !got.ReportStale {
		t.Fatal("ReportStale = false, want true (report version 2, evidence version 3)")
	}
	wantCalls := []string{"t-hint-proof", "t-missing", "t-cap-a", "t-empty", "t-cap-b"}
	if !reflect.DeepEqual(resolver.calls, wantCalls) {
		t.Fatalf("resolver calls = %#v, want %#v", resolver.calls, wantCalls)
	}
	notes := strings.Join(got.Notes, "\n")
	for _, want := range []string{
		"Reconciled 3 unbound evidence reference(s)",
		"Not added to finding bindings; verification and POE remain unchanged.",
		"Stripped 2 stale or invalid candidate reference(s)",
		"t-missing (missing_exchange)",
		"t-empty (missing_body)",
		"Skipped 1 candidate reference(s) already explicitly bound: t-bound.",
		"Report is stale: written against evidence version 2 but current evidence version is 3.",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes missing %q:\n%s", want, notes)
		}
	}

	// Idempotent: a second pass over the same input with a fresh resolver is
	// byte-identical, and the caller's source was never mutated.
	again := Reconcile(context.Background(), src, buildResolver(), nil)
	if !reflect.DeepEqual(got, again) {
		t.Fatalf("Reconcile is not idempotent:\nfirst=%#v\nsecond=%#v", got, again)
	}
	after, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("source was mutated:\nbefore=%s\nafter=%s", before, after)
	}
}

func TestReconcileMergesImplicitCapabilityRoleIntoHintRole(t *testing.T) {
	src := FindingEvidenceSource{
		FindingID: 42, FindingNodeID: 301, EvidenceHintNodeID: 201,
		Hint: &HintProvenance{NodeID: 201, Refs: []HintRef{
			{TrafficID: "t-shared", Role: "proof", Note: "first note"},
			{TrafficID: "t-shared", Role: "proof", Note: "second note"},
		}},
		Capabilities: []CapabilityProvenance{
			{NodeID: 401, ProvingIDs: []int64{301}, Refs: []string{"t-shared"}},
		},
	}
	resolver := &fakeReconcileResolver{results: map[string]fakeRefResult{"t-shared": refOK("t-shared")}}
	got := Reconcile(context.Background(), src, resolver, nil)

	if len(got.Restored) != 1 {
		t.Fatalf("Restored = %#v, want exactly one merged ref", got.Restored)
	}
	r := got.Restored[0]
	if r.TrafficID != "t-shared" || r.Role != "proof" || r.Note != "first note" || r.Source != "hint:201" {
		t.Fatalf("merged restored ref = %#v", r)
	}
	if !reflect.DeepEqual(r.Sources, []string{"hint:201", "capability:401"}) {
		t.Fatalf("Sources = %#v, want hint then capability", r.Sources)
	}
	if len(got.Ambiguous) != 0 || len(got.Stripped) != 0 {
		t.Fatalf("unexpected ambiguous/stripped: %#v %#v", got.Ambiguous, got.Stripped)
	}
	if !reflect.DeepEqual(resolver.calls, []string{"t-shared"}) {
		t.Fatalf("resolver calls = %#v, want single resolution", resolver.calls)
	}
}

func TestReconcileAmbiguousRoleConflictIsNotRestoredOrResolved(t *testing.T) {
	src := FindingEvidenceSource{
		FindingID: 43, FindingNodeID: 301, EvidenceHintNodeID: 201,
		Hint: &HintProvenance{NodeID: 201, Refs: []HintRef{
			{TrafficID: "t-conflict", Role: "proof", Note: "as proof"},
			{TrafficID: "t-conflict", Role: "baseline", Note: "as baseline"},
		}},
		Capabilities: []CapabilityProvenance{
			{NodeID: 401, ProvingIDs: []int64{301}, Refs: []string{"t-conflict"}},
		},
	}
	resolver := &fakeReconcileResolver{results: map[string]fakeRefResult{"t-conflict": refOK("t-conflict")}}
	got := Reconcile(context.Background(), src, resolver, nil)

	if len(got.Restored) != 0 || len(got.Stripped) != 0 {
		t.Fatalf("conflicting roles must not be restored or stripped as stale: restored=%#v stripped=%#v", got.Restored, got.Stripped)
	}
	if len(got.Ambiguous) != 1 {
		t.Fatalf("Ambiguous = %#v, want 1 entry", got.Ambiguous)
	}
	a := got.Ambiguous[0]
	if a.TrafficID != "t-conflict" || a.Reason != ReconcileReasonRoleConflict {
		t.Fatalf("ambiguous entry = %#v", a)
	}
	if !reflect.DeepEqual(a.Roles, []string{"baseline", "proof"}) {
		t.Fatalf("ambiguous roles = %#v, want sorted distinct explicit roles", a.Roles)
	}
	if !reflect.DeepEqual(a.Sources, []string{"hint:201", "capability:401"}) {
		t.Fatalf("ambiguous sources = %#v", a.Sources)
	}
	if len(resolver.calls) != 0 {
		t.Fatalf("ambiguous ref must not be resolved; resolver calls = %#v", resolver.calls)
	}
	if notes := strings.Join(got.Notes, "\n"); !strings.Contains(notes, "ambiguous and not restored") || !strings.Contains(notes, "t-conflict") {
		t.Fatalf("ambiguous disclosure missing: %s", notes)
	}
}

func TestReconcileUnlinkedOrMismatchedProvenanceIsIgnored(t *testing.T) {
	resolver := &fakeReconcileResolver{results: map[string]fakeRefResult{
		"t-unlinked-hint": refOK("t-unlinked-hint"),
		"t-unlinked-cap":  refOK("t-unlinked-cap"),
	}}
	t.Run("hint id unset", func(t *testing.T) {
		src := FindingEvidenceSource{
			FindingID: 44, FindingNodeID: 301, EvidenceHintNodeID: 0,
			Hint:         &HintProvenance{NodeID: 201, Refs: []HintRef{{TrafficID: "t-unlinked-hint", Role: "proof"}}},
			Capabilities: []CapabilityProvenance{{NodeID: 401, ProvingIDs: []int64{999}, Refs: []string{"t-unlinked-cap"}}},
		}
		got := Reconcile(context.Background(), src, resolver, nil)
		if len(got.Restored) != 0 || len(got.Stripped) != 0 || len(got.Ambiguous) != 0 || len(got.AlreadyBound) != 0 {
			t.Fatalf("unlinked provenance must not be used: %#v", got)
		}
		if len(resolver.calls) != 0 {
			t.Fatalf("unlinked refs must not be resolved; calls = %#v", resolver.calls)
		}
		notes := strings.Join(got.Notes, "\n")
		for _, want := range []string{
			"Ignored unlinked hint provenance (node=201, finding evidence_hint_node_id=0)",
			"Ignored 1 capability provenance record(s) that do not explicitly name finding node 301 in proving_ids.",
		} {
			if !strings.Contains(notes, want) {
				t.Errorf("notes missing %q:\n%s", want, notes)
			}
		}
	})
	t.Run("hint node does not match recorded id", func(t *testing.T) {
		src := FindingEvidenceSource{
			FindingID: 45, FindingNodeID: 301, EvidenceHintNodeID: 201,
			Hint: &HintProvenance{NodeID: 202, Refs: []HintRef{{TrafficID: "t-unlinked-hint", Role: "proof"}}},
		}
		got := Reconcile(context.Background(), src, resolver, nil)
		if len(got.Restored) != 0 {
			t.Fatalf("mismatched hint provenance must not be used: %#v", got.Restored)
		}
		if notes := strings.Join(got.Notes, "\n"); !strings.Contains(notes, "Ignored unlinked hint provenance (node=202, finding evidence_hint_node_id=201)") {
			t.Fatalf("mismatch disclosure missing: %s", notes)
		}
	})
	t.Run("capability without refs is ignored silently", func(t *testing.T) {
		src := FindingEvidenceSource{
			FindingID: 46, FindingNodeID: 301,
			Capabilities: []CapabilityProvenance{{NodeID: 401, ProvingIDs: []int64{999}}},
		}
		got := Reconcile(context.Background(), src, resolver, nil)
		if len(got.Restored) != 0 || len(got.Notes) != 1 || !strings.Contains(got.Notes[0], "No recorded evidence provenance") {
			t.Fatalf("result = %#v", got)
		}
	})
}

func TestReconcileStripsUnreadableBoundSnapshots(t *testing.T) {
	src := FindingEvidenceSource{
		FindingID: 47, EvidenceVersion: 2, ReportEvidenceVersion: 2, ReportPresent: true,
		Bound: []BoundRef{
			{BindingID: 2, SnapshotID: "snap-bad", SourceTrafficID: "t-bad", Role: "proof", Position: 1},
			{BindingID: 1, SnapshotID: "snap-ok", SourceTrafficID: "t-ok", Role: "proof", Position: 0},
			{BindingID: 3, SnapshotID: "", SourceTrafficID: "t-empty-snap", Role: "baseline", Position: 2},
		},
	}
	checker := &fakeSnapshotChecker{bad: map[string]error{"snap-bad": errors.New("checksum mismatch")}}
	got := Reconcile(context.Background(), src, nil, checker)

	if got.ReportStale {
		t.Fatal("ReportStale = true with equal evidence and report versions")
	}
	if !reflect.DeepEqual(checker.calls, []string{"snap-ok", "snap-bad"}) {
		t.Fatalf("checker calls = %#v, want positional order and no call for empty snapshot id", checker.calls)
	}
	if len(got.BoundStripped) != 2 {
		t.Fatalf("BoundStripped = %#v, want 2 entries", got.BoundStripped)
	}
	bad := got.BoundStripped[0]
	if bad.BindingID != 2 || bad.SnapshotID != "snap-bad" || bad.Reason != ReconcileReasonUnreadableBound || bad.Detail != "checksum mismatch" {
		t.Fatalf("unreadable bound entry = %#v", bad)
	}
	empty := got.BoundStripped[1]
	if empty.BindingID != 3 || empty.Reason != ReconcileReasonInvalidBound || empty.SnapshotID != "" {
		t.Fatalf("invalid bound entry = %#v", empty)
	}
	notes := strings.Join(got.Notes, "\n")
	for _, want := range []string{
		"Removed 2 unreadable bound evidence binding(s) from the report projection",
		`binding #2 snapshot="snap-bad" (unreadable_bound_snapshot)`,
		`binding #3 snapshot="" (invalid_bound_snapshot_id)`,
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes missing %q:\n%s", want, notes)
		}
	}

	// A nil SnapshotChecker trusts durable bindings as-is; only the empty
	// snapshot id is still reported as unusable.
	unchecked := Reconcile(context.Background(), src, nil, nil)
	if len(unchecked.BoundStripped) != 1 || unchecked.BoundStripped[0].BindingID != 3 {
		t.Fatalf("nil checker BoundStripped = %#v, want only the empty snapshot id", unchecked.BoundStripped)
	}
}

func TestReconcileInvalidCandidatesAreStrippedWithoutResolving(t *testing.T) {
	src := FindingEvidenceSource{
		FindingID: 48, FindingNodeID: 301, EvidenceHintNodeID: 201,
		Hint: &HintProvenance{NodeID: 201, Refs: []HintRef{
			{TrafficID: "", Role: "proof"},
			{TrafficID: "t bad", Role: "proof"},
			{TrafficID: "t-zw\u200b", Role: "proof"},
			{TrafficID: "t-ok", Role: "admin"},
			{TrafficID: "t-ok2", Role: " PROOF "},
		}},
	}
	resolver := &fakeReconcileResolver{results: map[string]fakeRefResult{"t-ok2": refOK("t-ok2")}}
	got := Reconcile(context.Background(), src, resolver, nil)

	reasons := map[string]string{}
	for _, s := range got.Stripped {
		reasons[s.TrafficID] = s.Reason
	}
	wantReasons := map[string]string{
		"":           ReconcileReasonInvalidTrafficID,
		"t bad":      ReconcileReasonInvalidTrafficID,
		"t-zw\u200b": ReconcileReasonInvalidTrafficID,
		"t-ok":       ReconcileReasonInvalidRole,
	}
	if !reflect.DeepEqual(reasons, wantReasons) {
		t.Fatalf("stripped reasons = %#v, want %#v", reasons, wantReasons)
	}
	if len(got.Restored) != 1 || got.Restored[0].TrafficID != "t-ok2" || got.Restored[0].Role != "proof" {
		t.Fatalf("Restored = %#v, want normalized proof ref t-ok2", got.Restored)
	}
	if !reflect.DeepEqual(resolver.calls, []string{"t-ok2"}) {
		t.Fatalf("resolver calls = %#v, want only the valid candidate", resolver.calls)
	}
	notes := strings.Join(got.Notes, "\n")
	for _, want := range []string{"Stripped 4 stale or invalid candidate reference(s)", "Reconciled 1 unbound evidence reference(s)", "invalid_role"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes missing %q:\n%s", want, notes)
		}
	}
}

func TestReconcileResolverUnavailableAndError(t *testing.T) {
	src := FindingEvidenceSource{
		FindingID: 49, FindingNodeID: 301, EvidenceHintNodeID: 201,
		Hint: &HintProvenance{NodeID: 201, Refs: []HintRef{
			{TrafficID: "t-a", Role: "proof"},
			{TrafficID: "t-b", Role: "proof"},
		}},
	}
	t.Run("nil resolver", func(t *testing.T) {
		got := Reconcile(context.Background(), src, nil, nil)
		if len(got.Restored) != 0 || len(got.Stripped) != 2 {
			t.Fatalf("result = %#v", got)
		}
		for _, s := range got.Stripped {
			if s.Reason != ReconcileReasonResolverUnavailable || s.Source != "hint:201" {
				t.Fatalf("stripped = %#v", s)
			}
		}
		if notes := strings.Join(got.Notes, "\n"); !strings.Contains(notes, "resolver_unavailable") {
			t.Fatalf("notes = %s", notes)
		}
	})
	t.Run("resolver error is fail-closed", func(t *testing.T) {
		resolver := &fakeReconcileResolver{results: map[string]fakeRefResult{
			"t-a": {err: errors.New("traffic store unavailable")},
			"t-b": refOK("t-b"),
		}}
		got := Reconcile(context.Background(), src, resolver, nil)
		if len(got.Restored) != 1 || got.Restored[0].TrafficID != "t-b" {
			t.Fatalf("Restored = %#v", got.Restored)
		}
		if len(got.Stripped) != 1 || got.Stripped[0].TrafficID != "t-a" || got.Stripped[0].Reason != ReconcileReasonResolveError || got.Stripped[0].Detail != "traffic store unavailable" {
			t.Fatalf("Stripped = %#v", got.Stripped)
		}
	})
}

func TestReconcileStaleReportAndEmptyEvidence(t *testing.T) {
	t.Run("no evidence and no report", func(t *testing.T) {
		got := Reconcile(context.Background(), FindingEvidenceSource{FindingID: 50}, nil, nil)
		if got.ReportStale {
			t.Fatal("ReportStale = true without a report")
		}
		if got.Restored == nil || got.Stripped == nil || got.Ambiguous == nil || got.BoundStripped == nil || got.AlreadyBound == nil || got.Notes == nil {
			t.Fatalf("result slices must be non-nil: %#v", got)
		}
		if len(got.Notes) != 1 || got.Notes[0] != "No recorded evidence provenance or bound traffic was available for reconciliation." {
			t.Fatalf("Notes = %#v", got.Notes)
		}
	})
	t.Run("stale report without provenance", func(t *testing.T) {
		got := Reconcile(context.Background(), FindingEvidenceSource{
			FindingID: 51, EvidenceVersion: 5, ReportEvidenceVersion: 1, ReportPresent: true,
		}, nil, nil)
		if !got.ReportStale {
			t.Fatal("ReportStale = false, want true")
		}
		if len(got.Notes) != 1 || got.Notes[0] != "Report is stale: written against evidence version 1 but current evidence version is 5." {
			t.Fatalf("Notes = %#v", got.Notes)
		}
	})
	t.Run("no report yet is never stale", func(t *testing.T) {
		got := Reconcile(context.Background(), FindingEvidenceSource{
			FindingID: 52, EvidenceVersion: 5, ReportEvidenceVersion: 0, ReportPresent: false,
		}, nil, nil)
		if got.ReportStale {
			t.Fatal("ReportStale = true when no report exists")
		}
	})
	t.Run("report at version zero is current", func(t *testing.T) {
		got := Reconcile(context.Background(), FindingEvidenceSource{
			FindingID: 53, EvidenceVersion: 0, ReportEvidenceVersion: 0, ReportPresent: true,
		}, nil, nil)
		if got.ReportStale {
			t.Fatal("ReportStale = true for zero/zero versions")
		}
	})
}

func TestReconcileDedupesAlreadyBoundAndOrdersByFirstSeen(t *testing.T) {
	src := FindingEvidenceSource{
		FindingID: 54, FindingNodeID: 301, EvidenceHintNodeID: 201,
		Bound: []BoundRef{
			{BindingID: 3, SnapshotID: "snap-3", SourceTrafficID: "t-bound", Role: "proof", Position: 0},
		},
		Hint: &HintProvenance{NodeID: 201, Refs: []HintRef{
			{TrafficID: "t-bound", Role: "proof"},
			{TrafficID: "t-a", Role: "proof"},
		}},
		Capabilities: []CapabilityProvenance{
			{NodeID: 402, ProvingIDs: []int64{301}, Refs: []string{"t-b"}},
			{NodeID: 401, ProvingIDs: []int64{301}, Refs: []string{"t-bound", "t-a"}},
			{NodeID: 403, ProvingIDs: []int64{999}, Refs: []string{"t-unlinked"}},
		},
	}
	resolver := &fakeReconcileResolver{results: map[string]fakeRefResult{
		"t-a": refOK("t-a"), "t-b": refOK("t-b"),
	}}
	got := Reconcile(context.Background(), src, resolver, nil)

	if !reflect.DeepEqual(got.AlreadyBound, []string{"t-bound"}) {
		t.Fatalf("AlreadyBound = %#v, want deduped single entry", got.AlreadyBound)
	}
	if len(got.Restored) != 2 || got.Restored[0].TrafficID != "t-a" || got.Restored[1].TrafficID != "t-b" {
		t.Fatalf("Restored = %#v, want t-a then t-b", got.Restored)
	}
	if !reflect.DeepEqual(got.Restored[0].Sources, []string{"hint:201", "capability:401"}) {
		t.Fatalf("t-a sources = %#v", got.Restored[0].Sources)
	}
	if !reflect.DeepEqual(resolver.calls, []string{"t-a", "t-b"}) {
		t.Fatalf("resolver calls = %#v; bound/unlinked candidates must not resolve", resolver.calls)
	}
	notes := strings.Join(got.Notes, "\n")
	for _, want := range []string{"already explicitly bound: t-bound", "Ignored 1 capability provenance record(s)"} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes missing %q:\n%s", want, notes)
		}
	}
}

func TestReconcileTruncatesCandidateRefsAtCap(t *testing.T) {
	total := MaxReconcileRefs + 3
	refs := make([]HintRef, 0, total)
	results := map[string]fakeRefResult{}
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("t-%02d", i)
		refs = append(refs, HintRef{TrafficID: id, Role: "supporting"})
		results[id] = refOK(id)
	}
	src := FindingEvidenceSource{
		FindingID: 55, FindingNodeID: 301, EvidenceHintNodeID: 201,
		Hint: &HintProvenance{NodeID: 201, Refs: refs},
	}
	resolver := &fakeReconcileResolver{results: results}
	got := Reconcile(context.Background(), src, resolver, nil)

	if !got.Truncated {
		t.Fatal("Truncated = false, want true")
	}
	if len(got.Restored) != MaxReconcileRefs || len(resolver.calls) != MaxReconcileRefs {
		t.Fatalf("restored=%d calls=%d, want cap %d", len(got.Restored), len(resolver.calls), MaxReconcileRefs)
	}
	if got.Restored[0].TrafficID != "t-00" || got.Restored[MaxReconcileRefs-1].TrafficID != fmt.Sprintf("t-%02d", MaxReconcileRefs-1) {
		t.Fatalf("restored order = first %q last %q", got.Restored[0].TrafficID, got.Restored[len(got.Restored)-1].TrafficID)
	}
	if notes := strings.Join(got.Notes, "\n"); !strings.Contains(notes, "exceeded the 16-reference reconciliation cap") {
		t.Fatalf("cap disclosure missing: %s", notes)
	}
}
