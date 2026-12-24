package server

// Integration tests for the program_intel host tool. The tool is driven through
// its real handler against the configured PostgreSQL test database (the same
// NewManager convention the other host-tool tests use). Fixtures are written
// through the db/bountyprograms.go API; program_scope has no insert API, so its
// rows are inserted directly and removed with the program (ON DELETE CASCADE).

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"obsidra/agent"
	"obsidra/db"
)

const (
	programIntelPolicyCanary = "POLICY-CANARY program_intel must never return this text"
	programIntelStatsCanary  = "stats-canary-program-intel"
)

type programIntelFixture struct {
	t      *testing.T
	server *Server
	pg     *db.DB
}

func newProgramIntelFixture(t *testing.T) *programIntelFixture {
	t.Helper()
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	if manager.PG() == nil {
		_ = manager.Close()
		t.Skip("no database")
	}
	t.Cleanup(func() { _ = manager.Close() })
	return &programIntelFixture{t: t, server: &Server{m: manager}, pg: manager.PG()}
}

// call runs the tool through the same handler the agent would call.
func (f *programIntelFixture) call(input string) (string, bool) {
	f.t.Helper()
	tool := coreToolNamed(f.server.programIntelTools(), programIntelToolName)
	if tool == nil {
		f.t.Fatalf("programIntelTools did not register %s", programIntelToolName)
	}
	result, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		f.t.Fatalf("program_intel call returned a transport error: %v", err)
	}
	return result.Flatten(), result.IsError
}

type programIntelSeed struct {
	id            int64
	handle        string
	urlIdentifier string
	lastChangeAt  time.Time
}

// seedProgram stores one fully populated HackerOne program with three active
// scope rows: two really added in the last 7 days and one dated 30 days ago.
func (f *programIntelFixture) seedProgram() programIntelSeed {
	f.t.Helper()
	handle := fmt.Sprintf("program-intel-%d", time.Now().UnixNano())
	started := time.Now().Add(-90 * 24 * time.Hour).UTC().Truncate(time.Second)
	changed := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	id, _, err := f.pg.UpsertBountyProgram(&db.BountyProgram{
		Platform: "hackerone", Handle: handle, Name: "Program Intel " + handle,
	})
	if err != nil {
		f.t.Fatalf("seed program: %v", err)
	}
	f.t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM bounty_programs WHERE id=$1`, id) })
	if err := f.pg.UpdateProgramAfterPoll(id, db.ProgramPollUpdate{
		ExternalID:         "pi-ext-" + handle,
		Name:               "Program Intel " + handle,
		State:              "open",
		SubmissionState:    "open",
		OffersBounties:     true,
		OpenScope:          true,
		StartedAcceptingAt: &started,
		Policy:             programIntelPolicyCanary,
		PolicyHash:         "policy-hash-" + handle,
		BountyTable:        json.RawMessage(`{"currency":"USD","rows":[{"severity":"critical","min":5000,"max":10000,"range":true}]}`),
		Stats: json.RawMessage(fmt.Sprintf(`{"reports_received_90d":12,"resolved_report_count":7,`+
			`"average_bounty_lower":100,"average_bounty_upper":950,"first_response_days":1.5,`+
			`"bounty_time_days":9,"response_efficiency_pct":88,"competitiveness":"TOP_10_PERCENT",`+
			`"captured_at":"2024-01-02T03:04:05Z","%s":true}`, programIntelStatsCanary)),
		StatsCapturedAt:   &changed,
		ScopesSynced:      true,
		Changed:           true,
		PlatformChangedAt: &changed,
	}); err != nil {
		f.t.Fatalf("populate program: %v", err)
	}
	if err := f.pg.SetProgramHuntScore(id, 77,
		json.RawMessage(`[{"name":"Fresh scope","points":20,"max_points":35,"reason":"two fresh assets"}]`)); err != nil {
		f.t.Fatalf("set hunt score: %v", err)
	}
	urlIdentifier := "https://app." + handle + ".example.test/" + strings.Repeat("a", 200)
	type scopeSeed struct {
		assetType, identifier string
		bounty, submission    bool
		severity              string
		addedAt               time.Time
	}
	for _, row := range []scopeSeed{
		{"URL", urlIdentifier, true, true, "critical", time.Now().Add(-5 * time.Minute)},
		{"WILDCARD", "*." + handle + ".example.test", true, true, "high", time.Now().Add(-time.Hour)},
		{"SMART_CONTRACT", "0x" + strings.Repeat("ab", 20), false, true, "medium", time.Now().Add(-30 * 24 * time.Hour)},
	} {
		if _, err := f.pg.Exec(`INSERT INTO program_scope
			(program_id, asset_type, identifier, eligible_for_bounty, eligible_for_submission, max_severity, added_at, added_source)
			VALUES ($1,$2,$3,$4,$5,$6,$7,'platform')`,
			id, row.assetType, row.identifier, row.bounty, row.submission, row.severity, row.addedAt); err != nil {
			f.t.Fatalf("seed scope %s: %v", row.assetType, err)
		}
	}
	if _, err := f.pg.InsertProgramEvent(id, "launched", "Started accepting submissions on 2026-01-02", nil, "launch-"+handle); err != nil {
		f.t.Fatalf("seed event: %v", err)
	}
	return programIntelSeed{id: id, handle: handle, urlIdentifier: urlIdentifier, lastChangeAt: changed}
}

// TestProgramIntelSeededVisibleAndBoundToPlannerAndWorker verifies the catalog
// wiring: the tool is seeded visible and bound to both planner and worker.
func TestProgramIntelSeededVisibleAndBoundToPlannerAndWorker(t *testing.T) {
	f := newProgramIntelFixture(t)
	oldResolve := agent.CurrentToolResolve()
	wireTools(f.pg, nil)
	t.Cleanup(func() {
		agent.SetToolResolve(oldResolve)
		_, _ = f.pg.Exec(`DELETE FROM tools WHERE key=$1`, programIntelToolName)
	})
	f.server.seedProgramIntel()
	f.server.seedProgramIntel() // idempotent: the binding flag makes the second run a no-op

	row, err := f.pg.GetTool(programIntelToolName)
	if err != nil || row == nil {
		t.Fatalf("program_intel was not seeded into the discoverable catalog: row=%+v err=%v", row, err)
	}
	if !row.System || !row.Enabled || row.Deferred {
		t.Fatalf("program_intel catalog row = %+v, want a visible system tool", row)
	}
	agents := append([]string(nil), row.Agents...)
	sort.Strings(agents)
	if !reflect.DeepEqual(agents, []string{"planner", "worker"}) {
		t.Fatalf("program_intel default bindings = %v, want planner+worker", row.Agents)
	}

	tools, deferred := f.server.hostTools()
	if coreToolNamed(f.server.programIntelTools(), programIntelToolName) == nil {
		t.Fatalf("programIntelTools did not register %s", programIntelToolName)
	}
	if coreToolNamed(tools, programIntelToolName) == nil {
		t.Fatal("program_intel is absent from the production host-tool path")
	}
	if deferredAgents, ok := deferred[programIntelToolName]; ok {
		t.Fatalf("program_intel must not be deferred: %v", deferredAgents)
	}
	for _, agentKey := range []string{"planner", "worker"} {
		if coreToolNamed(agent.ToolResolve(context.Background(), agentKey, tools), programIntelToolName) == nil {
			t.Errorf("program_intel did not resolve for %s", agentKey)
		}
	}
	if coreToolNamed(agent.ToolResolve(context.Background(), "mainagent", tools), programIntelToolName) != nil {
		t.Error("program_intel leaked to mainagent")
	}
	tool := coreToolNamed(f.server.programIntelTools(), programIntelToolName)
	if !tool.IsReadOnly(nil) {
		t.Error("program_intel must be read-only")
	}
}

// TestProgramIntelListPrograms covers action=list: the compact row carries the
// scope counts from ProgramScopeAggregates and never the policy/stats payloads.
func TestProgramIntelListPrograms(t *testing.T) {
	f := newProgramIntelFixture(t)
	seed := f.seedProgram()

	for _, input := range []string{
		fmt.Sprintf(`{"action":"list","platform":"hackerone","query":%q}`, seed.handle),
		fmt.Sprintf(`{"action":"list","platform":"hackerone","query":%q,"bounties_only":true,"fresh_only":true}`, seed.handle),
	} {
		body, isErr := f.call(input)
		if isErr {
			t.Fatalf("list failed: %s", body)
		}
		if strings.Contains(body, programIntelPolicyCanary) || strings.Contains(body, programIntelStatsCanary) {
			t.Fatalf("list leaked the stored policy or stats blob: %s", body)
		}
		var out struct {
			Programs []struct {
				ID                 int64      `json:"id"`
				Platform           string     `json:"platform"`
				Handle             string     `json:"handle"`
				Name               string     `json:"name"`
				OffersBounties     bool       `json:"offers_bounties"`
				SubmissionState    string     `json:"submission_state"`
				StartedAcceptingAt *time.Time `json:"started_accepting_at"`
				ScopeTotal         int        `json:"scope_total"`
				ScopeFresh7d       int        `json:"scope_fresh_7d"`
				LastChangeAt       *time.Time `json:"last_change_at"`
				HuntScore          *int       `json:"hunt_score"`
				HasPayoutTable     bool       `json:"has_payout_table"`
			} `json:"programs"`
			Count int `json:"count"`
		}
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatalf("list result is not the documented JSON: %v (%s)", err, body)
		}
		if out.Count != 1 || len(out.Programs) != 1 {
			t.Fatalf("list returned count=%d programs=%d, want the single seeded program: %s", out.Count, len(out.Programs), body)
		}
		row := out.Programs[0]
		if row.ID != seed.id || row.Platform != "hackerone" || row.Handle != seed.handle || row.Name != "Program Intel "+seed.handle {
			t.Fatalf("list row identity = %+v", row)
		}
		if !row.OffersBounties || row.SubmissionState != "open" || row.StartedAcceptingAt == nil {
			t.Fatalf("list row state = %+v", row)
		}
		if row.ScopeTotal != 3 || row.ScopeFresh7d != 2 {
			t.Fatalf("scope_total=%d scope_fresh_7d=%d, want 3 and 2", row.ScopeTotal, row.ScopeFresh7d)
		}
		if !row.HasPayoutTable || row.HuntScore == nil || *row.HuntScore != 77 {
			t.Fatalf("has_payout_table=%v hunt_score=%v, want true and 77", row.HasPayoutTable, row.HuntScore)
		}
		if row.LastChangeAt == nil || !row.LastChangeAt.Equal(seed.lastChangeAt) {
			t.Fatalf("last_change_at=%v, want %v", row.LastChangeAt, seed.lastChangeAt)
		}
	}
}

// TestProgramIntelListLimitClamp proves the list limit is clamped to 50 (and the
// offset still applies) even when the caller asks for far more.
func TestProgramIntelListLimitClamp(t *testing.T) {
	f := newProgramIntelFixture(t)
	prefix := fmt.Sprintf("piclamp-%d", time.Now().UnixNano())
	total := programIntelListMaxLimit + 5
	ids := make([]int64, 0, total)
	for i := 0; i < total; i++ {
		id, _, err := f.pg.UpsertBountyProgram(&db.BountyProgram{
			Platform: "hackerone", Handle: fmt.Sprintf("%s-%02d", prefix, i), Name: prefix + " program",
		})
		if err != nil {
			t.Fatalf("seed program %d: %v", i, err)
		}
		ids = append(ids, id)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM bounty_programs WHERE id = ANY($1)`, ids) })

	var out struct {
		Programs []json.RawMessage `json:"programs"`
		Count    int               `json:"count"`
	}
	body, isErr := f.call(fmt.Sprintf(`{"action":"list","platform":"hackerone","query":%q,"limit":999}`, prefix))
	if isErr {
		t.Fatalf("list failed: %s", body)
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode list: %v (%s)", err, body)
	}
	if out.Count != programIntelListMaxLimit || len(out.Programs) != programIntelListMaxLimit {
		t.Fatalf("limit=999 returned %d programs (count=%d), want the %d clamp", len(out.Programs), out.Count, programIntelListMaxLimit)
	}

	body, isErr = f.call(fmt.Sprintf(`{"action":"list","platform":"hackerone","query":%q,"limit":999,"offset":50}`, prefix))
	if isErr {
		t.Fatalf("offset list failed: %s", body)
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode offset list: %v (%s)", err, body)
	}
	if len(out.Programs) != total-programIntelListMaxLimit {
		t.Fatalf("offset=50 returned %d programs, want %d", len(out.Programs), total-programIntelListMaxLimit)
	}
}

// TestProgramIntelDetail covers action=detail: payout rows, parsed stats, hunt
// score + factors, the per-asset-type scope summary with clipped samples and the
// recent events, while the policy text and the raw stats blob stay out.
func TestProgramIntelDetail(t *testing.T) {
	f := newProgramIntelFixture(t)
	seed := f.seedProgram()

	body, isErr := f.call(fmt.Sprintf(`{"action":"detail","id":%d}`, seed.id))
	if isErr {
		t.Fatalf("detail failed: %s", body)
	}
	if strings.Contains(body, programIntelPolicyCanary) || strings.Contains(body, programIntelStatsCanary) {
		t.Fatalf("detail leaked the stored policy or stats blob: %s", body)
	}
	if strings.Contains(body, "captured_at") {
		t.Fatalf("detail returned the raw stats blob instead of the parsed summary: %s", body)
	}
	var out struct {
		ID                 int64      `json:"id"`
		Platform           string     `json:"platform"`
		Handle             string     `json:"handle"`
		Name               string     `json:"name"`
		State              string     `json:"state"`
		SubmissionState    string     `json:"submission_state"`
		OffersBounties     bool       `json:"offers_bounties"`
		StartedAcceptingAt *time.Time `json:"started_accepting_at"`
		PayoutTable        []struct {
			Severity string  `json:"severity"`
			Range    bool    `json:"range"`
			Min      float64 `json:"min"`
			Max      float64 `json:"max"`
		} `json:"payout_table"`
		BountyCurrency string `json:"bounty_currency"`
		Stats          *struct {
			ReportsReceived90d int    `json:"reports_received_90d"`
			Competitiveness    string `json:"competitiveness"`
		} `json:"stats"`
		HuntScore        *int `json:"hunt_score"`
		HuntScoreFactors []struct {
			Name   string  `json:"name"`
			Points float64 `json:"points"`
		} `json:"hunt_score_factors"`
		ScopeSummary map[string]struct {
			Count          int      `json:"count"`
			BountyEligible int      `json:"bounty_eligible"`
			Samples        []string `json:"samples"`
		} `json:"scope_summary"`
		RecentEvents []struct {
			Kind      string    `json:"kind"`
			Summary   string    `json:"summary"`
			CreatedAt time.Time `json:"created_at"`
		} `json:"recent_events"`
		ScopesSyncedAt *time.Time `json:"scopes_synced_at"`
		LastChangeAt   *time.Time `json:"last_change_at"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("detail result is not the documented JSON: %v (%s)", err, body)
	}
	if out.ID != seed.id || out.Platform != "hackerone" || out.Handle != seed.handle || out.Name != "Program Intel "+seed.handle {
		t.Fatalf("detail identity = %+v", out)
	}
	if out.State != "open" || out.SubmissionState != "open" || !out.OffersBounties || out.StartedAcceptingAt == nil {
		t.Fatalf("detail state = %+v", out)
	}
	if len(out.PayoutTable) != 1 || out.PayoutTable[0].Severity != "critical" ||
		!out.PayoutTable[0].Range || out.PayoutTable[0].Min != 5000 || out.PayoutTable[0].Max != 10000 {
		t.Fatalf("payout_table = %+v, want the seeded critical 5000-10000 range row", out.PayoutTable)
	}
	if out.BountyCurrency != "USD" {
		t.Fatalf("bounty_currency = %q", out.BountyCurrency)
	}
	if out.Stats == nil || out.Stats.ReportsReceived90d != 12 || out.Stats.Competitiveness != "TOP_10_PERCENT" {
		t.Fatalf("stats = %+v, want the parsed public metrics", out.Stats)
	}
	if out.HuntScore == nil || *out.HuntScore != 77 || len(out.HuntScoreFactors) != 1 || out.HuntScoreFactors[0].Name != "Fresh scope" {
		t.Fatalf("hunt_score=%v factors=%+v", out.HuntScore, out.HuntScoreFactors)
	}
	if len(out.ScopeSummary) != 3 {
		t.Fatalf("scope_summary covers %d asset types, want 3: %+v", len(out.ScopeSummary), out.ScopeSummary)
	}
	url := out.ScopeSummary["URL"]
	if url.Count != 1 || url.BountyEligible != 1 || len(url.Samples) != 1 {
		t.Fatalf("URL scope summary = %+v", url)
	}
	if got := utf8.RuneCountInString(url.Samples[0]); got != programIntelIdentifierChars {
		t.Fatalf("sample identifier is %d runes, want the %d-char clip", got, programIntelIdentifierChars)
	}
	if want := seed.urlIdentifier[:programIntelIdentifierChars]; url.Samples[0] != want {
		t.Fatalf("sample identifier = %q, want the clipped seeded URL", url.Samples[0])
	}
	wildcard := out.ScopeSummary["WILDCARD"]
	if wildcard.Count != 1 || wildcard.BountyEligible != 1 || len(wildcard.Samples) != 1 || wildcard.Samples[0] != "*."+seed.handle+".example.test" {
		t.Fatalf("WILDCARD scope summary = %+v", wildcard)
	}
	contract := out.ScopeSummary["SMART_CONTRACT"]
	if contract.Count != 1 || contract.BountyEligible != 0 {
		t.Fatalf("SMART_CONTRACT scope summary = %+v", contract)
	}
	if len(out.RecentEvents) == 0 || out.RecentEvents[0].Kind != "launched" || out.RecentEvents[0].Summary == "" || out.RecentEvents[0].CreatedAt.IsZero() {
		t.Fatalf("recent_events = %+v, want the seeded launched event", out.RecentEvents)
	}
	if out.ScopesSyncedAt == nil || out.LastChangeAt == nil || !out.LastChangeAt.Equal(seed.lastChangeAt) {
		t.Fatalf("scopes_synced_at=%v last_change_at=%v", out.ScopesSyncedAt, out.LastChangeAt)
	}

	// A program with no payout table reports an empty array plus the note, never null.
	bareHandle := fmt.Sprintf("program-intel-bare-%d", time.Now().UnixNano())
	bareID, _, err := f.pg.UpsertBountyProgram(&db.BountyProgram{
		Platform: "hackerone", Handle: bareHandle, Name: "Bare " + bareHandle,
	})
	if err != nil {
		t.Fatalf("seed bare program: %v", err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM bounty_programs WHERE id=$1`, bareID) })
	body, isErr = f.call(fmt.Sprintf(`{"action":"detail","id":%d}`, bareID))
	if isErr {
		t.Fatalf("bare detail failed: %s", body)
	}
	var bare struct {
		PayoutTable []json.RawMessage `json:"payout_table"`
		Notes       []string          `json:"notes"`
		Stats       json.RawMessage   `json:"stats"`
	}
	if err := json.Unmarshal([]byte(body), &bare); err != nil {
		t.Fatalf("bare detail result is not the documented JSON: %v (%s)", err, body)
	}
	if bare.PayoutTable == nil || len(bare.PayoutTable) != 0 {
		t.Fatalf("bare payout_table = %v, want an empty array", bare.PayoutTable)
	}
	noted := false
	for _, note := range bare.Notes {
		if note == "no payout table" {
			noted = true
		}
	}
	if !noted {
		t.Fatalf("bare detail notes = %v, want the no payout table note", bare.Notes)
	}
	if len(bare.Stats) != 0 {
		t.Fatalf("bare detail returned stats %s, want none", bare.Stats)
	}

	// detail also resolves by platform + handle.
	body, isErr = f.call(fmt.Sprintf(`{"action":"detail","platform":"hackerone","handle":%q}`, seed.handle))
	if isErr {
		t.Fatalf("handle detail failed: %s", body)
	}
	var byHandle struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &byHandle); err != nil || byHandle.ID != seed.id {
		t.Fatalf("handle detail returned id=%d err=%v, want %d", byHandle.ID, err, seed.id)
	}
}

// TestProgramIntelScopeFilter covers action=scope: asset_type substring filtering,
// the row fields, identifier clipping and the scope limit.
func TestProgramIntelScopeFilter(t *testing.T) {
	f := newProgramIntelFixture(t)
	seed := f.seedProgram()

	type scopeOut struct {
		ProgramID int64  `json:"program_id"`
		Handle    string `json:"handle"`
		Scope     []struct {
			AssetType             string     `json:"asset_type"`
			Identifier            string     `json:"identifier"`
			EligibleForBounty     bool       `json:"eligible_for_bounty"`
			EligibleForSubmission bool       `json:"eligible_for_submission"`
			MaxSeverity           string     `json:"max_severity"`
			AddedAt               *time.Time `json:"added_at"`
		} `json:"scope"`
		Count int `json:"count"`
	}

	body, isErr := f.call(fmt.Sprintf(`{"action":"scope","id":%d,"asset_type":"SMART"}`, seed.id))
	if isErr {
		t.Fatalf("scope failed: %s", body)
	}
	var out scopeOut
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("scope result is not the documented JSON: %v (%s)", err, body)
	}
	if out.ProgramID != seed.id || out.Handle != seed.handle {
		t.Fatalf("scope program = %+v", out)
	}
	if out.Count != 1 || len(out.Scope) != 1 {
		t.Fatalf("asset_type=SMART returned %d rows, want the single SMART_CONTRACT row: %s", len(out.Scope), body)
	}
	row := out.Scope[0]
	if row.AssetType != "SMART_CONTRACT" || !row.EligibleForSubmission || row.EligibleForBounty || row.MaxSeverity != "medium" || row.AddedAt == nil {
		t.Fatalf("SMART_CONTRACT row = %+v", row)
	}

	// The substring match is case-insensitive and identifiers are clipped.
	body, isErr = f.call(fmt.Sprintf(`{"action":"scope","id":%d,"asset_type":"url"}`, seed.id))
	if isErr {
		t.Fatalf("scope url failed: %s", body)
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode scope url: %v (%s)", err, body)
	}
	if out.Count != 1 || len(out.Scope) != 1 || out.Scope[0].AssetType != "URL" {
		t.Fatalf("asset_type=url returned %+v, want the single URL row", out.Scope)
	}
	if got := utf8.RuneCountInString(out.Scope[0].Identifier); got != programIntelIdentifierChars {
		t.Fatalf("scope identifier is %d runes, want the %d-char clip", got, programIntelIdentifierChars)
	}

	// The limit bounds the listing.
	body, isErr = f.call(fmt.Sprintf(`{"action":"scope","id":%d,"limit":2}`, seed.id))
	if isErr {
		t.Fatalf("limited scope failed: %s", body)
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode limited scope: %v (%s)", err, body)
	}
	if out.Count != 2 || len(out.Scope) != 2 {
		t.Fatalf("limit=2 returned %d rows, want 2", len(out.Scope))
	}

	// A limit above the maximum still returns every matching row instead of failing.
	body, isErr = f.call(fmt.Sprintf(`{"action":"scope","id":%d,"limit":999}`, seed.id))
	if isErr {
		t.Fatalf("clamped scope failed: %s", body)
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode clamped scope: %v (%s)", err, body)
	}
	if out.Count != 3 || len(out.Scope) != 3 {
		t.Fatalf("limit=999 returned %d rows, want all 3", len(out.Scope))
	}
}

// TestProgramIntelErrors covers the tool's error vocabulary, the bad-sort fallback
// and the handle+id conflict rule.
func TestProgramIntelErrors(t *testing.T) {
	f := newProgramIntelFixture(t)
	seed := f.seedProgram()

	for _, tc := range []struct {
		name  string
		input string
		want  string
	}{
		{"unknown action", `{"action":"nope"}`, "unknown action"},
		{"missing selector", `{"action":"detail"}`, "handle or id is required"},
		{"handle without platform", fmt.Sprintf(`{"action":"detail","handle":%q}`, seed.handle), "platform is required with handle"},
		{"handle and id", fmt.Sprintf(`{"action":"detail","id":%d,"handle":%q,"platform":"hackerone"}`, seed.id, seed.handle), "not both"},
		{"missing handle", fmt.Sprintf(`{"action":"detail","platform":"hackerone","handle":"missing-%d"}`, time.Now().UnixNano()), "program not found"},
		{"missing id", `{"action":"scope","id":4611686018427387904}`, "program not found"},
		{"bad platform", fmt.Sprintf(`{"action":"detail","id":%d,"platform":"hackeroneplus"}`, seed.id), "platform must be hackerone or bugcrowd"},
	} {
		body, isErr := f.call(tc.input)
		if !isErr {
			t.Fatalf("%s: call succeeded, want an error: %s", tc.name, body)
		}
		if !strings.HasPrefix(body, "program_intel: ") {
			t.Fatalf("%s: error %q is not prefixed with program_intel: ", tc.name, body)
		}
		if !strings.Contains(body, tc.want) {
			t.Fatalf("%s: error %q does not mention %q", tc.name, body, tc.want)
		}
	}

	// An unknown sort is not an error: the list falls back to the default order.
	body, isErr := f.call(fmt.Sprintf(`{"action":"list","platform":"hackerone","query":%q,"sort":"not-a-sort"}`, seed.handle))
	if isErr {
		t.Fatalf("bad sort must fall back to the default list order, got: %s", body)
	}
	var out struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.Count != 1 {
		t.Fatalf("bad-sort list count=%d err=%v, want the seeded program", out.Count, err)
	}
}
