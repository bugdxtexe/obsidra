package db

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// The real titles from a live hunt: each is a whole paragraph, and the shortened form must keep
// the part that identifies the finding (class + endpoint) while dropping the impact/evidence.
func TestDeriveFindingTitleShortensRealHeadlines(t *testing.T) {
	cases := []struct{ raw, wantPrefix string }{
		{"SQLi at POST /login escalated to FULL admin takeover: UNION SELECT dumps the entire users table (plaintext passwords incl. 147 admins) and real admin login grants the admin panel, create-admin and loan approval", "SQLi at POST /login escalated to FULL admin takeover"},
		{"End-to-end mint->cash-out financial-fraud chain: unvalidated card_limit + mass-assigned exchange_rate mints ~$999,998 spendable card balance for $1, fully converted into real completed merchant-payment outflows via charge/bill rails", "End-to-end mint->cash-out financial-fraud chain"},
		{"Merchant API-key collisions from 4-digit-code key derivation: fresh self-registration repeatedly yields an api_key identical to a DIFFERENT pre-existing merchant, so charges/payments are booked and readable under the other merchant's identity", "Merchant API-key collisions from 4-digit-code key derivation"},
		{"SQLi at GET /api/bill-payments/history (JWT user_id claim) escalates to DB-container RCE: postgres-superuser dblink_exec COPY-TO-PROGRAM command execution as uid=999(postgres) + full cross-table dump", "SQLi at GET /api/bill-payments/history (JWT user_id claim) escalates to DB-container RCE"},
	}
	for _, c := range cases {
		got, shortened := DeriveFindingTitle(c.raw)
		if !shortened {
			t.Errorf("a %d-rune headline was not shortened: %q", utf8.RuneCountInString(c.raw), c.raw)
			continue
		}
		if utf8.RuneCountInString(got) > MaxFindingTitleRunes {
			t.Errorf("title still too long (%d runes): %q", utf8.RuneCountInString(got), got)
		}
		if !strings.HasPrefix(c.raw, got) {
			t.Errorf("title %q is not a prefix of the original headline", got)
		}
		if !strings.Contains(got, c.wantPrefix) {
			t.Errorf("title %q lost the identifying clause %q", got, c.wantPrefix)
		}
		if strings.HasSuffix(got, "…") {
			t.Errorf("a clause boundary was available, so no ellipsis is needed: %q", got)
		}
	}
}

// A title that already is a title must pass through untouched, whitespace-normalized only.
func TestDeriveFindingTitleKeepsShortNames(t *testing.T) {
	for _, raw := range []string{
		"SQLi in product search",
		"  IDOR  on  /api/orders/{id}  ",
		strings.Repeat("a", MaxFindingTitleRunes),
		"",
	} {
		got, shortened := DeriveFindingTitle(raw)
		if shortened {
			t.Errorf("short name %q reported as shortened", raw)
		}
		want := strings.Join(strings.Fields(raw), " ")
		if got != want {
			t.Errorf("DeriveFindingTitle(%q) = %q, want %q", raw, got, want)
		}
	}
}

// With no usable clause boundary the title is cut at a word boundary, with an ellipsis, and
// never mid-word; it also stays within the limit.
func TestDeriveFindingTitleCutsAtWordBoundaryWithoutABoundary(t *testing.T) {
	raw := "Cross tenant merchant identity takeover via forged JWT with unverified signature empty junk zero auth read merchants me api key harvest payments own list full PAN CVV write charge books payments as victim merchant api"
	got, shortened := DeriveFindingTitle(raw)
	if !shortened {
		t.Fatal("a long boundary-less headline was not shortened")
	}
	if utf8.RuneCountInString(got) > MaxFindingTitleRunes {
		t.Fatalf("title too long (%d runes): %q", utf8.RuneCountInString(got), got)
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("a hard cut needs an ellipsis: %q", got)
	}
	body := strings.TrimSuffix(got, "…")
	if !strings.HasSuffix(body, " api") && !strings.Contains(raw, body+" ") {
		t.Fatalf("title %q does not end on a word boundary of the original", got)
	}
	if strings.HasSuffix(body, "-") || strings.HasSuffix(body, "(") {
		t.Fatalf("title ends on punctuation: %q", got)
	}
}

// Nothing from the original headline may be lost, and the summary must not repeat the title:
// only the detail that did not fit belongs there.
func TestPreserveFindingDetail(t *testing.T) {
	long := "SQLi at POST /login escalated to FULL admin takeover: UNION SELECT dumps the entire users table (plaintext passwords incl. 147 admins)"
	got := PreserveFindingDetail(long, "The login form is injectable.")
	if !strings.HasPrefix(got, "UNION SELECT dumps the entire users table") {
		t.Fatalf("summary = %q, want it to start with the detail after the title boundary", got)
	}
	if strings.Contains(got, "escalated to FULL admin takeover:") {
		t.Fatalf("summary repeats the title clause: %q", got)
	}
	if !strings.HasSuffix(got, "The login form is injectable.") {
		t.Fatalf("the agent's summary was dropped: %q", got)
	}
	if got := PreserveFindingDetail(long, ""); !strings.HasPrefix(got, "UNION SELECT") {
		t.Fatalf("empty summary = %q, want the detail", got)
	}
	covered := "context (was: UNION SELECT dumps the entire users table (plaintext passwords incl. 147 admins))"
	if got := PreserveFindingDetail(long, covered); got != covered {
		t.Fatalf("a summary already carrying the detail was rewritten: %q", got)
	}
	// A boundary-less headline is cut at a word boundary, and the tail after the cut is still
	// preserved (nothing falls off), so the summary keeps its own text after the detail.
	if got := PreserveFindingDetail(strings.Repeat("x ", 120), "kept"); !strings.HasSuffix(got, "kept") || !strings.HasPrefix(got, "x x") {
		t.Fatalf("boundary-less headline summary = %q, want the tail followed by the summary", got)
	}
}

// stripTitlePrefix is the repair path for summaries the first backfill left repeating the title.
func TestStripTitlePrefix(t *testing.T) {
	name := "Merchant API-key collisions from 4-digit-code key derivation"
	cases := []struct{ summary, want string }{
		{name + ": fresh self-registration yields a reused key\n\nagent summary", "fresh self-registration yields a reused key\n\nagent summary"},
		{"unrelated summary text", "unrelated summary text"},
		{name, name}, // nothing left after stripping: keep it rather than empty the field
	}
	for _, c := range cases {
		if got := stripTitlePrefix(name, c.summary); got != c.want {
			t.Errorf("stripTitlePrefix(%q) = %q, want %q", c.summary, got, c.want)
		}
	}
}

// titleTestDB gives a schema-ready handle and a fresh exploration, cleaned up afterwards.
func titleTestDB(t *testing.T) (*DB, context.Context, *ExplorationStore) {
	t.Helper()
	d := costDB(t)
	expID, err := d.CreateExploration("finding titles", "enforce titles")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE node_id IN (SELECT id FROM exploration_nodes WHERE exploration_id = $1)`, expID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id = $1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id = $1`, expID)
	})
	return d, context.Background(), d.Exploration(expID)
}

const longFindingName = "PostgreSQL SQLi at POST /api/v1/payments/charge escalated to postgres-superuser full-DB dump and DB-container RCE: card_number is f-string interpolated raw SQL"

// A finding recorded through the normal path must store a title, not a paragraph, and must keep
// the paragraph in the summary.
func TestRecordFindingStoresATitleAndPreservesTheHeadline(t *testing.T) {
	d, ctx, st := titleTestDB(t)
	recorded, err := st.RecordFinding(ctx, RecordFindingInput{
		ExplorationID: st.ID(), VulnClass: "sqli", Name: longFindingName, Severity: "critical",
		Summary: "The card_number field is interpolated into raw SQL.", Evidence: "x", Worker: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	row, err := d.GetFinding(recorded.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if utf8.RuneCountInString(row.Name) > MaxFindingTitleRunes {
		t.Fatalf("stored name is still %d runes: %q", utf8.RuneCountInString(row.Name), row.Name)
	}
	if !strings.Contains(row.Name, "SQLi at POST /api/v1/payments/charge") {
		t.Fatalf("stored title lost its identifying clause: %q", row.Name)
	}
	if strings.HasPrefix(row.Summary, row.Name) {
		t.Fatalf("the summary repeats the title: %q", row.Summary)
	}
	if !strings.Contains(row.Summary, "card_number is f-string interpolated raw SQL") {
		t.Fatalf("the detail carried by the headline was not preserved: %q", row.Summary)
	}
	if !strings.Contains(row.Summary, "interpolated into raw SQL") {
		t.Fatalf("the agent's summary was dropped: %q", row.Summary)
	}
	// The finding node carries the same text for graph reads.
	node, err := st.GetNode(recorded.NodeID)
	if err != nil || node == nil {
		t.Fatalf("GetNode: %v", err)
	}
	var payload struct {
		Name    string `json:"name"`
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Name != row.Name {
		t.Fatalf("node payload name %q != findings name %q", payload.Name, row.Name)
	}
}

// BackfillFindingTitles repairs rows written before the rule, in both the table and the node,
// preserving the detail without repeating the title. The repair pass also cleans summaries the
// first version of the backfill left with a duplicated title.
func TestBackfillFindingTitlesRepairsOldRows(t *testing.T) {
	d, ctx, st := titleTestDB(t)
	nodeID, err := st.AddNode(KindFinding, map[string]any{"name": longFindingName, "summary": "old summary"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var findingID int64
	if err := d.QueryRowContext(ctx, `
INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker)
VALUES (NULL, $1, 'sqli', $2, 'critical', 'old summary', 'x', 'test') RETURNING id`, nodeID, longFindingName).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	// A row already shortened by the first backfill, whose summary still repeats the title.
	repairNode, err := st.AddNode(KindFinding, map[string]any{"name": "Stored XSS via merchant name at POST /api/v1/merchants/register", "summary": "Stored XSS via merchant name at POST /api/v1/merchants/register (name rendered unescaped)\n\nagent summary"}, 0, "confirmed", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var repairID int64
	if err := d.QueryRowContext(ctx, `
INSERT INTO findings (task_id, node_id, vulnclass, name, severity, summary, evidence, worker)
VALUES (NULL, $1, 'xss', 'Stored XSS via merchant name at POST /api/v1/merchants/register', 'high', $2, 'x', 'test') RETURNING id`,
		repairNode, "Stored XSS via merchant name at POST /api/v1/merchants/register (name rendered unescaped)\n\nagent summary").Scan(&repairID); err != nil {
		t.Fatal(err)
	}
	conn, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	n, err := BackfillFindingTitles(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}
	if n < 2 {
		t.Fatalf("backfilled %d rows, want at least the two fixture rows", n)
	}
	row, err := d.GetFinding(findingID)
	if err != nil {
		t.Fatal(err)
	}
	if utf8.RuneCountInString(row.Name) > MaxFindingTitleRunes {
		t.Fatalf("backfilled name is %d runes: %q", utf8.RuneCountInString(row.Name), row.Name)
	}
	if strings.HasPrefix(row.Summary, row.Name) {
		t.Fatalf("the backfilled summary repeats the title: %q", row.Summary)
	}
	if !strings.Contains(row.Summary, "card_number is f-string interpolated raw SQL") {
		t.Fatalf("the backfill dropped the headline detail: %q", row.Summary)
	}
	node, err := st.GetNode(nodeID)
	if err != nil || node == nil {
		t.Fatalf("GetNode: %v", err)
	}
	var payload struct {
		Name    string `json:"name"`
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Name != row.Name || payload.Summary != row.Summary {
		t.Fatalf("node payload {name:%q summary:%q} != finding {name:%q summary:%q}", payload.Name, payload.Summary, row.Name, row.Summary)
	}
	repaired, err := d.GetFinding(repairID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(repaired.Summary, repaired.Name) {
		t.Fatalf("the repair pass left the summary repeating the title: %q", repaired.Summary)
	}
	if !strings.Contains(repaired.Summary, "name rendered unescaped") {
		t.Fatalf("the repair pass dropped the detail: %q", repaired.Summary)
	}
	// Idempotent: a second pass finds nothing to change.
	if again, err := BackfillFindingTitles(ctx, conn); err != nil || again != 0 {
		t.Fatalf("second backfill = %d, %v; want 0, nil", again, err)
	}
}

// Structured claims keep observed facts, inference, conditions and unknowns
// separate from the prose report so cold review/triage can inspect the claim
// boundary instead of parsing free text.
func TestRecordFindingStoresStructuredClaim(t *testing.T) {
	_, ctx, st := titleTestDB(t)
	recorded, err := st.RecordFinding(ctx, RecordFindingInput{
		ExplorationID: st.ID(), VulnClass: "idor", Name: "IDOR at GET /api/orders/{id}",
		Severity: "high", Summary: "Account B reads account A's order", Evidence: "GET /api/orders/42 -> 200",
		Worker:     "work#1",
		Conditions: "target epoch 3; accounts A and B in different tenants; GET only",
		Controls:   "owner baseline traffic t1; anonymous request refused 403",
		Observed:   "account B received account A's order JSON",
		Inference:  "object-level authorization is missing on GET /api/orders/{id}",
		Unknowns:   "other verbs and nested routes not tested",
	})
	if err != nil {
		t.Fatal(err)
	}
	node, err := st.GetNode(recorded.NodeID)
	if err != nil || node == nil {
		t.Fatalf("GetNode: %v", err)
	}
	var payload struct {
		Claim struct {
			Conditions string `json:"conditions"`
			Controls   string `json:"controls"`
			Observed   string `json:"observed"`
			Inference  string `json:"inference"`
			Unknowns   string `json:"unknowns"`
		} `json:"claim"`
	}
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Claim.Conditions != "target epoch 3; accounts A and B in different tenants; GET only" ||
		payload.Claim.Controls != "owner baseline traffic t1; anonymous request refused 403" ||
		payload.Claim.Observed != "account B received account A's order JSON" ||
		payload.Claim.Inference != "object-level authorization is missing on GET /api/orders/{id}" ||
		payload.Claim.Unknowns != "other verbs and nested routes not tested" {
		t.Fatalf("structured claim not persisted intact: %+v", payload.Claim)
	}
}
