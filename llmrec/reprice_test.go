package llmrec

import (
	"os"
	"testing"
	"time"

	"obsidra/db"
)

// TestRepriceUnknownFillsHistoricalRows: a call metered before its model had a price
// must gain one once a rate exists, while a provider-reported row and an unpriced
// model are left alone.
func TestRepriceUnknownFillsHistoricalRows(t *testing.T) {
	dsn := os.Getenv("OBSIDRA_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated OBSIDRA_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM llm_usage`); err != nil {
		t.Fatal(err)
	}

	known := 0.25
	insert := func(model string, cost *float64, source string) {
		if err := pg.InsertLLMUsage(&db.LLMUsage{
			Model: model, InputTokens: 1_000_000, OutputTokens: 1_000_000,
			CostUSD: cost, CostSource: source, Status: "ok",
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert("priced/model", nil, "")            // should be repriced
	insert("priced/model", &known, "provider") // must not be overwritten
	// IN-17: a routed call is priced against its ACTUAL model, not the
	// configured one — this row's configured model has no rate, its actual
	// model does, and it must still be repriced.
	if err := pg.InsertLLMUsage(&db.LLMUsage{
		Model: "requested/unpriced", ActualModel: "priced/model",
		InputTokens: 1_000_000, OutputTokens: 1_000_000, Status: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	insert("still/unpriced", nil, "") // no rate: stays unknown
	if err := pg.InsertLLMUsage(&db.LLMUsage{
		Model: "priced/model", InputTokens: 0, OutputTokens: 0, CostSource: CostSourceNoUsage, Status: "aborted",
	}); err != nil {
		t.Fatal(err)
	}
	if err := pg.InsertLLMUsage(&db.LLMUsage{
		Model: "priced/model", InputTokens: 1000, OutputTokens: 10, GenerationID: "gen-unpriced", Status: "ok",
	}); err != nil {
		t.Fatal(err)
	}

	SetLearnedRates(map[string]Rate{
		"priced/model": {InputPerM: 2, OutputPerM: 4},
	})
	defer SetLearnedRates(map[string]Rate{})

	n, err := RepriceUnknown(pg, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("repriced %d rows, want 2 (direct + actual-model routed)", n)
	}
	// The routed row was priced at its actual model's rate (2 in + 4 out per M).
	var routedCost *float64
	if err := pg.QueryRow(`SELECT cost_usd FROM llm_usage WHERE model='requested/unpriced'`).Scan(&routedCost); err != nil {
		t.Fatal(err)
	}
	if routedCost == nil || *routedCost < 5.99 || *routedCost > 6.01 {
		t.Fatalf("actual-model repriced cost = %v, want 6", routedCost)
	}
	var cost *float64
	var src string
	if err := pg.QueryRow(`SELECT cost_usd, COALESCE(cost_source,'') FROM llm_usage
WHERE model='priced/model' AND cost_source='estimated'`).Scan(&cost, &src); err != nil {
		t.Fatal(err)
	}
	if cost == nil || *cost < 5.99 || *cost > 6.01 { // 1M in at 2 + 1M out at 4
		t.Fatalf("repriced cost = %v, want 6", cost)
	}
	// The provider figure is untouched.
	var providerCost *float64
	if err := pg.QueryRow(`SELECT cost_usd FROM llm_usage WHERE model='priced/model' AND cost_source='provider'`).Scan(&providerCost); err != nil {
		t.Fatal(err)
	}
	if providerCost == nil || *providerCost != known {
		t.Fatalf("provider cost was overwritten: %v", providerCost)
	}
	// A no-usage call stays "nothing to bill", not a $0 estimate...
	var noUsage int
	if err := pg.QueryRow(`SELECT count(*) FROM llm_usage WHERE cost_source = $1 AND cost_usd IS NULL`, CostSourceNoUsage).Scan(&noUsage); err != nil {
		t.Fatal(err)
	}
	if noUsage != 1 {
		t.Fatalf("no-usage call gained a price (%d rows)", noUsage)
	}
	// ...and a provider-generation row waits for the exact provider figure.
	var genUnpriced int
	if err := pg.QueryRow(`SELECT count(*) FROM llm_usage WHERE generation_id = 'gen-unpriced' AND cost_usd IS NULL`).Scan(&genUnpriced); err != nil {
		t.Fatal(err)
	}
	if genUnpriced != 1 {
		t.Fatal("a provider-generation row was estimated instead of waiting for the provider cost")
	}
	// The unpriced model stays unknown.
	var unpriced int
	if err := pg.QueryRow(`SELECT count(*) FROM llm_usage WHERE model='still/unpriced' AND cost_usd IS NULL`).Scan(&unpriced); err != nil {
		t.Fatal(err)
	}
	if unpriced != 1 {
		t.Fatalf("an unpriced model gained a cost")
	}
}
