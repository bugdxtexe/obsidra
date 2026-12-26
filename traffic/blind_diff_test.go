package traffic

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func blindSeedTimed(t *testing.T, tr *Traffic, e diffSeedExchange, durationMS int64) string {
	t.Helper()
	id := diffSeed(t, tr, e)
	if _, err := tr.DB().Exec(`UPDATE exchanges SET duration_ms=? WHERE id=?`, durationMS, id); err != nil {
		t.Fatalf("set duration for %s: %v", id, err)
	}
	return id
}

func TestDiffBlindBooleanOracleDetectsTrueFalseSplit(t *testing.T) {
	tr, _ := openTraffic(t)
	htmlHeaders := []AccessHeader{{Name: "Content-Type", Value: "text/html; charset=utf-8"}}
	baseBody := `<html><body><h1>Item #42</h1><div class="details">Widget Pro in stock for immediate delivery</div></body></html>`
	falseBody := `<html><body><h1>Not Found</h1><p>No matching item</p></body></html>`
	seed := func(id, rawURL, body string) string {
		return diffSeed(t, tr, diffSeedExchange{ID: id, URL: rawURL, Status: 200, RespHeaders: htmlHeaders, RespBody: body})
	}
	b1 := seed("bool-b1", "https://app.test/item?id=42", baseBody)
	b2 := seed("bool-b2", "https://app.test/item?id=42", baseBody)
	p1 := seed("bool-p1", "https://app.test/item?id=42+AND+1=1", baseBody)
	f1 := seed("bool-f1", "https://app.test/item?id=42+AND+1=2", falseBody)

	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{p1}, FalseIDs: []string{f1}})
	if err != nil {
		t.Fatalf("DiffBlind failed: %v", err)
	}
	if res.Boolean == nil || !res.Boolean.BaselineStable || !res.Boolean.ProbeMatchesBase || res.Boolean.FalseMatchesBase == nil || *res.Boolean.FalseMatchesBase {
		t.Fatalf("unexpected boolean oracle: %+v", res.Boolean)
	}
	if !res.Boolean.BooleanBlindAnomaly {
		t.Fatalf("expected boolean_blind_anomaly=true: %+v", res.Boolean)
	}

	// A probe that differs from the baseline is not an oracle on its own.
	noFalse, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{f1}})
	if err != nil {
		t.Fatal(err)
	}
	if noFalse.Boolean.BooleanBlindAnomaly || noFalse.Boolean.ProbeMatchesBase {
		t.Fatalf("a divergence without false_ids was called an anomaly: %+v", noFalse.Boolean)
	}

	// One baseline exchange cannot show that the page is stable.
	oneBase, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1}, ProbeIDs: []string{p1}, FalseIDs: []string{f1}})
	if err != nil {
		t.Fatal(err)
	}
	if oneBase.Boolean.BaselineStable || oneBase.Boolean.BooleanBlindAnomaly {
		t.Fatalf("a single baseline exchange gave an anomaly: %+v", oneBase.Boolean)
	}

	// Every probe counts, not the first of each group.
	p2 := seed("bool-p2", "https://app.test/item?id=42+AND+2=2", falseBody)
	mixed, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{p1, p2}, FalseIDs: []string{f1}})
	if err != nil {
		t.Fatal(err)
	}
	if mixed.Boolean.BooleanBlindAnomaly || mixed.Boolean.ProbeMatchesBase {
		t.Fatalf("true probes that disagree gave an anomaly: %+v", mixed.Boolean)
	}

	// The same split with the baseline on the false side.
	reverse, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{f1, p2}, FalseIDs: []string{p1}})
	if err != nil {
		t.Fatal(err)
	}
	if !reverse.Boolean.BooleanBlindAnomaly {
		t.Fatalf("expected the reversed split to be an anomaly: %+v", reverse.Boolean)
	}

	// Too many IDs per group is refused before any read.
	var many []string
	for i := range blindMaxIDsPerGroup + 1 {
		many = append(many, "id-"+string(rune('a'+i)))
	}
	if _, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: many, ProbeIDs: []string{p1}}); err == nil {
		t.Fatal("too many baseline ids must be refused")
	}
	if _, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1}}); err == nil {
		t.Fatal("empty probe_ids must be refused")
	}
}

func TestDiffBlindTimingOracleSeparatesConsistentDelayFromJitter(t *testing.T) {
	tr, _ := openTraffic(t)
	seed := func(id, rawURL string, ms int64) string {
		return blindSeedTimed(t, tr, diffSeedExchange{ID: id, URL: rawURL, RespBody: `{"ok":true}`}, ms)
	}
	b1 := seed("time-b1", "https://app.test/search?q=a", 80)
	b2 := seed("time-b2", "https://app.test/search?q=b", 120)
	p1 := seed("time-p1", "https://app.test/search?q=sleep1", 5090)
	p2 := seed("time-p2", "https://app.test/search?q=sleep2", 5140)
	fast := seed("time-fast", "https://app.test/search?q=fast", 95)

	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{p1, p2}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Timing == nil || !res.Timing.ConsistentDelay || res.Timing.DeltaMs < 4000 {
		t.Fatalf("expected consistent delay, got %+v", res.Timing)
	}

	single, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{p1}})
	if err != nil {
		t.Fatal(err)
	}
	if single.Timing.ConsistentDelay || single.Timing.SampleCountOK {
		t.Fatalf("single probe must not confirm consistent delay: %+v", single.Timing)
	}

	jitter, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{p1, fast}})
	if err != nil {
		t.Fatal(err)
	}
	if jitter.Timing.ConsistentDelay {
		t.Fatalf("mixed spike + fast must not confirm consistent delay: %+v", jitter.Timing)
	}

	oneBase, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1}, ProbeIDs: []string{p1, p2}})
	if err != nil {
		t.Fatal(err)
	}
	if oneBase.Timing.ConsistentDelay || oneBase.Timing.SampleCountOK {
		t.Fatalf("a single baseline exchange must not confirm a delay: %+v", oneBase.Timing)
	}

	untimed := seed("time-untimed", "https://app.test/search?q=old", 0)
	for name, req := range map[string]BlindDiffRequest{
		"untimed baseline": {BaselineIDs: []string{b1, untimed}, ProbeIDs: []string{p1, p2}},
		"untimed probe":    {BaselineIDs: []string{b1, b2}, ProbeIDs: []string{p1, p2, untimed}},
	} {
		got, err := tr.DiffBlind(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if got.Timing.ConsistentDelay || got.Timing.SampleCountOK {
			t.Fatalf("%s must give no timing verdict: %+v", name, got.Timing)
		}
	}
}

func TestDiffBlindUntimedExchangesGetNoTimingVerdict(t *testing.T) {
	tr, _ := openTraffic(t) // seeded exchanges keep the default duration_ms 0
	b1 := diffSeed(t, tr, diffSeedExchange{ID: "notime-b1", URL: "https://app.test/x?q=a", RespBody: `{"ok":true}`})
	b2 := diffSeed(t, tr, diffSeedExchange{ID: "notime-b2", URL: "https://app.test/x?q=b", RespBody: `{"ok":true}`})
	p1 := diffSeed(t, tr, diffSeedExchange{ID: "notime-p1", URL: "https://app.test/x?q=sleep", RespBody: `{"ok":true}`})
	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1, b2}, ProbeIDs: []string{p1}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Timing == nil || res.Timing.SampleCountOK || res.Timing.ConsistentDelay {
		t.Fatalf("untimed exchanges must not produce a timing verdict: %+v", res.Timing)
	}
	found := false
	for _, l := range res.Limitations {
		if strings.Contains(l, "no recorded duration_ms") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected an untimed limitation, got %v", res.Limitations)
	}
}

func TestDiffBlindReflectionContextClassification(t *testing.T) {
	tr, _ := openTraffic(t)
	canary := `artx'"<>`
	htmlHeaders := []AccessHeader{
		{Name: "Content-Type", Value: "text/html"},
		{Name: "X-Echo", Value: "val=" + canary},
	}
	body := `<html><body>` +
		`<p>Hello ` + canary + `</p>` +
		`<input value="prefix ` + canary + `">` +
		`<a data-x='` + canary + `'>link</a>` +
		`<script>var q = "` + canary + `";</script>` +
		`</body></html>`
	b1 := diffSeed(t, tr, diffSeedExchange{ID: "refl-b1", URL: "https://app.test/echo?q=benign", RespHeaders: htmlHeaders, RespBody: `<html><body>ok</body></html>`})
	p1 := diffSeed(t, tr, diffSeedExchange{ID: "refl-p1", URL: "https://app.test/echo?q=canary", RespHeaders: htmlHeaders, RespBody: body})
	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{b1}, ProbeIDs: []string{p1}, Canary: canary})
	if err != nil {
		t.Fatal(err)
	}
	gotContexts := map[string]bool{}
	for _, h := range res.Reflections {
		gotContexts[h.Context] = true
		if len(h.UnescapedMeta) < 4 || h.Transformed {
			t.Errorf("expected a verbatim hit with its unescaped meta chars for %+v", h)
		}
	}
	for _, want := range []string{"response_header", "html_text", "html_attr_double", "html_attr_single", "script_block"} {
		if !gotContexts[want] {
			t.Errorf("missing reflection context %q in %+v", want, res.Reflections)
		}
	}
}

func TestDiffBlindReportsTransformedReflection(t *testing.T) {
	tr, _ := openTraffic(t)
	canary := `artx7'"<>`
	htmlHeaders := []AccessHeader{{Name: "Content-Type", Value: "text/html"}}
	encoded := `<html><body><p>Results for artx7&#39;&quot;&lt;&gt;</p><input value="artx7&#39;&quot;&lt;&gt;"></body></html>`
	base := diffSeed(t, tr, diffSeedExchange{ID: "trans-b", URL: "https://app.test/find?q=benign", RespHeaders: htmlHeaders, RespBody: `<html><body><p>Results for benign</p></body></html>`})
	probe := diffSeed(t, tr, diffSeedExchange{ID: "trans-p", URL: "https://app.test/find?q=canary", RespHeaders: htmlHeaders, RespBody: encoded})
	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{base}, ProbeIDs: []string{probe}, Canary: canary})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Reflections) != 2 {
		t.Fatalf("want 2 transformed reflections, got %+v", res.Reflections)
	}
	contexts := map[string]bool{}
	for _, h := range res.Reflections {
		contexts[h.Context] = true
		if !h.Transformed || len(h.UnescapedMeta) != 0 {
			t.Errorf("an encoded reflection was reported as verbatim: %+v", h)
		}
		if !strings.Contains(h.Snippet, "artx7&#39;&quot;&lt;&gt;") {
			t.Errorf("the snippet does not show the encoded canary: %q", h.Snippet)
		}
	}
	if !contexts["html_text"] || !contexts["html_attr_double"] {
		t.Errorf("contexts = %v, want html_text and html_attr_double", contexts)
	}

	// The page shows "Results" with or without the probe: a canary built on
	// that word proves no reflection.
	word, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{base}, ProbeIDs: []string{probe}, Canary: `Results'"<>`})
	if err != nil {
		t.Fatal(err)
	}
	if len(word.Reflections) != 0 {
		t.Fatalf("a word of the page was reported as a reflection: %+v", word.Reflections)
	}
}

func TestDiffBlindIncompleteBodiesOmitBooleanOracle(t *testing.T) {
	tr, _ := openTraffic(t)
	htmlHeaders := []AccessHeader{{Name: "Content-Type", Value: "text/html; charset=utf-8"}}
	zstdHeaders := []AccessHeader{{Name: "Content-Type", Value: "text/html; charset=utf-8"}, {Name: "Content-Encoding", Value: "zstd"}}
	gzipHeaders := []AccessHeader{{Name: "Content-Type", Value: "text/html; charset=utf-8"}, {Name: "Content-Encoding", Value: "gzip"}}
	normalBody := `<html><body><p>Results for benign</p></body></html>`
	otherBody := `<html><body><h1>Not Found</h1><p>No matching item</p></body></html>`
	oversizedBody := strings.Repeat("a", identityBodyLimit+1)

	// Undecodable baseline + true probe vs decodable false probe must not collapse
	// undecodable bodies to empty strings and report a boolean split.
	ub1 := diffSeed(t, tr, diffSeedExchange{ID: "inc-ub1", URL: "https://app.test/item?id=1", RespHeaders: zstdHeaders, RespBody: "compressed-one"})
	ub2 := diffSeed(t, tr, diffSeedExchange{ID: "inc-ub2", URL: "https://app.test/item?id=1", RespHeaders: zstdHeaders, RespBody: "compressed-two"})
	up1 := diffSeed(t, tr, diffSeedExchange{ID: "inc-up1", URL: "https://app.test/item?id=1+AND+1=1", RespHeaders: zstdHeaders, RespBody: "compressed-three"})
	up2 := diffSeed(t, tr, diffSeedExchange{ID: "inc-up2", URL: "https://app.test/item?id=1+AND+2=2", RespHeaders: zstdHeaders, RespBody: "compressed-four"})
	decFalse := diffSeed(t, tr, diffSeedExchange{ID: "inc-false", URL: "https://app.test/item?id=1+AND+1=2", RespHeaders: htmlHeaders, RespBody: otherBody})
	res, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{ub1, ub2}, ProbeIDs: []string{up1, up2}, FalseIDs: []string{decFalse}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Boolean != nil {
		t.Fatalf("undecodable bodies must omit boolean_oracle, got %+v", res.Boolean)
	}
	if len(res.Limitations) == 0 {
		t.Fatalf("expected body limitations to be reported")
	}
	for _, s := range res.Baseline {
		if s.StructureHash != "" {
			t.Fatalf("undecodable baseline %s should have empty structure_hash, got %q", s.ID, s.StructureHash)
		}
	}

	// Decodable baseline + false probe vs oversized/corrupt true probe must not
	// treat the dropped probe body as a boolean divergence.
	db1 := diffSeed(t, tr, diffSeedExchange{ID: "inc-db1", URL: "https://app.test/page?id=1", RespHeaders: htmlHeaders, RespBody: normalBody})
	db2 := diffSeed(t, tr, diffSeedExchange{ID: "inc-db2", URL: "https://app.test/page?id=1", RespHeaders: htmlHeaders, RespBody: normalBody})
	df1 := diffSeed(t, tr, diffSeedExchange{ID: "inc-df1", URL: "https://app.test/page?id=1+AND+1=2", RespHeaders: htmlHeaders, RespBody: normalBody})
	bigProbe := diffSeed(t, tr, diffSeedExchange{ID: "inc-big", URL: "https://app.test/page?id=1+AND+1=1", RespHeaders: htmlHeaders, RespBody: oversizedBody})
	badGzip := diffSeed(t, tr, diffSeedExchange{ID: "inc-badgz", URL: "https://app.test/page?id=1+AND+3=3", RespHeaders: gzipHeaders, RespBody: "not-gzip"})
	for name, probeID := range map[string]string{"oversized": bigProbe, "corrupt_gzip": badGzip} {
		got, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{db1, db2}, ProbeIDs: []string{probeID}, FalseIDs: []string{df1}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Boolean != nil {
			t.Fatalf("%s probe must omit boolean_oracle, got %+v", name, got.Boolean)
		}
	}

	// When a baseline body could not be decoded, transformed stem matches cannot
	// be checked against the baseline page and must not fire on normal words,
	// while verbatim canary reflections in decodable probes are still reported.
	probeWithWord := diffSeed(t, tr, diffSeedExchange{ID: "inc-word", URL: "https://app.test/find?q=x", RespHeaders: htmlHeaders, RespBody: `<html><body><p>Results for artx'"<></p></body></html>`})
	wordRes, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{ub1}, ProbeIDs: []string{probeWithWord}, Canary: `Results'"<>`})
	if err != nil {
		t.Fatal(err)
	}
	if len(wordRes.Reflections) != 0 {
		t.Fatalf("unreadable baseline must not allow transformed stem reflection on page words, got %+v", wordRes.Reflections)
	}
	verbatimRes, err := tr.DiffBlind(context.Background(), BlindDiffRequest{BaselineIDs: []string{ub1}, ProbeIDs: []string{probeWithWord}, Canary: `artx'"<>`})
	if err != nil {
		t.Fatal(err)
	}
	if len(verbatimRes.Reflections) != 1 || verbatimRes.Reflections[0].Transformed {
		t.Fatalf("expected 1 verbatim reflection despite unreadable baseline, got %+v", verbatimRes.Reflections)
	}
}

func TestBlindDiffToolContract(t *testing.T) {
	tr, _ := openTraffic(t)
	var blindTool bool
	for _, tool := range tr.DiffTools() {
		if tool.Name() != "traffic_blind_diff" {
			continue
		}
		blindTool = true
		if !tool.IsReadOnly(nil) {
			t.Fatal("traffic_blind_diff must be read-only")
		}
		b1 := diffSeed(t, tr, diffSeedExchange{ID: "tool-b1", RespBody: `{"ok":true}`})
		p1 := diffSeed(t, tr, diffSeedExchange{ID: "tool-p1", RespBody: `{"ok":false}`})
		for _, tc := range []struct {
			input     string
			wantError bool
		}{
			{fmt.Sprintf(`{"baseline_ids":[%q],"probe_ids":[%q]}`, b1, p1), false},
			{`{}`, true},
			{fmt.Sprintf(`{"baseline_ids":[%q],"probe_ids":[]}`, b1), true},
			{`invalid`, true},
		} {
			result, err := tool.Call(context.Background(), json.RawMessage(tc.input), nil)
			if err != nil {
				t.Fatal(err)
			}
			if result.IsError != tc.wantError {
				t.Fatalf("unexpected tool result for %s: %s", tc.input, result.Flatten())
			}
		}
	}
	if !blindTool {
		t.Fatal("traffic_blind_diff missing from DiffTools()")
	}
}
