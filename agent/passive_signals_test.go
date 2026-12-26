package agent

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"obsidra/db"
	"obsidra/traffic"
)

func psSummary(key, sev, kind, host, tmpl string) PassiveSignalSummary {
	return PassiveSignalSummary{
		Key: key, Severity: sev, Kind: kind, Host: host, Method: "GET", Template: tmpl,
		Param: "q", Context: "json_body", Detail: "lead detail", Count: 2, SampleID: "ex-1",
	}
}

func TestRenderPassiveSignalsFramingCapAndRedaction(t *testing.T) {
	var signals []PassiveSignalSummary
	for i := 0; i < 12; i++ {
		signals = append(signals, psSummary("k"+string(rune('a'+i)), "high", "reflected_param", "app.example.test", "/api/x"))
	}
	signals = append(signals, psSummary("low", "low", "cookie_flags", "app.example.test", "/api/x"))
	block := RenderPassiveSignals(signals)
	if !strings.Contains(block, "field=passive_traffic_signals") || !strings.Contains(block, "[[END_OBSIDRA_DATA") {
		t.Fatalf("render did not wrap the untrusted envelope: %q", block)
	}
	if got := strings.Count(block, "- [high]"); got != plannerMaxPassiveSignals {
		t.Fatalf("rendered %d high leads, want cap %d", got, plannerMaxPassiveSignals)
	}
	if strings.Contains(block, "[low]") {
		t.Fatalf("low-severity lead must not reach the planner block: %q", block)
	}
	if !strings.Contains(block, "2 more high/medium passive signal(s) omitted") {
		t.Fatalf("missing omission count: %q", block)
	}

	secret := "SUPER_SECRET_TOKEN_1234567890"
	leaky := PassiveSignalSummary{
		Key: "leak", Severity: "high", Kind: "secret_leak", Host: "app.example.test", Method: "GET", Template: "/x",
		Detail: strings.Repeat("a", 140) + " api_key=" + secret + " Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
	}
	out := RenderPassiveSignals([]PassiveSignalSummary{leaky})
	for _, bad := range []string{secret, "abcdefghijklmnopqrstuvwxyz0123456789"} {
		if strings.Contains(out, bad) {
			t.Fatalf("rendered passive block leaked %q: %q", bad, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected redaction marker in %q", out)
	}

	jwt := "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.c2ln"
	red := redactPassiveText(`password=hunter2&next=1; "client_secret":"abc123"; Bearer ` + jwt + ` AKIAIOSFODNN7EXAMPLE`)
	for _, bad := range []string{"hunter2", "abc123", jwt, "AKIAIOSFODNN7EXAMPLE"} {
		if strings.Contains(red, bad) {
			t.Fatalf("redactPassiveText left %q in %q", bad, red)
		}
	}
	if !strings.Contains(red, "next=1") {
		t.Fatalf("redactPassiveText swallowed unrelated parameter: %q", red)
	}
}

func TestPassiveSignalsFeedDeltaAndPaging(t *testing.T) {
	all := make([]PassiveSignalSummary, 0, 12)
	for i := 0; i < 12; i++ {
		all = append(all, psSummary("lead-"+string(rune('a'+i)), "high", "access_gap", "app.example.test", "/api/x"))
	}
	feed := NewPassiveSignalFeed(func(int64) []PassiveSignalSummary { return all })
	block, shown := feed.Block(7)
	if len(shown) != plannerMaxPassiveSignals || !strings.Contains(block, "2 more high/medium") {
		t.Fatalf("first block shown=%d block=%q, want cap %d + 2 omitted", len(shown), block, plannerMaxPassiveSignals)
	}
	feed.MarkSeen(7, shown)
	block, shown = feed.Block(7)
	if len(shown) != 2 || strings.Contains(block, "omitted") {
		t.Fatalf("second block shown=%d block=%q, want the remaining 2 leads", len(shown), block)
	}
	feed.MarkSeen(7, shown)
	if block, shown := feed.Block(7); block != "" || len(shown) != 0 {
		t.Fatalf("third block = (%q, %d leads), want empty after all leads were shown", block, len(shown))
	}

	// Severity escalation re-surfaces an already-shown lead; a downgrade does not.
	sev := "medium"
	src := []PassiveSignalSummary{psSummary("k1", "medium", "cors_misconfig", "app.example.test", "/api/me")}
	feed2 := NewPassiveSignalFeed(func(int64) []PassiveSignalSummary {
		s := src[0]
		s.Severity = sev
		return []PassiveSignalSummary{s}
	})
	_, shown = feed2.Block(9)
	if len(shown) != 1 {
		t.Fatalf("initial medium lead not shown: %+v", shown)
	}
	feed2.MarkSeen(9, shown)
	if _, again := feed2.Block(9); len(again) != 0 {
		t.Fatalf("unchanged lead repeated: %+v", again)
	}
	sev = "high"
	_, escalated := feed2.Block(9)
	if len(escalated) != 1 || escalated[0].Severity != "high" {
		t.Fatalf("escalated lead not re-shown: %+v", escalated)
	}
	feed2.MarkSeen(9, escalated)
	sev = "medium"
	if _, downgraded := feed2.Block(9); len(downgraded) != 0 {
		t.Fatalf("downgraded lead repeated: %+v", downgraded)
	}
}

func TestPlannerPassiveSignalsBlockDelta(t *testing.T) {
	p := &Planner{}
	all := []PassiveSignalSummary{
		psSummary("a", "high", "error_disclosure", "app.example.test", "/api/search"),
		psSummary("b", "medium", "reflected_param", "app.example.test", "/api/search"),
	}
	p.SetPassiveSignals(func(taskID int64) []PassiveSignalSummary {
		if taskID != 7 {
			t.Errorf("source received taskID %d, want 7", taskID)
		}
		return all
	})
	block, shown := p.PassiveSignalsBlock(7)
	if len(shown) != 2 || block == "" {
		t.Fatalf("planner block = (%q, %d leads), want 2", block, len(shown))
	}
	p.MarkPassiveSignalsSeen(7, shown)
	if block, shown := p.PassiveSignalsBlock(7); block != "" || len(shown) != 0 {
		t.Fatalf("second planner block repeated leads: %q %+v", block, shown)
	}
	// ARTEX-named aliases for a planner.go call site behave the same.
	p.SetPassiveSignals(func(int64) []PassiveSignalSummary { return all })
	if block, shown := p.passiveSignalsBlock(8, newDataEnvelope()); len(shown) != 2 || block == "" {
		t.Fatalf("passiveSignalsBlock alias = (%q, %d), want 2", block, len(shown))
	} else {
		p.markPassiveSignalsSeen(8, shown)
		if b2, s2 := p.passiveSignalsBlock(8, newDataEnvelope()); b2 != "" || len(s2) != 0 {
			t.Fatalf("alias markPassiveSignalsSeen did not suppress repeats: %q %+v", b2, s2)
		}
	}
	p.SetPassiveSignals(nil)
	if block, shown := p.PassiveSignalsBlock(9); block != "" || len(shown) != 0 {
		t.Fatalf("nil source still produced a block: %q %+v", block, shown)
	}
}

func TestSummarizeObjectFlowAndScopeHosts(t *testing.T) {
	rep := traffic.ObjectFlowReport{
		Host: "api.example.test",
		Candidates: []traffic.ObjectFlowCandidate{
			{
				Host: "api.example.test", Kind: "cross_actor_2xx_overlap",
				ProducerRoute: "POST /v1/orders", ConsumerRoute: "GET /v1/orders/{id}",
				IDField: "order_id", ConsumerLocation: "path", ProducerActor: "actor:11111111",
				ConsumerActors: []string{"actor:22222222"}, ProducerSampleID: "p1", ConsumerSampleID: "c1",
				NextStep: "verify resource ownership",
			},
			{
				Host: "api.example.test", Kind: "cross_actor_untested",
				ProducerRoute: "POST /v1/invoices", ConsumerRoute: "GET /v1/invoices/{id}",
				IDField: "invoice_id", ConsumerLocation: "path", ProducerActor: "actor:11111111",
				ConsumerActors: []string{"actor:11111111"}, UntestedActors: []string{"actor:22222222"},
				ProducerSampleID: "p2", ConsumerSampleID: "c2", NextStep: "replay consumer",
			},
			{
				Host: "api.example.test", Kind: "producer_consumer_same_actor",
				ProducerRoute: "POST /v1/notes", ConsumerRoute: "DELETE /v1/notes/{id}",
				IDField: "note_id", ConsumerLocation: "path", ProducerActor: "actor:11111111",
				ConsumerActors: []string{"actor:11111111"}, ProducerSampleID: "p3", ConsumerSampleID: "c3",
			},
		},
	}
	summaries := SummarizeObjectFlowReport(rep)
	if len(summaries) != 3 {
		t.Fatalf("summaries = %d, want 3", len(summaries))
	}
	if summaries[0].Severity != "high" || summaries[0].Kind != "object_flow" || summaries[0].Context != "cross_actor_2xx_overlap" ||
		summaries[0].Method != "GET" || summaries[0].Template != "/v1/orders/{id}" || summaries[0].SampleID != "c1" ||
		!strings.Contains(summaries[0].Detail, "actor:11111111") || !strings.Contains(summaries[0].Key, "OBJECT_FLOW|") {
		t.Fatalf("overlap summary = %+v", summaries[0])
	}
	if summaries[1].Severity != "medium" || summaries[1].Context != "cross_actor_untested" {
		t.Fatalf("untested summary = %+v", summaries[1])
	}
	if summaries[2].Severity != "low" {
		t.Fatalf("same-actor summary = %+v, want low", summaries[2])
	}
	// Only high/medium object-flow leads are rendered into the planner block.
	block := RenderPassiveSignals(summaries)
	if !strings.Contains(block, "cross_actor_2xx_overlap") || !strings.Contains(block, "cross_actor_untested") || strings.Contains(block, "producer_consumer_same_actor") {
		t.Fatalf("object-flow render block = %q", block)
	}

	scopes := []db.TaskScope{
		{Kind: "root_domain", Domain: "example.com"},
		{Kind: "subdomain", Value: "api.example.com"},
		{Kind: "ip", Value: "10.0.0.5"},
		{Kind: "cidr", Net: "10.20.0.0/16"},
		{Kind: "company", CompanyName: "Example"},
		{Kind: "keyword", Value: "example"},
	}
	got := ScopeHostsFromTaskScopes(scopes)
	want := map[string]bool{"example.com": true, "*.example.com": true, "api.example.com": true, "10.0.0.5": true, "10.20.0.0/16": true}
	if len(got) != len(want) {
		t.Fatalf("ScopeHostsFromTaskScopes = %v, want %v", got, want)
	}
	for _, h := range got {
		if !want[h] {
			t.Fatalf("unexpected scope host %q in %v", h, got)
		}
	}
}

func TestCleanPassiveLineUTF8Safe(t *testing.T) {
	in := "日本語のリード\r\n" + strings.Repeat("x", 50)
	out := cleanPassiveLine(in, 5)
	if !utf8.ValidString(out) || utf8.RuneCountInString(out) != 5 {
		t.Fatalf("cleanPassiveLine = %q (valid=%v runes=%d), want 5 valid runes", out, utf8.ValidString(out), utf8.RuneCountInString(out))
	}
	if got := cleanPassiveLine("a\nb\rc", 0); got != "a b c" {
		t.Fatalf("cleanPassiveLine newline handling = %q", got)
	}
}

// The feed source must scan only the declared-scope hosts, never the host-global
// rest of the exchange store.
func TestNewTrafficSignalFeedSourceScopedToDeclaredHosts(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	insert := func(id, host string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1000, host, "GET", "/leak", "https://"+host+"/leak", 200, "text/plain", 0, 20, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
			id, "GET /leak HTTP/1.1\nHost: "+host+"\n", nil, "HTTP 200\nContent-Type: text/plain\n", []byte("AKIAIOSFODNN7EXAMPLE")); err != nil {
			t.Fatal(err)
		}
	}
	insert("in-scope", "app.example.test")
	insert("out-scope", "unrelated.invalid")
	src := NewTrafficSignalFeedSource(tr, func(taskID int64) []string {
		if taskID == 7 {
			return []string{"app.example.test"}
		}
		return nil
	})
	got := src(7)
	if len(got) != 1 || got[0].Host != "app.example.test" || got[0].Kind != "secret_leak" {
		t.Fatalf("scoped feed source = %+v, want only the app.example.test secret leak", got)
	}
	if none := src(8); len(none) != 0 {
		t.Fatalf("task without declared scope still received leads: %+v", none)
	}
	// A scan over the scoped host must not report the out-of-scope exchange.
	rep, err := tr.Signals(context.Background(), "unrelated.invalid", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Signals) != 1 {
		t.Fatalf("direct host scan = %+v", rep)
	}
}
