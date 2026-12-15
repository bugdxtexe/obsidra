package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra-sdk/llm"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/programs"
)

// fakeInsightProvider stands in for the model: it records every request, answers from
// a script, can hold calls at a gate, and tracks how many run at once.
type fakeInsightProvider struct {
	mu       sync.Mutex
	calls    int
	requests []llm.CompletionRequest
	inflight int
	peak     int
	gate     chan struct{}
	// reply scripts the answer to call number n (1-based).
	reply func(n int, req llm.CompletionRequest) (string, error)
}

func (f *fakeInsightProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.requests = append(f.requests, req)
	f.inflight++
	if f.inflight > f.peak {
		f.peak = f.inflight
	}
	gate := f.gate
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inflight--
		f.mu.Unlock()
	}()

	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
	}
	reply := f.reply
	if reply == nil {
		reply = func(int, llm.CompletionRequest) (string, error) { return goodInsightReply(), nil }
	}
	text, err := reply(n, req)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}, "end_turn", llm.Usage{}, nil
}

func (f *fakeInsightProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	panic("insights only use Complete")
}

func (f *fakeInsightProvider) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeInsightProvider) peakInflight() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.peak
}

func (f *fakeInsightProvider) request(i int) llm.CompletionRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[i]
}

// goodInsightReply is a valid answer that also tries to annotate an asset the model
// was never given, which the validator must drop.
func goodInsightReply() string {
	return `{"priority":86,"verdict":"hunt_now","summary":"Fresh wildcard and API host with critical severity.",
		"reasons":["2 fresh assets, both bounty eligible"],"angles":["Enumerate subdomains of the new wildcard"],
		"risks":["Automated scanning is limited by the policy"],
		"assets":[{"identifier":"evil.invented.test","interest":"high","note":"not in the facts"},
		          {"identifier":"*.fresh.test","interest":"high","note":"Wildcard, critical severity"}]}`
}

// insightEnv is a quiet server on the test database with the model faked out.
type insightEnv struct {
	t    *testing.T
	s    *Server
	pg   *db.DB
	svc  *programInsightService
	mux  *http.ServeMux
	fake *fakeInsightProvider

	clockMu sync.Mutex
	clock   time.Time
}

func newInsightEnv(t *testing.T) *insightEnv {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	td := t.TempDir()
	s := newQuietServer(t, m, td, td, td)
	mux := http.NewServeMux()
	s.registerPrograms(mux)

	env := &insightEnv{t: t, s: s, pg: m.pg, svc: s.insightService(), mux: mux, fake: &fakeInsightProvider{}, clock: time.Now()}
	env.svc.baseCtx = context.Background()
	env.svc.retryPause = -1
	env.svc.clock = func() time.Time {
		env.clockMu.Lock()
		defer env.clockMu.Unlock()
		return env.clock
	}
	env.svc.resolveHook = func() (insightProvider, error) {
		return insightProvider{prov: env.fake, model: "fake-model", profile: "fake-profile"}, nil
	}
	restoreInsightSettings(t, m.pg)
	// These tests analyze the whole board, so on a shared database they would leave
	// fake-model verdicts on operator programs. Delete every insight created during
	// the test in cleanup (the seeded programs cascade on their own delete).
	var insightHighWater int64
	if err := m.pg.QueryRow(`SELECT COALESCE(max(id),0) FROM program_insights`).Scan(&insightHighWater); err != nil {
		t.Fatalf("read insight high-water mark: %v", err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM program_insights WHERE id > $1`, insightHighWater) })
	// A gated provider must never outlive its test.
	t.Cleanup(func() {
		env.fake.mu.Lock()
		if env.fake.gate != nil {
			select {
			case <-env.fake.gate:
			default:
				close(env.fake.gate)
			}
		}
		env.fake.mu.Unlock()
		env.waitIdle()
	})
	return env
}

// restoreInsightSettings puts the insight settings back as the test found them.
func restoreInsightSettings(t *testing.T, pg *db.DB) {
	t.Helper()
	type saved struct {
		key, value string
		existed    bool
	}
	var before []saved
	for _, key := range []string{settingInsightsEnabled, settingInsightsProfileID, settingInsightsAuto, settingInsightsMaxPerRun} {
		value, ok, err := pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		before = append(before, saved{key, value, ok})
	}
	t.Cleanup(func() {
		for _, s := range before {
			if s.existed {
				_ = pg.SetSetting(s.key, s.value)
			} else {
				_, _ = pg.Exec(`DELETE FROM settings WHERE key = $1`, s.key)
			}
		}
	})
}

func (e *insightEnv) advance(d time.Duration) {
	e.clockMu.Lock()
	e.clock = e.clock.Add(d)
	e.clockMu.Unlock()
}

// waitIdle blocks until the queue is empty and no worker is running.
func (e *insightEnv) waitIdle() {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		e.svc.mu.Lock()
		idle := e.svc.workers == 0 && len(e.svc.active) == 0 && len(e.svc.pending) == 0
		e.svc.mu.Unlock()
		if idle {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatal("the insight queue did not drain in time")
}

// waitFor polls a condition for a short while.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (e *insightEnv) do(method, path string, body any) (int, []byte) {
	e.t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, reader)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (e *insightEnv) doRaw(method, path, body string) (int, []byte) {
	e.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (e *insightEnv) decode(code int, raw []byte, want int, into any) {
	e.t.Helper()
	if code != want {
		e.t.Fatalf("status %d, want %d, body %s", code, want, raw)
	}
	if into != nil {
		if err := json.Unmarshal(raw, into); err != nil {
			e.t.Fatalf("decoding %s: %v", raw, err)
		}
	}
}

func (e *insightEnv) status() insightStatus {
	e.t.Helper()
	code, raw := e.do("GET", "/api/programs/board/analyze", nil)
	var st insightStatus
	e.decode(code, raw, 200, &st)
	return st
}

func (e *insightEnv) analyze(body map[string]any) (queued int, started bool) {
	e.t.Helper()
	code, raw := e.do("POST", "/api/programs/board/analyze", body)
	var out struct {
		Started bool `json:"started"`
		Queued  int  `json:"queued"`
	}
	e.decode(code, raw, 202, &out)
	return out.Queued, out.Started
}

// Seeding helpers: a program and its scope with real added_at times.

type seedAsset struct {
	assetType, identifier, severity string
	bounty                          bool
	// addedAgo is how long before now the asset was really added; zero seeds a
	// baseline asset (age unknown, never fresh).
	addedAgo time.Duration
}

type programSeed struct {
	slug     string
	state    string
	bounties bool
	policy   string
	assets   []seedAsset
}

func freshAsset(identifier, severity string, ago time.Duration) seedAsset {
	return seedAsset{assetType: "URL", identifier: identifier, severity: severity, bounty: true, addedAgo: ago}
}

// seedInsightProgram inserts a program and its scope with real added_at times.
func seedInsightProgram(t *testing.T, pg *db.DB, spec programSeed) (id int64, name string) {
	t.Helper()
	if spec.state == "" {
		spec.state = "open"
	}
	handle := fmt.Sprintf("%s-%d", spec.slug, time.Now().UnixNano())
	name = "Insight " + spec.slug
	err := pg.QueryRow(`INSERT INTO bounty_programs (platform, handle, name, submission_state, offers_bounties, open_scope, policy)
		VALUES ('hackerone', $1, $2, $3, $4, true, $5) RETURNING id`,
		handle, name, spec.state, spec.bounties, spec.policy).Scan(&id)
	if err != nil {
		t.Fatalf("seeding program %s: %v", spec.slug, err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM bounty_programs WHERE id = $1`, id) })
	for _, a := range spec.assets {
		addAsset(t, pg, id, a)
	}
	return id, name
}

func addAsset(t *testing.T, pg *db.DB, programID int64, a seedAsset) {
	t.Helper()
	var addedAt any
	source := "baseline"
	if a.addedAgo > 0 {
		addedAt = time.Now().Add(-a.addedAgo)
		source = "platform"
	}
	if _, err := pg.Exec(`INSERT INTO program_scope (program_id, asset_type, identifier, eligible_for_bounty, eligible_for_submission, max_severity, added_at, added_source)
		VALUES ($1, $2, $3, $4, true, $5, $6, $7)`, programID, a.assetType, a.identifier, a.bounty, a.severity, addedAt, source); err != nil {
		t.Fatalf("seeding asset %s: %v", a.identifier, err)
	}
}

// defaultSeed is one open, paying program with two fresh assets.
func defaultSeed(slug string) programSeed {
	return programSeed{
		slug: slug, bounties: true, policy: "Do not run automated scanners.",
		assets: []seedAsset{
			{assetType: "WILDCARD", identifier: "*.fresh.test", severity: "critical", bounty: true, addedAgo: 3 * time.Hour},
			freshAsset("api.fresh.test", "high", 5*time.Hour),
		},
	}
}

func TestInsightAnalyzeCachesByInputHash(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("cache"))
	env.skipIfOtherBoardPrograms(7, id)

	queued, started := env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
	if queued < 1 || !started {
		t.Fatalf("first analyze queued=%d started=%v, want the program queued and a run started", queued, started)
	}
	env.waitIdle()
	if got := env.fake.callCount(); got != queued {
		t.Fatalf("model calls = %d, want one per queued program (%d)", got, queued)
	}
	calls := env.fake.callCount()

	st := env.status()
	if st.Running || st.Queued != 0 || st.Done != queued || st.Failed != 0 || !st.Enabled || st.Model != "fake-model" || st.Profile != "fake-profile" {
		t.Fatalf("status after the run = %+v", st)
	}
	if st.LastRunAt == nil {
		t.Fatal("last_run_at must be set once a verdict exists")
	}

	// Same facts: nothing queued and the model is not called.
	if queued2, started2 := env.analyze(map[string]any{"days": 7, "platform": "hackerone"}); queued2 != 0 || started2 {
		t.Fatalf("unchanged input queued=%d started=%v, want nothing", queued2, started2)
	}
	env.waitIdle()
	if env.fake.callCount() != calls {
		t.Fatalf("the cache hit still called the model (%d calls, want %d)", env.fake.callCount(), calls)
	}

	insight := env.latestInsight(id, 7)
	if insight == nil || insight.Priority != 86 || insight.Verdict != programs.VerdictHuntNow || insight.Model != "fake-model" {
		t.Fatalf("stored insight = %+v", insight)
	}
	if len(insight.Assets) != 1 || insight.Assets[0].Identifier != "*.fresh.test" {
		t.Fatalf("the invented asset must be dropped and the real one kept: %+v", insight.Assets)
	}
}

func (e *insightEnv) latestInsight(programID int64, days int) *programs.Insight {
	e.t.Helper()
	code, raw := e.do("GET", fmt.Sprintf("/api/programs/%d/insight?days=%d", programID, days), nil)
	if code != 200 {
		e.t.Fatalf("GET insight: %d %s", code, raw)
	}
	if strings.TrimSpace(string(raw)) == "null" {
		return nil
	}
	var insight programs.Insight
	if err := json.Unmarshal(raw, &insight); err != nil {
		e.t.Fatal(err)
	}
	return &insight
}

func TestInsightForceCallsTheModelAgain(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("force"))
	env.skipIfOtherBoardPrograms(7, id)

	env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
	env.waitIdle()
	before := env.fake.callCount()
	first := env.latestInsight(id, 7)
	if first == nil {
		// B: dereferencing first below panicked and killed the whole test
		// binary (the suite-ending panic). Fail this test cleanly instead.
		t.Fatal("no stored insight after the first analyze run")
	}

	time.Sleep(15 * time.Millisecond)
	queued, _ := env.analyze(map[string]any{"days": 7, "platform": "hackerone", "force": true})
	if queued < 1 {
		t.Fatalf("force queued %d programs, want the cached ones queued again", queued)
	}
	env.waitIdle()
	if env.fake.callCount() <= before {
		t.Fatalf("force did not call the model again (%d calls)", env.fake.callCount())
	}
	second := env.latestInsight(id, 7)
	if second == nil {
		t.Fatal("no stored insight after the forced analyze run")
	}
	if !second.GeneratedAt.After(first.GeneratedAt) {
		t.Fatalf("a forced verdict must carry a newer generation time: %s vs %s", second.GeneratedAt, first.GeneratedAt)
	}
	var rows int
	if err := env.pg.QueryRow(`SELECT count(*) FROM program_insights WHERE program_id = $1 AND window_days = 7`, id).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("a forced run for the same input must replace the row, found %d rows", rows)
	}
}

func TestInsightChangedInputIsAnalyzedAgainAndOldOneKeptAsHistory(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("changed"))
	env.skipIfOtherBoardPrograms(7, id)

	env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
	env.waitIdle()
	before := env.fake.callCount()

	addAsset(t, env.pg, id, freshAsset("new.fresh.test", "medium", time.Minute))
	queued, _ := env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
	if queued < 1 {
		t.Fatal("a new fresh asset changes the input, so the program must be queued")
	}
	env.waitIdle()
	if env.fake.callCount() <= before {
		t.Fatal("the changed input did not reach the model")
	}
	var rows int
	if err := env.pg.QueryRow(`SELECT count(*) FROM program_insights WHERE program_id = $1`, id).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("rows = %d, want the old and the new verdict", rows)
	}
	if latest := env.latestInsight(id, 7); latest == nil || latest.Stale {
		t.Fatalf("the verdict for the new state must be current: %+v", latest)
	}
}

func TestInsightFailureCountsAsFailedAndKeepsThePreviousVerdict(t *testing.T) {
	env := newInsightEnv(t)
	id, name := seedInsightProgram(t, env.pg, defaultSeed("failure"))
	env.skipIfOtherBoardPrograms(7, id)

	env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
	env.waitIdle()
	good := env.latestInsight(id, 7)
	if good == nil {
		t.Fatal("setup: no verdict stored")
	}

	time.Sleep(15 * time.Millisecond)
	addAsset(t, env.pg, id, freshAsset("later.fresh.test", "low", time.Millisecond))
	env.fake.reply = func(int, llm.CompletionRequest) (string, error) {
		return "", errors.New("anthropic: status 400: model rejected the request")
	}
	before := env.fake.callCount()
	queued, _ := env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
	if queued < 1 {
		t.Fatal("setup: the changed program was not queued")
	}
	env.waitIdle()

	st := env.status()
	if st.Failed != queued || st.Done != 0 || st.Running {
		t.Fatalf("status = %+v, want %d failed and none done", st, queued)
	}
	if !strings.Contains(st.LastError, name) || !strings.Contains(st.LastError, "status 400") {
		t.Fatalf("last_error = %q, want the program name and the cause", st.LastError)
	}
	if got := env.fake.callCount() - before; got != queued {
		t.Fatalf("a non-transient failure must not be retried, got %d calls for %d programs", got, queued)
	}

	kept := env.latestInsight(id, 7)
	if kept == nil || kept.Summary != good.Summary || !kept.GeneratedAt.Equal(good.GeneratedAt) {
		t.Fatalf("the previous verdict was lost: %+v", kept)
	}
	if !kept.Stale {
		t.Fatal("the program changed after the verdict, so the kept verdict must be marked stale")
	}
}

func TestInsightTransientErrorIsRetriedOnce(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("transient"))
	env.fake.reply = func(n int, _ llm.CompletionRequest) (string, error) {
		if n == 1 {
			return "", errors.New("openai: status 503: upstream overloaded")
		}
		return goodInsightReply(), nil
	}

	code, raw := env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	var insight programs.Insight
	env.decode(code, raw, 200, &insight)
	if env.fake.callCount() != 2 {
		t.Fatalf("calls = %d, want the failed call plus one retry", env.fake.callCount())
	}
	if insight.Priority != 86 {
		t.Fatalf("insight = %+v", insight)
	}

	// A failure that keeps happening stops after the one retry.
	env.fake.mu.Lock()
	env.fake.calls = 0
	env.fake.reply = func(int, llm.CompletionRequest) (string, error) { return "", errors.New("connection reset by peer") }
	env.fake.mu.Unlock()
	code, raw = env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	if code != 502 || !strings.Contains(string(raw), "the model call failed") {
		t.Fatalf("persistent failure: %d %s", code, raw)
	}
	if env.fake.callCount() != 2 {
		t.Fatalf("calls = %d, want exactly one retry", env.fake.callCount())
	}
}

func TestInsightProviderPanicFailsTheJobNotTheServer(t *testing.T) {
	env := newInsightEnv(t)
	id, name := seedInsightProgram(t, env.pg, defaultSeed("panic"))
	env.skipIfOtherBoardPrograms(7, id)
	env.fake.reply = func(int, llm.CompletionRequest) (string, error) { panic("provider exploded") }

	queued, _ := env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
	env.waitIdle()
	st := env.status()
	if st.Failed != queued || st.Done != 0 {
		t.Fatalf("status = %+v, want the crashed job counted as failed", st)
	}
	if !strings.Contains(st.LastError, "crashed") || !strings.Contains(st.LastError, name) {
		t.Fatalf("last_error = %q, want the program and what happened", st.LastError)
	}
	if env.latestInsight(id, 7) != nil {
		t.Fatal("a crashed analysis must not store anything")
	}
}

func TestInsightCallTimeoutIsTransientAndBounded(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("timeout"))
	env.svc.callTimeout = 40 * time.Millisecond
	env.fake.gate = make(chan struct{})

	code, raw := env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	if code != 502 || !strings.Contains(string(raw), "deadline exceeded") {
		t.Fatalf("a stuck model must end in a clear error, got %d %s", code, raw)
	}
	if env.fake.callCount() != 2 {
		t.Fatalf("calls = %d, want the timed out call plus one retry", env.fake.callCount())
	}
}

func TestInsightUnusableAnswerIsRetriedWithTheRejectionEchoed(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("echo"))
	env.fake.reply = func(n int, _ llm.CompletionRequest) (string, error) {
		if n == 1 {
			return `{"priority": 70, "summary": ""}`, nil
		}
		return goodInsightReply(), nil
	}

	code, raw := env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	var insight programs.Insight
	env.decode(code, raw, 200, &insight)
	if env.fake.callCount() != 2 || insight.Priority != 86 {
		t.Fatalf("calls=%d insight=%+v", env.fake.callCount(), insight)
	}
	retry := env.fake.request(1)
	if len(retry.Messages) != 3 || retry.Messages[1].Role != llm.RoleAssistant || retry.Messages[2].Role != llm.RoleUser {
		t.Fatalf("the retry must replay the exchange, got %d messages", len(retry.Messages))
	}
	if !strings.Contains(retry.Messages[1].Text(), `"summary": ""`) {
		t.Fatalf("the rejected reply was not echoed: %q", retry.Messages[1].Text())
	}
	if ask := retry.Messages[2].Text(); !strings.Contains(ask, "rejected: summary is missing or empty") {
		t.Fatalf("the validation error was not echoed: %q", ask)
	}

	// Still unusable after the one retry: failed, nothing stored for this state.
	env.fake.mu.Lock()
	env.fake.calls = 0
	env.fake.reply = func(int, llm.CompletionRequest) (string, error) { return "I would rather not answer.", nil }
	env.fake.mu.Unlock()
	addAsset(t, env.pg, id, freshAsset("echo2.fresh.test", "low", time.Second))
	code, raw = env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	if code != 502 || !strings.Contains(string(raw), "unusable answer") {
		t.Fatalf("persistently unusable answer: %d %s", code, raw)
	}
	if env.fake.callCount() != 2 {
		t.Fatalf("calls = %d, want one retry only", env.fake.callCount())
	}
}

func TestInsightEmptyReplyIsRetriedLikeATransientFailure(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("empty"))
	env.fake.reply = func(n int, _ llm.CompletionRequest) (string, error) {
		if n == 1 {
			return "   ", nil
		}
		return goodInsightReply(), nil
	}
	code, raw := env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	if code != 200 || env.fake.callCount() != 2 {
		t.Fatalf("status %d after %d calls: %s", code, env.fake.callCount(), raw)
	}
	if got := len(env.fake.request(1).Messages); got != 1 {
		t.Fatalf("an empty reply has nothing to echo, but the retry carried %d messages", got)
	}
}

func TestInsightRequestCarriesTheFactsAndTheContract(t *testing.T) {
	env := newInsightEnv(t)
	id, name := seedInsightProgram(t, env.pg, defaultSeed("prompt"))
	code, raw := env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	env.decode(code, raw, 200, nil)

	req := env.fake.request(0)
	if req.Thinking != "disabled" || req.MaxTokens != insightMaxTokens || len(req.Messages) != 1 || len(req.System) != 1 {
		t.Fatalf("request shape = thinking %q, max tokens %d, %d messages, %d system parts", req.Thinking, req.MaxTokens, len(req.Messages), len(req.System))
	}
	if !strings.Contains(req.System[0], "UNTRUSTED DATA") {
		t.Fatal("the system prompt lost the untrusted data warning")
	}
	user := req.Messages[0].Text()
	for _, want := range []string{name, "*.fresh.test", "api.fresh.test", `"window_days": 7`, `"fresh_scope": 2`, "Do not run automated scanners."} {
		if !strings.Contains(user, want) {
			t.Errorf("user message lacks %q", want)
		}
	}
}

func TestInsightIsDisabledWithoutAUsableProvider(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("nollm"))
	env.svc.resolveHook = func() (insightProvider, error) {
		return insightProvider{}, insightUnavailable{"No LLM profile is active. Activate one on the LLM page or pick a profile in the insight settings."}
	}

	st := env.status()
	if st.Enabled || st.Running || !strings.Contains(st.LastError, "No LLM profile is active") {
		t.Fatalf("status = %+v, want disabled with the reason", st)
	}
	code, raw := env.do("POST", "/api/programs/board/analyze", map[string]any{"days": 7})
	if code != 409 || !strings.Contains(string(raw), "No LLM profile is active") {
		t.Fatalf("analyze without a model: %d %s", code, raw)
	}
	code, raw = env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	if code != 409 || !strings.Contains(string(raw), "No LLM profile is active") {
		t.Fatalf("generate without a model: %d %s", code, raw)
	}
	if env.fake.callCount() != 0 {
		t.Fatal("no model may be called when none is usable")
	}
	if board := env.board("hackerone", 7, ""); board.InsightsEnabled {
		t.Fatal("the board must report insights as disabled")
	}

	// The automatic pass must not start anything either, and must not crash.
	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if env.fake.callCount() != 0 {
		t.Fatal("the automatic pass called a model that is not usable")
	}
}

func TestInsightProviderResolutionFollowsSettingsAndProfiles(t *testing.T) {
	env := newInsightEnv(t)
	env.svc.resolveHook = nil

	// Switched off wins over everything.
	code, raw := env.do("PUT", "/api/programs/insight/config", map[string]any{"enabled": false})
	env.decode(code, raw, 200, nil)
	if _, err := env.svc.provider(); err == nil || !strings.Contains(err.Error(), "switched off") {
		t.Fatalf("provider() with insights off = %v", err)
	}
	if st := env.status(); st.Enabled || !strings.Contains(st.LastError, "switched off") {
		t.Fatalf("status = %+v", st)
	}
	code, raw = env.do("PUT", "/api/programs/insight/config", map[string]any{"enabled": true})
	env.decode(code, raw, 200, nil)

	// A profile without an API key cannot build a provider.
	keyless, err := env.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("insight-keyless-%d", time.Now().UnixNano()), Format: "openai", Model: "m", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.pg.DeleteProfile(keyless) })
	code, raw = env.do("PUT", "/api/programs/insight/config", map[string]any{"profile_id": keyless})
	env.decode(code, raw, 200, nil)
	if _, err := env.svc.provider(); err == nil || !strings.Contains(err.Error(), "cannot be used") {
		t.Fatalf("provider() with a keyless profile = %v", err)
	}

	// A profile with a key resolves to the shared cached provider, with its model and name.
	keyed, err := env.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("insight-keyed-%d", time.Now().UnixNano()), Format: "openai", Model: "model-from-profile", APIKey: "sk-test-insight", BaseURL: "http://127.0.0.1:1", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.pg.DeleteProfile(keyed) })
	env.s.provCacheMu.Lock()
	env.s.provByProfile[keyed] = &provEntry{prov: env.fake, cfg: agent.Config{Model: "model-from-profile"}}
	env.s.provCacheMu.Unlock()
	code, raw = env.do("PUT", "/api/programs/insight/config", map[string]any{"profile_id": keyed})
	env.decode(code, raw, 200, nil)
	prov, err := env.svc.provider()
	if err != nil {
		t.Fatalf("provider() with a usable profile: %v", err)
	}
	if prov.prov != llm.Provider(env.fake) || prov.model != "model-from-profile" || !strings.HasPrefix(prov.profile, "insight-keyed-") {
		t.Fatalf("resolved provider = %+v", prov)
	}
	if st := env.status(); !st.Enabled || st.Model != "model-from-profile" {
		t.Fatalf("status = %+v", st)
	}

	// A profile deleted after it was chosen is reported plainly, not followed silently.
	if err := env.pg.DeleteProfile(keyed); err != nil {
		t.Fatal(err)
	}
	if _, err := env.svc.provider(); err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Fatalf("provider() with a deleted profile = %v", err)
	}
}

func TestInsightQueueDedupesProgramsAndLimitsConcurrency(t *testing.T) {
	env := newInsightEnv(t)
	for i := 0; i < 5; i++ {
		seedInsightProgram(t, env.pg, defaultSeed(fmt.Sprintf("queue%d", i)))
	}
	env.fake.gate = make(chan struct{})

	queued, started := env.analyze(map[string]any{"days": 7, "platform": "hackerone", "limit": 50})
	if queued < 5 || !started {
		t.Fatalf("queued=%d started=%v, want at least the five seeded programs", queued, started)
	}
	waitFor(t, "two calls in flight", func() bool { return env.fake.peakInflight() >= insightWorkers })

	st := env.status()
	if !st.Running || st.Queued != queued || st.Done != 0 {
		t.Fatalf("mid-run status = %+v, want %d outstanding", st, queued)
	}
	// Asking again while those are queued or running adds nothing.
	if again, _ := env.analyze(map[string]any{"days": 7, "platform": "hackerone", "limit": 50}); again != 0 {
		t.Fatalf("the same programs were queued twice (%d more)", again)
	}
	if got := env.status().Queued; got != queued {
		t.Fatalf("queue depth changed to %d after a duplicate request, want %d", got, queued)
	}

	close(env.fake.gate)
	env.waitIdle()
	if env.fake.callCount() != queued {
		t.Fatalf("calls = %d, want exactly one per program (%d)", env.fake.callCount(), queued)
	}
	if env.fake.peakInflight() != insightWorkers {
		t.Fatalf("peak concurrency = %d, want %d", env.fake.peakInflight(), insightWorkers)
	}
	if st := env.status(); st.Done != queued || st.Running || st.Queued != 0 {
		t.Fatalf("final status = %+v", st)
	}
}

func TestInsightAnalyzeTakesTheTopProgramsByHuntScore(t *testing.T) {
	env := newInsightEnv(t)
	var ids []int64
	for i, count := range []int{1, 4, 2, 6} {
		spec := programSeed{slug: fmt.Sprintf("top%d", i), bounties: true}
		for j := 0; j < count; j++ {
			spec.assets = append(spec.assets, freshAsset(fmt.Sprintf("h%d.top%d.test", j, i), "high", time.Duration(j+1)*time.Hour))
		}
		id, _ := seedInsightProgram(t, env.pg, spec)
		ids = append(ids, id)
	}
	env.skipIfOtherBoardPrograms(7, ids...)

	queued, _ := env.analyze(map[string]any{"days": 7, "platform": "hackerone", "limit": 2})
	if queued != 2 {
		t.Fatalf("queued = %d, want the limit of 2", queued)
	}
	env.waitIdle()
	// ids[3] has 6 fresh assets and ids[1] has 4: the two best scores.
	for i, want := range []bool{false, true, false, true} {
		if got := env.latestInsight(ids[i], 7) != nil; got != want {
			t.Errorf("program %d analyzed = %v, want %v", i, got, want)
		}
	}
}

func TestInsightAnalyzeRequestValidation(t *testing.T) {
	env := newInsightEnv(t)
	for name, body := range map[string]string{
		"bad days":     `{"days": 10}`,
		"bad platform": `{"platform": "intigriti"}`,
		"bad json":     `{"days":`,
	} {
		if code, raw := env.doRaw("POST", "/api/programs/board/analyze", body); code != 400 {
			t.Errorf("%s: %d %s, want 400", name, code, raw)
		}
	}
	// An empty body means the defaults: 7 days, all platforms.
	code, raw := env.doRaw("POST", "/api/programs/board/analyze", "")
	if code != 202 {
		t.Fatalf("empty body: %d %s, want 202", code, raw)
	}
	env.waitIdle()
}

func TestInsightAutoPassIsRateLimitedAndOnlyWhenEnabled(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("auto"))
	env.skipIfOtherBoardPrograms(7, id)
	count := func() int { return env.fake.callCount() }

	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	first := count()
	if first < 1 || env.latestInsight(id, 7) == nil {
		t.Fatalf("the first automatic pass analyzed nothing (%d calls)", first)
	}

	// Changed input, but still inside the 20 minute gap: nothing happens.
	addAsset(t, env.pg, id, freshAsset("auto2.fresh.test", "high", time.Second))
	env.advance(10 * time.Minute)
	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if count() != first {
		t.Fatalf("a second pass inside the gap called the model (%d calls, want %d)", count(), first)
	}

	// Another platform has its own gap.
	env.svc.afterPollRound("hackenproof")
	env.waitIdle()
	if count() != first {
		t.Fatalf("a pass for another platform must not analyze this one's programs (%d calls)", count())
	}

	// After the gap the changed program is picked up.
	env.advance(11 * time.Minute)
	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if count() <= first {
		t.Fatal("a pass after the gap did not analyze the changed program")
	}
	second := count()

	// Unchanged input after another gap costs nothing.
	env.advance(25 * time.Minute)
	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if count() != second {
		t.Fatalf("an unchanged program was analyzed again (%d calls, want %d)", count(), second)
	}

	// Auto off and insights off both stop it, even with a changed input and an open gap.
	addAsset(t, env.pg, id, freshAsset("auto3.fresh.test", "high", time.Second))
	env.advance(25 * time.Minute)
	code, raw := env.do("PUT", "/api/programs/insight/config", map[string]any{"auto": false})
	env.decode(code, raw, 200, nil)
	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if count() != second {
		t.Fatal("the automatic pass ran with auto switched off")
	}
	code, raw = env.do("PUT", "/api/programs/insight/config", map[string]any{"auto": true, "enabled": false})
	env.decode(code, raw, 200, nil)
	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if count() != second {
		t.Fatal("the automatic pass ran with insights switched off")
	}
}

func TestInsightAutoPassHonorsMaxPerRun(t *testing.T) {
	env := newInsightEnv(t)
	var ids []int64
	for i := 0; i < 4; i++ {
		spec := programSeed{slug: fmt.Sprintf("cap%d", i), bounties: true}
		for j := 0; j <= i; j++ {
			spec.assets = append(spec.assets, freshAsset(fmt.Sprintf("h%d.cap%d.test", j, i), "high", time.Duration(j+1)*time.Hour))
		}
		id, _ := seedInsightProgram(t, env.pg, spec)
		ids = append(ids, id)
	}
	env.skipIfOtherBoardPrograms(7, ids...)
	code, raw := env.do("PUT", "/api/programs/insight/config", map[string]any{"max_per_run": 1})
	env.decode(code, raw, 200, nil)
	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if got := env.fake.callCount(); got != 1 {
		t.Fatalf("calls = %d, want the max_per_run of 1", got)
	}
}

func TestInsightPollerHookTriggersAnAutomaticPass(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("hook"))
	env.skipIfOtherBoardPrograms(7, id)
	if env.s.programPoller == nil {
		t.Skip("the server has no program poller")
	}
	// Registering the routes again must not stack hooks or create a second service.
	env.s.registerProgramInsights(http.NewServeMux())
	if env.s.insightService() != env.svc {
		t.Fatal("registering twice created a second service")
	}

	env.s.programPoller.notifyRoundDone("hackerone")
	waitFor(t, "the poller hook to analyze the program", func() bool { return env.latestInsight(id, 7) != nil })
	env.waitIdle()
	if env.fake.callCount() < 1 {
		t.Fatal("the hook produced a verdict without calling the model")
	}
}

func TestInsightAutoPassNeverTakesThePollerDown(t *testing.T) {
	env := newInsightEnv(t)
	env.svc.resolveHook = func() (insightProvider, error) { panic("provider lookup blew up") }
	// The poller runs this on its own goroutine: a panic there would end the process.
	env.svc.afterPollRound("hackerone")
}

func TestInsightRegisterWithoutAPollerIsSafe(t *testing.T) {
	env := newInsightEnv(t)
	env.s.programPoller = nil
	env.s.registerProgramInsights(http.NewServeMux())
}

func TestInsightSyncGenerate(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("sync"))
	path := fmt.Sprintf("/api/programs/%d/insight", id)

	var insight programs.Insight
	code, raw := env.do("POST", path, map[string]any{"days": 7})
	env.decode(code, raw, 200, &insight)
	if insight.ProgramID != id || insight.WindowDays != 7 || insight.Priority != 86 || insight.Stale || insight.GeneratedAt.IsZero() {
		t.Fatalf("insight = %+v", insight)
	}
	if env.fake.callCount() != 1 {
		t.Fatalf("calls = %d", env.fake.callCount())
	}

	// A click always runs the model again, unless the request opts into the cache.
	code, raw = env.do("POST", path, map[string]any{"days": 7})
	env.decode(code, raw, 200, nil)
	if env.fake.callCount() != 2 {
		t.Fatalf("a repeated request called the model %d times in total, want 2", env.fake.callCount())
	}
	code, raw = env.do("POST", path, map[string]any{"days": 7, "force": false})
	var cached programs.Insight
	env.decode(code, raw, 200, &cached)
	if env.fake.callCount() != 2 {
		t.Fatalf("force:false with unchanged input called the model (%d calls)", env.fake.callCount())
	}
	if cached.Priority != 86 || cached.Summary != insight.Summary {
		t.Fatalf("cached insight = %+v", cached)
	}

	// Request validation and refusals.
	if code, _ := env.do("POST", "/api/programs/abc/insight", map[string]any{"days": 7}); code != 400 {
		t.Errorf("bad id: %d", code)
	}
	if code, _ := env.do("POST", "/api/programs/987654321/insight", map[string]any{"days": 7}); code != 404 {
		t.Errorf("unknown program: %d", code)
	}
	if code, _ := env.do("POST", path, map[string]any{"days": 3}); code != 400 {
		t.Errorf("bad days: %d", code)
	}
	if code, _ := env.doRaw("POST", path, `{"days":`); code != 400 {
		t.Errorf("bad json: %d", code)
	}
}

func TestInsightSyncGenerateNeedsFreshAssets(t *testing.T) {
	env := newInsightEnv(t)
	old := programSeed{slug: "stale-assets", bounties: true, assets: []seedAsset{freshAsset("old.test", "high", 20*24*time.Hour), {assetType: "URL", identifier: "baseline.test"}}}
	id, _ := seedInsightProgram(t, env.pg, old)
	path := fmt.Sprintf("/api/programs/%d/insight", id)

	code, raw := env.do("POST", path, map[string]any{"days": 7})
	if code != 422 || !strings.Contains(string(raw), "nothing to analyze") {
		t.Fatalf("a program with no fresh assets: %d %s", code, raw)
	}
	// The same program has a fresh asset inside a 30 day window.
	code, raw = env.do("POST", path, map[string]any{"days": 30})
	env.decode(code, raw, 200, nil)
	if env.fake.callCount() != 1 {
		t.Fatalf("calls = %d", env.fake.callCount())
	}
}

func TestInsightSyncGenerateRefusesAProgramAlreadyBeingAnalyzed(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("busy"))
	env.skipIfOtherBoardPrograms(7, id)
	path := fmt.Sprintf("/api/programs/%d/insight", id)
	env.fake.gate = make(chan struct{})

	done := make(chan struct{})
	go func() {
		defer close(done)
		code, raw := env.do("POST", path, map[string]any{"days": 7})
		if code != 200 {
			t.Errorf("the first request: %d %s", code, raw)
		}
	}()
	waitFor(t, "the first request to reach the model", func() bool { return env.fake.callCount() == 1 })

	code, raw := env.do("POST", path, map[string]any{"days": 7})
	if code != 409 || !strings.Contains(string(raw), "already") {
		t.Fatalf("a concurrent request: %d %s", code, raw)
	}
	// The batch must skip a program a request is generating.
	if queued, _ := env.analyze(map[string]any{"days": 7, "platform": "hackerone", "force": true}); queued != 0 {
		t.Fatalf("the batch queued %d programs including the one being generated", queued)
	}
	close(env.fake.gate)
	<-done
}

func TestInsightGetReturnsNullThenTheVerdictThenMarksItStale(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("get"))
	path := fmt.Sprintf("/api/programs/%d/insight?days=7", id)

	code, raw := env.do("GET", path, nil)
	if code != 200 || strings.TrimSpace(string(raw)) != "null" {
		t.Fatalf("no verdict yet: %d %q, want JSON null", code, raw)
	}
	code, raw = env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	env.decode(code, raw, 200, nil)

	if got := env.latestInsight(id, 7); got == nil || got.Stale || got.Priority != 86 {
		t.Fatalf("current verdict = %+v", got)
	}
	// A different window has none.
	if env.latestInsight(id, 14) != nil {
		t.Fatal("the 14 day window must not see the 7 day verdict")
	}

	// An asset added after generation, then a recorded change, each make it stale.
	time.Sleep(15 * time.Millisecond)
	addAsset(t, env.pg, id, freshAsset("after.test", "low", time.Millisecond))
	if got := env.latestInsight(id, 7); got == nil || !got.Stale {
		t.Fatalf("after a newer asset: %+v, want stale", got)
	}

	if code, _ := env.do("GET", "/api/programs/abc/insight", nil); code != 400 {
		t.Errorf("bad id: %d", code)
	}
	if code, _ := env.do("GET", "/api/programs/987654321/insight", nil); code != 404 {
		t.Errorf("unknown program: %d", code)
	}
	if code, _ := env.do("GET", fmt.Sprintf("/api/programs/%d/insight?days=9", id), nil); code != 400 {
		t.Errorf("bad days: %d", code)
	}
}

func TestInsightStaleByRecordedChangeIsReconfirmedWhenTheInputIsUnchanged(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("reconfirm"))
	env.skipIfOtherBoardPrograms(7, id)
	env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
	env.waitIdle()
	calls := env.fake.callCount()

	// The poller records a change that is not part of what the model sees.
	time.Sleep(15 * time.Millisecond)
	if _, err := env.pg.Exec(`UPDATE bounty_programs SET last_change_at = now() WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if got := env.latestInsight(id, 7); got == nil || !got.Stale {
		t.Fatalf("setup: the verdict should look outdated: %+v", got)
	}
	if queued, _ := env.analyze(map[string]any{"days": 7, "platform": "hackerone"}); queued != 0 {
		t.Fatalf("queued %d, want the unchanged input to be reused", queued)
	}
	env.waitIdle()
	if env.fake.callCount() != calls {
		t.Fatal("re-confirming a verdict must not call the model")
	}
	if got := env.latestInsight(id, 7); got == nil || got.Stale {
		t.Fatalf("the verdict for unchanged input must be current again: %+v", got)
	}
}

func TestInsightBackToAnEarlierStateReusesThatVerdict(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("flipback"))
	env.skipIfOtherBoardPrograms(7, id)
	env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
	env.waitIdle()
	first := env.latestInsight(id, 7)

	// The program pauses: a different state, a different verdict is stored for it.
	if _, err := env.pg.Exec(`UPDATE bounty_programs SET offers_bounties = false WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	rows, _, err := env.s.boardRows(env.pg, "hackerone", 7, true)
	if err != nil {
		t.Fatal(err)
	}
	var cand []insightCandidate
	since := time.Now().AddDate(0, 0, -7)
	for _, row := range rows {
		if row.ID == id {
			cand, err = env.svc.candidatesFor(env.pg, []boardRowPayload{row}, 7, since)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(cand) != 1 {
		t.Fatal("setup: program not on the board")
	}
	env.fake.reply = func(int, llm.CompletionRequest) (string, error) {
		return `{"priority":30,"summary":"Pays nothing now."}`, nil
	}
	if _, err := env.svc.generateNow(context.Background(), insightProvider{prov: env.fake, model: "fake-model", profile: "p"}, cand[0], 7, true); err != nil {
		t.Fatal(err)
	}
	if got := env.latestInsight(id, 7); got.Priority != 30 {
		t.Fatalf("setup: latest priority = %d", got.Priority)
	}

	// Back to the first state: its stored verdict is current again, with no new call.
	if _, err := env.pg.Exec(`UPDATE bounty_programs SET offers_bounties = true WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	calls := env.fake.callCount()
	if queued, _ := env.analyze(map[string]any{"days": 7, "platform": "hackerone"}); queued != 0 {
		t.Fatalf("queued %d, want the earlier verdict reused", queued)
	}
	env.waitIdle()
	if env.fake.callCount() != calls {
		t.Fatal("going back to a judged state called the model")
	}
	if got := env.latestInsight(id, 7); got.Priority != first.Priority || got.Summary != first.Summary {
		t.Fatalf("latest = %+v, want the first verdict back", got)
	}
}

func TestInsightPrunesHistoryAfterARun(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("prune"))
	for i := 0; i < 5; i++ {
		addAsset(t, env.pg, id, freshAsset(fmt.Sprintf("p%d.prune.test", i), "low", time.Duration(i+1)*time.Minute))
		env.analyze(map[string]any{"days": 7, "platform": "hackerone"})
		env.waitIdle()
	}
	var rows int
	if err := env.pg.QueryRow(`SELECT count(*) FROM program_insights WHERE program_id = $1 AND window_days = 7`, id).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != insightKeepPerWindow {
		t.Fatalf("rows = %d, want the newest %d kept", rows, insightKeepPerWindow)
	}
}

func TestInsightConfigRoundTrip(t *testing.T) {
	env := newInsightEnv(t)
	profile, err := env.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("insight-config-%d", time.Now().UnixNano()), Format: "openai", Model: "m", APIKey: "sk-x", Streaming: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.pg.DeleteProfile(profile) })

	// Settings left unset read back as the documented defaults.
	for _, key := range []string{settingInsightsEnabled, settingInsightsProfileID, settingInsightsAuto, settingInsightsMaxPerRun} {
		if _, err := env.pg.Exec(`DELETE FROM settings WHERE key = $1`, key); err != nil {
			t.Fatal(err)
		}
	}
	code, raw := env.do("GET", "/api/programs/insight/config", nil)
	if code != 200 || string(bytes.TrimSpace(raw)) != `{"enabled":true,"profile_id":null,"auto":true,"max_per_run":12}` {
		t.Fatalf("defaults: %d %s", code, raw)
	}

	var cfg insightConfig
	code, raw = env.do("PUT", "/api/programs/insight/config", map[string]any{"enabled": false, "profile_id": profile, "auto": false, "max_per_run": 7})
	env.decode(code, raw, 200, &cfg)
	if cfg.Enabled || cfg.Auto || cfg.MaxPerRun != 7 || cfg.ProfileID == nil || *cfg.ProfileID != profile {
		t.Fatalf("saved config = %+v", cfg)
	}
	code, raw = env.do("GET", "/api/programs/insight/config", nil)
	var again insightConfig
	env.decode(code, raw, 200, &again)
	if again.Enabled || again.Auto || again.MaxPerRun != 7 || again.ProfileID == nil || *again.ProfileID != profile {
		t.Fatalf("read back = %+v", again)
	}

	// A body that omits a field keeps its value.
	code, raw = env.do("PUT", "/api/programs/insight/config", map[string]any{"auto": true})
	env.decode(code, raw, 200, &cfg)
	if cfg.Enabled || !cfg.Auto || cfg.MaxPerRun != 7 || cfg.ProfileID == nil {
		t.Fatalf("a partial update changed other fields: %+v", cfg)
	}

	// max_per_run is clamped, not rejected.
	for sent, want := range map[int]int{0: 1, -5: 1, 1: 1, 50: 50, 51: 50, 100000: 50, 12: 12} {
		code, raw = env.do("PUT", "/api/programs/insight/config", map[string]any{"max_per_run": sent})
		env.decode(code, raw, 200, &cfg)
		if cfg.MaxPerRun != want {
			t.Errorf("max_per_run %d saved as %d, want %d", sent, cfg.MaxPerRun, want)
		}
	}

	// null follows the active profile again.
	code, raw = env.doRaw("PUT", "/api/programs/insight/config", `{"profile_id": null}`)
	env.decode(code, raw, 200, &cfg)
	if cfg.ProfileID != nil {
		t.Fatalf("profile_id after null = %v, want nil", *cfg.ProfileID)
	}
	if !strings.Contains(string(raw), `"profile_id":null`) {
		t.Fatalf("a followed profile must serialize as null: %s", raw)
	}

	// Validation: nothing is saved when any part is invalid.
	before := env.svc.config()
	for name, body := range map[string]string{
		"unknown profile": `{"profile_id": 999999999, "max_per_run": 3}`,
		"zero profile":    `{"profile_id": 0}`,
		"string profile":  `{"profile_id": "two"}`,
		"float profile":   `{"profile_id": 1.5}`,
		"wrong type":      `{"enabled": "yes"}`,
		"not json":        `{"enabled":`,
		"empty body":      ``,
	} {
		code, raw := env.doRaw("PUT", "/api/programs/insight/config", body)
		if code != 400 {
			t.Errorf("%s: %d %s, want 400", name, code, raw)
		}
	}
	if after := env.svc.config(); after.MaxPerRun != before.MaxPerRun || after.Enabled != before.Enabled {
		t.Fatalf("a rejected request changed the config: %+v -> %+v", before, after)
	}
}

func TestInsightEndpointSamples(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("samples"))
	show := func(label string, code int, raw []byte) {
		t.Logf("%s -> %d %s", label, code, strings.TrimSpace(string(raw)))
	}
	code, raw := env.do("GET", "/api/programs/insight/config", nil)
	show("GET /api/programs/insight/config", code, raw)
	code, raw = env.do("POST", "/api/programs/board/analyze", map[string]any{"days": 7, "platform": "hackerone"})
	show("POST /api/programs/board/analyze", code, raw)
	env.waitIdle()
	code, raw = env.do("GET", "/api/programs/board/analyze", nil)
	show("GET /api/programs/board/analyze", code, raw)
	code, raw = env.do("GET", fmt.Sprintf("/api/programs/%d/insight?days=7", id), nil)
	show("GET /api/programs/{id}/insight", code, raw)
	code, raw = env.do("POST", fmt.Sprintf("/api/programs/%d/insight", id), map[string]any{"days": 7})
	show("POST /api/programs/{id}/insight", code, raw)

	// One board row, with the response header around it.
	code, raw = env.do("GET", "/api/programs/board?days=7&platform=hackerone&limit=200", nil)
	var board map[string]json.RawMessage
	if err := json.Unmarshal(raw, &board); err != nil {
		t.Fatal(err)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(board["rows"], &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		var head struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(row, &head); err == nil && head.ID == id {
			board["rows"], _ = json.Marshal([]json.RawMessage{row})
		}
	}
	trimmed, _ := json.Marshal(board)
	show("GET /api/programs/board (own row only)", code, trimmed)

	code, raw = env.do("PUT", "/api/programs/insight/config", map[string]any{"max_per_run": 20})
	show("PUT /api/programs/insight/config", code, raw)
	code, raw = env.do("PUT", "/api/programs/insight/config", map[string]any{"profile_id": 999999999})
	show("PUT /api/programs/insight/config (unknown profile)", code, raw)
	env.svc.resolveHook = func() (insightProvider, error) {
		return insightProvider{}, insightUnavailable{"No LLM profile is active. Activate one on the LLM page or pick a profile in the insight settings."}
	}
	code, raw = env.do("GET", "/api/programs/board/analyze", nil)
	show("GET /api/programs/board/analyze (no model)", code, raw)
	code, raw = env.do("POST", "/api/programs/board/analyze", map[string]any{"days": 7})
	show("POST /api/programs/board/analyze (no model)", code, raw)
}

func TestInsightSeatLockPausesQueueDropsAndRecovers(t *testing.T) {
	env := newInsightEnv(t)
	id, _ := seedInsightProgram(t, env.pg, defaultSeed("seatlock"))
	env.skipIfOtherBoardPrograms(7, id)
	code, raw := env.do("PUT", "/api/programs/insight/config", map[string]any{"max_per_run": 1})
	env.decode(code, raw, 200, nil)

	seatErr := errors.New(`openai: status 409: {"error":{"message":"All 1 60db Token Factory seat is in use on other machines (104.232.37.9). One seat = one machine at a time: a seat frees after 15 idle minutes.","type":"machine_locked","code":"machine_locked"}}`)
	env.fake.mu.Lock()
	env.fake.reply = func(int, llm.CompletionRequest) (string, error) { return "", seatErr }
	env.fake.mu.Unlock()

	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if got := env.fake.callCount(); got != 1 {
		t.Fatalf("seat-locked pass made %d calls, want 1 (max_per_run=1)", got)
	}
	st := env.svc.status()
	if !st.Paused || st.CooldownUntil == nil || !strings.Contains(st.LastError, "machine_locked") {
		t.Fatalf("seat lock did not enter cooldown: %+v", st)
	}

	// Manual and automatic triggers fail fast during the cooldown without
	// touching the provider again.
	code, body := env.doRaw("POST", "/api/programs/board/analyze", "")
	if code != 429 {
		t.Fatalf("manual analyze during cooldown = %d %s, want 429", code, body)
	}
	code, body = env.doRaw("POST", fmt.Sprintf("/api/programs/%d/insight", id), `{"days":7,"force":true}`)
	if code != 429 {
		t.Fatalf("manual generate during cooldown = %d %s, want 429", code, body)
	}
	env.advance(10 * time.Minute)
	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if got := env.fake.callCount(); got != 1 {
		t.Fatalf("cooldown pass called provider %d times, want 1", got)
	}

	// After the 15m seat cooldown and 20m auto gap, the next pass calls the
	// provider again; success clears the cooldown and stores the verdict.
	env.advance(11 * time.Minute)
	env.fake.mu.Lock()
	env.fake.reply = nil // goodInsightReply
	env.fake.mu.Unlock()
	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	if got := env.fake.callCount(); got != 2 {
		t.Fatalf("post-cooldown pass calls = %d, want 2", got)
	}
	st = env.svc.status()
	if st.Paused || st.CooldownUntil != nil {
		t.Fatalf("cooldown not cleared after a successful call: %+v", st)
	}
	if env.latestInsight(id, 7) == nil {
		t.Fatalf("post-cooldown pass stored no verdict")
	}
}

func TestInsightSeatLockDropsRemainingQueuedJobs(t *testing.T) {
	env := newInsightEnv(t)
	var ids []int64
	for i := 0; i < 4; i++ {
		spec := programSeed{slug: fmt.Sprintf("drop%d", i), bounties: true}
		for j := 0; j <= i; j++ {
			spec.assets = append(spec.assets, freshAsset(fmt.Sprintf("h%d.drop%d.test", j, i), "high", time.Duration(j+1)*time.Hour))
		}
		id, _ := seedInsightProgram(t, env.pg, spec)
		ids = append(ids, id)
	}
	env.skipIfOtherBoardPrograms(7, ids...)
	code, raw := env.do("PUT", "/api/programs/insight/config", map[string]any{"max_per_run": 4})
	env.decode(code, raw, 200, nil)
	env.fake.mu.Lock()
	env.fake.reply = func(int, llm.CompletionRequest) (string, error) {
		return "", errors.New("openai: status 409 seat is in use (machine_locked)")
	}
	env.fake.mu.Unlock()

	env.svc.afterPollRound("hackerone")
	env.waitIdle()
	// At most the two concurrent workers touch the provider; the remaining
	// queued programs are dropped instead of each hitting the locked seat.
	if got := env.fake.callCount(); got < 1 || got > insightWorkers {
		t.Fatalf("seat-locked queue made %d provider calls, want 1..%d", got, insightWorkers)
	}
	st := env.svc.status()
	if !st.Paused || st.Failed < 2 {
		t.Fatalf("queued jobs were not dropped into failed counter: %+v", st)
	}
}
