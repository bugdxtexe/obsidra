package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
	"obsidra/db"
	"obsidra/llmrec"
	"obsidra/programs"
)

// Hunt board LLM insights. A verdict is generated per program and window from the
// facts the console already holds, stored next to the hash of exactly what the model
// saw, and reused until those facts change. Nothing here ranks programs on its own:
// the deterministic HuntScore stays the baseline, the verdict only re-orders the board
// and explains the order. Without a usable LLM profile the board simply has no verdicts.

// Settings keys. Every one has a default, so an untouched instance behaves as
// "on, automatic, twelve programs per run, whichever profile is active".
const (
	settingInsightsEnabled   = "programs.insights.enabled"
	settingInsightsProfileID = "programs.insights.profile_id"
	settingInsightsAuto      = "programs.insights.auto"
	settingInsightsMaxPerRun = "programs.insights.max_per_run"
)

const (
	insightDefaultMaxPerRun = 12
	insightMinPerRun        = 1
	insightMaxPerRun        = 50
	// insightWorkers is how many model calls run at once.
	insightWorkers = 2
	// insightCallTimeout bounds one model call; insightSyncTimeout bounds a whole
	// synchronous generation, retries included.
	insightCallTimeout = 120 * time.Second
	insightSyncTimeout = 150 * time.Second
	// insightRetryPause is the wait before the one retry of a transient failure.
	insightRetryPause = 2 * time.Second
	// insightAutoMinGap is the least time between two automatic passes per platform.
	insightAutoMinGap = 20 * time.Minute
	// insightSeatCooldown pauses the whole hunt-board insight lane after a
	// provider seat lock (HTTP 409 machine_locked / "seat is in use"): the
	// upstream seat is held by another machine for roughly 15 idle minutes, so
	// queuing more programs only burns attempts. Quota exhaustion uses a
	// shorter pause.
	insightSeatCooldown  = 15 * time.Minute
	insightQuotaCooldown = 5 * time.Minute
	// insightAutoWindow is the only window analyzed automatically; the others on demand.
	insightAutoWindow = 7
	// insightKeepPerWindow is how many verdicts per program and window are kept.
	insightKeepPerWindow = 3
	// insightMaxTokens leaves room for five items in each list plus the summary.
	insightMaxTokens = 2048
	// insightWorkerLane labels these calls in the LLM usage ledger.
	insightWorkerLane = "hunt-board"
)

// insightConfig is the settings shape served by GET and saved by PUT
// /api/programs/insight/config. A null profile_id follows the active profile.
type insightConfig struct {
	Enabled   bool   `json:"enabled"`
	ProfileID *int64 `json:"profile_id"`
	Auto      bool   `json:"auto"`
	MaxPerRun int    `json:"max_per_run"`
}

// insightStatus is the body of GET /api/programs/board/analyze. Enabled means the
// feature is switched on and a provider can be built; when it is false, last_error
// says why. The counters belong to the current or most recent run.
type insightStatus struct {
	Enabled       bool       `json:"enabled"`
	Running       bool       `json:"running"`
	Queued        int        `json:"queued"`
	Done          int        `json:"done"`
	Failed        int        `json:"failed"`
	LastError     string     `json:"last_error,omitempty"`
	Model         string     `json:"model,omitempty"`
	Profile       string     `json:"profile,omitempty"`
	LastRunAt     *time.Time `json:"last_run_at"`
	Paused        bool       `json:"paused,omitempty"`
	CooldownUntil *time.Time `json:"cooldown_until,omitempty"`
}

// insightProvider is a model the insights can call right now.
type insightProvider struct {
	prov    llm.Provider
	model   string
	profile string
}

// insightUnavailable says in plain words why no model can be used. The text is shown
// to the operator as it is.
type insightUnavailable struct{ reason string }

func (e insightUnavailable) Error() string { return e.reason }

var errInsightBusy = errors.New("this program is already queued or being analyzed")

// insightKey identifies one verdict slot: a program and a window.
type insightKey struct {
	programID int64
	days      int
}

// insightJob is one queued model call with the input it was planned from.
type insightJob struct {
	key   insightKey
	name  string
	input programs.InsightInput
	hash  string
	force bool
}

// insightCandidate is a board row with the model input built from it.
type insightCandidate struct {
	row    boardRowPayload
	input  programs.InsightInput
	hash   string
	newest time.Time
}

// programInsightService owns the LLM insight work for the hunt board: candidate
// selection, prompting, validation, the cache and the background worker.
type programInsightService struct {
	s *Server

	// Seams. Production leaves them zero; tests replace the provider, the clock, the
	// server lifetime and the waits so no real model, sleep or server context is involved.
	// A negative retryPause means no wait at all.
	resolveHook func() (insightProvider, error)
	baseCtx     context.Context
	clock       func() time.Time
	callTimeout time.Duration
	retryPause  time.Duration

	mu sync.Mutex
	// pending is the queue; active holds every queued or running job so a program is
	// never queued twice; syncing holds the programs a request is generating right now.
	pending  []*insightJob
	active   map[insightKey]*insightJob
	syncing  map[insightKey]bool
	workers  int
	done     int
	failed   int
	lastErr  string
	lastAuto map[string]time.Time
	// Provider cooldown: set after a seat lock/quota error so every remaining
	// queued job is dropped fast and automatic/manual passes do not hammer a
	// provider that is known to reject calls until the window passes.
	cooldownUntil  time.Time
	cooldownReason string
}

func newProgramInsightService(s *Server) *programInsightService {
	return &programInsightService{
		s:        s,
		active:   map[insightKey]*insightJob{},
		syncing:  map[insightKey]bool{},
		lastAuto: map[string]time.Time{},
	}
}

var insightServiceMu sync.Mutex

// insightService returns the server's insight service, creating it on first use.
func (s *Server) insightService() *programInsightService {
	insightServiceMu.Lock()
	defer insightServiceMu.Unlock()
	if s.programInsights == nil {
		s.programInsights = newProgramInsightService(s)
	}
	return s.programInsights
}

// registerProgramInsights wires the LLM insight routes and the automatic refresh. It
// is safe to call once per route registration: the service is created once and the
// poller hook is simply replaced by an equivalent one.
func (s *Server) registerProgramInsights(mux *http.ServeMux) {
	svc := s.insightService()
	mux.HandleFunc("GET /api/programs/board/analyze", s.programInsightStatus)
	mux.HandleFunc("POST /api/programs/board/analyze", s.programBoardAnalyze)
	mux.HandleFunc("GET /api/programs/insight/config", s.programInsightConfigGet)
	mux.HandleFunc("PUT /api/programs/insight/config", s.programInsightConfigPut)
	mux.HandleFunc("GET /api/programs/{id}/insight", s.programInsightGet)
	mux.HandleFunc("POST /api/programs/{id}/insight", s.programInsightGenerate)
	svc.attachPoller()
}

// attachPoller makes every successful poll round trigger an automatic pass. A server
// without a poller (no database) simply has no automatic refresh.
func (svc *programInsightService) attachPoller() {
	if svc.s == nil || svc.s.programPoller == nil {
		return
	}
	svc.s.programPoller.SetAfterRound(svc.afterPollRound)
}

func (svc *programInsightService) now() time.Time {
	if svc.clock != nil {
		return svc.clock()
	}
	return time.Now()
}

// baseContext is the lifetime of background work: the server's, unless a test sets its own.
func (svc *programInsightService) baseContext() context.Context {
	if svc.baseCtx != nil {
		return svc.baseCtx
	}
	if svc.s != nil && svc.s.ctx != nil {
		return svc.s.ctx
	}
	return context.Background()
}

func (svc *programInsightService) callTimeoutValue() time.Duration {
	if svc.callTimeout > 0 {
		return svc.callTimeout
	}
	return insightCallTimeout
}

func (svc *programInsightService) retryPauseValue() time.Duration {
	switch {
	case svc.retryPause < 0:
		return 0
	case svc.retryPause > 0:
		return svc.retryPause
	default:
		return insightRetryPause
	}
}

// config reads the stored settings, applying the defaults for anything unset.
func (svc *programInsightService) config() insightConfig {
	cfg := insightConfig{Enabled: true, Auto: true, MaxPerRun: insightDefaultMaxPerRun}
	pg := svc.s.programsDB()
	if pg == nil {
		return cfg
	}
	cfg.Enabled = pg.GetBool(settingInsightsEnabled, true)
	cfg.Auto = pg.GetBool(settingInsightsAuto, true)
	if v, ok, _ := pg.GetSetting(settingInsightsMaxPerRun); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			cfg.MaxPerRun = min(max(n, insightMinPerRun), insightMaxPerRun)
		}
	}
	if v, ok, _ := pg.GetSetting(settingInsightsProfileID); ok {
		if id, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && id > 0 {
			cfg.ProfileID = &id
		}
	}
	return cfg
}

// provider resolves the model to use: the profile chosen in the settings, or the
// active one. The returned provider is the cached, recorded, rate-limited one every
// other feature shares, so usage appears on the LLM records page.
func (svc *programInsightService) provider() (insightProvider, error) {
	if svc.resolveHook != nil {
		return svc.resolveHook()
	}
	pg := svc.s.programsDB()
	if pg == nil {
		return insightProvider{}, insightUnavailable{"The database is unavailable."}
	}
	cfg := svc.config()
	if !cfg.Enabled {
		return insightProvider{}, insightUnavailable{"LLM insights are switched off in the hunt board settings."}
	}
	var profile *db.LLMProfile
	var err error
	if cfg.ProfileID != nil {
		profile, err = pg.ProfileByID(*cfg.ProfileID)
		if err == nil && profile == nil {
			return insightProvider{}, insightUnavailable{"The LLM profile chosen for insights no longer exists. Pick another one in the insight settings."}
		}
	} else {
		profile, err = pg.ActiveProfile()
		if err == nil && profile == nil {
			return insightProvider{}, insightUnavailable{"No LLM profile is active. Activate one on the LLM page or pick a profile in the insight settings."}
		}
	}
	if err != nil {
		return insightProvider{}, insightUnavailable{"The LLM profile could not be read: " + err.Error()}
	}
	prov, llmCfg, ok := svc.s.providerForProfile(profile.ID)
	if !ok {
		return insightProvider{}, insightUnavailable{fmt.Sprintf("The LLM profile %q cannot be used. Check its API key and settings on the LLM page.", profile.Name)}
	}
	return insightProvider{prov: prov, model: llmCfg.Model, profile: profile.Name}, nil
}

// usable reports whether insights are switched on and a model can be called.
func (svc *programInsightService) usable() bool {
	_, err := svc.provider()
	return err == nil
}

// running reports whether queued analysis is in progress.
func (svc *programInsightService) running() bool {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	return svc.workers > 0 || len(svc.pending) > 0
}

// status is the current run state plus whether a model is available.
func (svc *programInsightService) status() insightStatus {
	now := svc.now()
	svc.mu.Lock()
	st := insightStatus{
		Running:   svc.workers > 0 || len(svc.pending) > 0,
		Queued:    len(svc.active),
		Done:      svc.done,
		Failed:    svc.failed,
		LastError: svc.lastErr,
	}
	if now.Before(svc.cooldownUntil) {
		until := svc.cooldownUntil
		st.Paused = true
		st.CooldownUntil = &until
		if st.LastError == "" {
			st.LastError = svc.cooldownReason
		}
	}
	svc.mu.Unlock()

	prov, err := svc.provider()
	if err != nil {
		st.LastError = err.Error()
	} else {
		st.Enabled = true
		st.Model, st.Profile = prov.model, prov.profile
	}
	if pg := svc.s.programsDB(); pg != nil {
		if at, ok, err := pg.LatestProgramInsightAt(); err == nil && ok {
			st.LastRunAt = &at
		}
	}
	return st
}

// insightSourceForRow copies a board row, its fresh assets and its recent history into
// the pure builder's input. The window start is the same cutoff the row was counted with.
func insightSourceForRow(row boardRowPayload, days int, since time.Time, fresh []db.FreshAsset, events []db.ProgramEvent) programs.InsightSource {
	src := programs.InsightSource{
		ProgramID:          row.ID,
		Platform:           row.Platform,
		Name:               row.Name,
		Handle:             row.Handle,
		SubmissionState:    row.SubmissionState,
		OffersBounties:     row.OffersBounties,
		OpenScope:          row.OpenScope,
		StartedAcceptingAt: row.StartedAcceptingAt,
		WindowDays:         days,
		Score:              row.Score,
		TotalScope:         row.TotalScope,
		FreshScope:         row.FreshScope,
		FreshBountyScope:   row.FreshBountyScope,
		HistorySince:       since,
		Policy:             row.Policy,
	}
	if len(row.BountyTable) > 0 {
		_ = json.Unmarshal(row.BountyTable, &src.BountyTable)
	}
	if len(row.Stats) > 0 {
		var stats programs.ProgramStats
		if err := json.Unmarshal(row.Stats, &stats); err == nil {
			src.Stats = &stats
		}
	}
	for _, a := range fresh {
		src.FreshAssets = append(src.FreshAssets, programs.InsightAssetSource{
			Type: a.AssetType, Identifier: a.Identifier, MaxSeverity: a.MaxSeverity,
			Bounty: a.EligibleForBounty, AddedAt: a.AddedAt, AddedSource: a.AddedSource,
		})
	}
	for _, e := range events {
		src.History = append(src.History, programs.InsightHistorySource{Kind: e.Kind, Summary: e.Summary, OccurredAt: e.OccurredAt})
	}
	return src
}

// candidatesFor builds the model input and its hash for each row, reading assets and
// history for all of them with one query each.
func (svc *programInsightService) candidatesFor(pg *db.DB, rows []boardRowPayload, days int, since time.Time) ([]insightCandidate, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.ID)
	}
	fresh, err := pg.FreshAssetsForPrograms(ids, since, programs.InsightMaxFreshAssets)
	if err != nil {
		return nil, err
	}
	events, err := pg.RecentProgramEventsForPrograms(ids, since, programs.InsightMaxHistory)
	if err != nil {
		return nil, err
	}
	out := make([]insightCandidate, 0, len(rows))
	for _, row := range rows {
		input := programs.BuildInsightInput(insightSourceForRow(row, days, since, fresh[row.ID], events[row.ID]))
		out = append(out, insightCandidate{row: row, input: input, hash: programs.InputHash(input), newest: newestFreshAt(fresh[row.ID])})
	}
	return out, nil
}

// reuseStored applies the cache rule to one candidate. It returns the stored verdict
// for the candidate's input, or nil when the model has to be asked. When that verdict
// is not the newest one (the program went back to a state it had before), or looks
// outdated by timestamps although the model would see the same facts, it is re-confirmed
// first, so the board shows it as current instead of carrying a stale flag nobody can clear.
func (svc *programInsightService) reuseStored(pg *db.DB, c insightCandidate, days int, latest *db.ProgramInsightRow) *db.ProgramInsightRow {
	if latest != nil && latest.InputHash == c.hash {
		if !insightStale(c.row.LastChangeAt, c.newest, latest.CreatedAt) {
			return latest
		}
		return svc.reconfirm(pg, latest)
	}
	hit, err := pg.ProgramInsightByHash(c.row.ID, days, c.hash)
	if err != nil {
		log.Printf("[insights] cache lookup for %s: %v", c.row.Handle, err)
		return nil
	}
	if hit == nil {
		return nil
	}
	return svc.reconfirm(pg, hit)
}

// reconfirm moves a stored verdict to the front and returns it with its new time. When
// that fails the stored row is still valid for the input, so it is returned as it is.
func (svc *programInsightService) reconfirm(pg *db.DB, row *db.ProgramInsightRow) *db.ProgramInsightRow {
	promoted, err := pg.PromoteProgramInsight(row.ID)
	if err != nil {
		log.Printf("[insights] re-confirming insight %d: %v", row.ID, err)
		return row
	}
	return &promoted
}

// planInsights returns the jobs that need a model call: every candidate without a
// stored verdict for its current input, or all of them when force is set.
func (svc *programInsightService) planInsights(pg *db.DB, rows []boardRowPayload, days int, since time.Time, force bool) ([]*insightJob, error) {
	cands, err := svc.candidatesFor(pg, rows, days, since)
	if err != nil || len(cands) == 0 {
		return nil, err
	}
	ids := make([]int64, 0, len(cands))
	for _, c := range cands {
		ids = append(ids, c.row.ID)
	}
	latest, err := pg.LatestProgramInsights(ids, days)
	if err != nil {
		return nil, err
	}
	var jobs []*insightJob
	for _, c := range cands {
		if !force {
			var current *db.ProgramInsightRow
			if row, ok := latest[c.row.ID]; ok {
				current = &row
			}
			if svc.reuseStored(pg, c, days, current) != nil {
				continue
			}
		}
		jobs = append(jobs, &insightJob{key: insightKey{c.row.ID, days}, name: c.row.Name, input: c.input, hash: c.hash, force: force})
	}
	return jobs, nil
}

// enqueueTop queues the top programs of a platform ("" for all) and window, by
// HuntScore, whose model input changed since their last verdict. It returns how many
// programs were newly queued.
func (svc *programInsightService) enqueueTop(platform string, days, limit int, force bool) (int, error) {
	if err := svc.pausedError(svc.now()); err != nil {
		return 0, err
	}
	pg := svc.s.programsDB()
	if pg == nil {
		return 0, errors.New("database unavailable")
	}
	since := time.Now().AddDate(0, 0, -days)
	rows, _, err := svc.s.boardRowsSince(pg, platform, since, true)
	if err != nil {
		return 0, err
	}
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	jobs, err := svc.planInsights(pg, rows, days, since, force)
	if err != nil {
		return 0, err
	}
	return svc.enqueue(jobs), nil
}

// enqueue adds jobs to the queue, skipping programs already queued, running or being
// generated by a request, and starts workers. It never blocks on a model call.
func (svc *programInsightService) enqueue(jobs []*insightJob) int {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	newRun := len(svc.active) == 0
	added := 0
	for _, job := range jobs {
		if existing := svc.active[job.key]; existing != nil {
			if job.force {
				existing.force = true
			}
			continue
		}
		if svc.syncing[job.key] {
			continue
		}
		if newRun {
			// The counters describe one run at a time.
			svc.done, svc.failed, svc.lastErr = 0, 0, ""
			newRun = false
		}
		svc.active[job.key] = job
		svc.pending = append(svc.pending, job)
		added++
	}
	for svc.workers < min(insightWorkers, len(svc.active)) {
		svc.workers++
		go svc.work()
	}
	return added
}

// work drains the queue. The last worker to find it empty trims the stored history
// before it stops counting as running, so a run is only reported finished once its
// cleanup is done. Jobs that arrive meanwhile are picked up by the same worker.
func (svc *programInsightService) work() {
	for {
		svc.mu.Lock()
		if len(svc.pending) == 0 {
			if svc.workers == 1 && len(svc.active) == 0 {
				svc.mu.Unlock()
				svc.prune()
				svc.mu.Lock()
				if len(svc.pending) > 0 {
					svc.mu.Unlock()
					continue
				}
			}
			svc.workers--
			svc.mu.Unlock()
			return
		}
		job := svc.pending[0]
		svc.pending = svc.pending[1:]
		svc.mu.Unlock()

		err := svc.runJob(job)

		svc.mu.Lock()
		delete(svc.active, job.key)
		if err != nil {
			svc.failed++
			svc.lastErr = err.Error()
			if svc.noteProviderCooldownLocked(err, svc.now()) {
				dropped := len(svc.pending)
				for _, queued := range svc.pending {
					delete(svc.active, queued.key)
				}
				svc.pending = nil
				if dropped > 0 {
					svc.failed += dropped
					svc.lastErr = fmt.Sprintf("%s (dropped %d queued program(s))", err.Error(), dropped)
				}
			}
		} else {
			svc.done++
		}
		svc.mu.Unlock()
		if err != nil {
			log.Printf("[insights] %v", err)
		}
	}
}

// prune trims the stored history to the newest few verdicts per program and window.
func (svc *programInsightService) prune() {
	if pg := svc.s.programsDB(); pg != nil {
		if _, err := pg.PruneProgramInsights(insightKeepPerWindow); err != nil {
			log.Printf("[insights] %v", err)
		}
	}
}

// runJob performs one queued analysis. A failure leaves the previous verdict in place.
// A panic from a provider is turned into a failed job: this runs on a background
// goroutine, where an unrecovered panic would end the whole server.
func (svc *programInsightService) runJob(job *insightJob) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%s: the analysis crashed: %v", job.name, r)
		}
	}()
	if paused, until, reason := svc.cooldownActive(svc.now()); paused {
		return fmt.Errorf("%s: insights paused until %s after a provider seat/quota lock (%s)",
			job.name, until.UTC().Format(time.RFC3339), reason)
	}
	prov, err := svc.provider()
	if err != nil {
		return fmt.Errorf("%s: %w", job.name, err)
	}
	if _, err := svc.generate(svc.baseContext(), prov, job.input, job.hash); err != nil {
		return fmt.Errorf("%s: %w", job.name, err)
	}
	return nil
}

// reserve claims a program for a synchronous generation; false when it is already
// queued, running or being generated.
func (svc *programInsightService) reserve(key insightKey) bool {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.active[key] != nil || svc.syncing[key] {
		return false
	}
	svc.syncing[key] = true
	return true
}

func (svc *programInsightService) release(key insightKey) {
	svc.mu.Lock()
	delete(svc.syncing, key)
	svc.mu.Unlock()
}

// generate asks the model about one program and stores a validated verdict. A
// transient failure is retried once; a reply that fails validation is retried once
// with the rejection echoed back. Anything still failing is returned and nothing is
// stored, so the previous verdict stays.
func (svc *programInsightService) generate(ctx context.Context, prov insightProvider, in programs.InsightInput, hash string) (programs.Insight, error) {
	pg := svc.s.programsDB()
	if pg == nil {
		return programs.Insight{}, errors.New("database unavailable")
	}
	system, user := programs.BuildInsightPrompt(in)
	messages := []llm.Message{llm.UserText(user)}
	transientRetried, rejectedRetried := false, false
	for {
		reply, callErr := svc.callModel(ctx, prov.prov, system, messages)
		emptyReply := callErr == nil && strings.TrimSpace(reply) == ""
		if emptyReply {
			callErr = errors.New("the model returned an empty reply")
		}
		if callErr != nil {
			if !transientRetried && ctx.Err() == nil && (emptyReply || isRetryableStreamError(callErr)) {
				transientRetried = true
				if !svc.pause(ctx) {
					return programs.Insight{}, ctx.Err()
				}
				continue
			}
			return programs.Insight{}, fmt.Errorf("the model call failed: %w", callErr)
		}

		insight, parseErr := programs.ParseInsight(reply, in)
		if parseErr != nil {
			if rejectedRetried {
				return programs.Insight{}, fmt.Errorf("the model returned an unusable answer: %w", parseErr)
			}
			rejectedRetried = true
			echoed, ask := programs.InsightRetryExchange(reply, parseErr)
			messages = append(messages, assistantMessage(echoed), llm.UserText(ask))
			continue
		}
		stored, storeErr := svc.store(pg, prov, in, hash, insight)
		if storeErr == nil {
			svc.clearCooldown()
		}
		return stored, storeErr
	}
}

// callModel makes one bounded completion and returns its text.
func (svc *programInsightService) callModel(ctx context.Context, prov llm.Provider, system string, messages []llm.Message) (string, error) {
	// Not an agentcore session: attach a session id, or gateways that route by that header
	// (opencode zen answers 400 MissingSessionID) reject every insight call.
	ctx = transcript.WithSessionID(ctx, "program-insight-"+transcript.NewSessionID())
	callCtx, cancel := context.WithTimeout(llmrec.WithWorker(ctx, insightWorkerLane), svc.callTimeoutValue())
	defer cancel()
	msg, _, _, err := prov.Complete(callCtx, llm.CompletionRequest{
		System:          []string{system},
		Messages:        messages,
		MaxTokens:       insightMaxTokens,
		Thinking:        "disabled",
		ReasoningEffort: "low",
	})
	if err != nil {
		return "", err
	}
	return msg.Text(), nil
}

// pause waits out the retry delay; false when the context ended first.
func (svc *programInsightService) pause(ctx context.Context) bool {
	wait := svc.retryPauseValue()
	if wait <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// cooldownActive reports whether provider calls are currently paused and, if so,
// until when and why.
func (svc *programInsightService) cooldownActive(now time.Time) (bool, time.Time, string) {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if now.Before(svc.cooldownUntil) {
		return true, svc.cooldownUntil, svc.cooldownReason
	}
	return false, time.Time{}, ""
}

// noteProviderCooldownLocked enters (or extends) a cooldown for provider
// seat-lock or quota errors. Caller holds svc.mu. Returns true when the error
// is one of those provider-level conflicts.
func (svc *programInsightService) noteProviderCooldownLocked(err error, now time.Time) bool {
	d := time.Duration(0)
	switch {
	case isSeatLockedError(err):
		d = insightSeatCooldown
	case isQuotaExhaustedError(err):
		d = insightQuotaCooldown
	default:
		return false
	}
	until := now.Add(d)
	if until.After(svc.cooldownUntil) {
		svc.cooldownUntil = until
	}
	svc.cooldownReason = err.Error()
	return true
}

func (svc *programInsightService) clearCooldown() {
	svc.mu.Lock()
	svc.cooldownUntil = time.Time{}
	svc.cooldownReason = ""
	svc.mu.Unlock()
}

// pausedError is the user-facing reason while a cooldown is active.
func (svc *programInsightService) pausedError(now time.Time) error {
	paused, until, reason := svc.cooldownActive(now)
	if !paused {
		return nil
	}
	return fmt.Errorf("hunt-board insights are paused until %s after a provider seat/quota lock: %s",
		until.UTC().Format(time.RFC3339), reason)
}

// store persists a validated verdict as the newest one for its input state.
func (svc *programInsightService) store(pg *db.DB, prov insightProvider, in programs.InsightInput, hash string, insight programs.Insight) (programs.Insight, error) {
	insight.Model = prov.model
	payload, err := insight.StoredPayload()
	if err != nil {
		return programs.Insight{}, fmt.Errorf("encoding the insight: %w", err)
	}
	row, written, err := pg.SaveProgramInsight(db.ProgramInsightRow{
		ProgramID: in.ProgramID, WindowDays: in.WindowDays, InputHash: hash, Model: prov.model,
		ProfileName: prov.profile, Priority: insight.Priority, Verdict: insight.Verdict, Payload: payload,
	}, true)
	if err != nil {
		return programs.Insight{}, err
	}
	if !written {
		// B: SaveProgramInsight reports (row, false, nil) when the
		// ON CONFLICT ... WHERE replace clause matched nothing. Discarding
		// that flag counted the job done while storing nothing, so the
		// board showed a completed run with no verdict (and callers
		// dereferencing the "stored" insight got nil). Fail the job loudly.
		log.Printf("[insights] program %d insight not written (window %d, hash %s): conflict without replace", in.ProgramID, in.WindowDays, hash)
		return programs.Insight{}, fmt.Errorf("insight for program %d was not stored", in.ProgramID)
	}
	insight.GeneratedAt = row.CreatedAt
	insight.Stale = false
	return insight, nil
}

func assistantMessage(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}
}

// generateNow runs one program's analysis for a request: the model is called unless
// force is off and a verdict for the same input is already stored.
func (svc *programInsightService) generateNow(ctx context.Context, prov insightProvider, c insightCandidate, days int, force bool) (programs.Insight, error) {
	if err := svc.pausedError(svc.now()); err != nil {
		return programs.Insight{}, err
	}
	pg := svc.s.programsDB()
	if pg == nil {
		return programs.Insight{}, errors.New("database unavailable")
	}
	key := insightKey{c.row.ID, days}
	if !svc.reserve(key) {
		return programs.Insight{}, errInsightBusy
	}
	defer svc.release(key)

	if !force {
		latest, err := pg.LatestProgramInsights([]int64{c.row.ID}, days)
		if err != nil {
			return programs.Insight{}, err
		}
		var current *db.ProgramInsightRow
		if row, ok := latest[c.row.ID]; ok {
			current = &row
		}
		if stored := svc.reuseStored(pg, c, days, current); stored != nil {
			return insightFromRow(*stored)
		}
	}
	insight, err := svc.generate(ctx, prov, c.input, c.hash)
	if err != nil {
		return programs.Insight{}, err
	}
	svc.prune()
	return insight, nil
}

// afterPollRound runs on the poller's own goroutine after a successful round. At most
// once per insightAutoMinGap per platform, and only when insights and the automatic
// mode are on and a model is usable, it queues the top programs of the 7 day window
// whose input changed. It only queues: the model calls happen on the workers.
func (svc *programInsightService) afterPollRound(platform string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[insights] automatic pass for %s panicked: %v", platform, r)
		}
	}()
	cfg := svc.config()
	if !cfg.Enabled || !cfg.Auto {
		return
	}
	if _, err := svc.provider(); err != nil {
		return
	}
	now := svc.now()
	if paused, _, _ := svc.cooldownActive(now); paused {
		return
	}
	svc.mu.Lock()
	if last, ok := svc.lastAuto[platform]; ok && now.Sub(last) < insightAutoMinGap {
		svc.mu.Unlock()
		return
	}
	svc.lastAuto[platform] = now
	svc.mu.Unlock()

	queued, err := svc.enqueueTop(platform, insightAutoWindow, cfg.MaxPerRun, false)
	if err != nil {
		log.Printf("[insights] automatic pass for %s: %v", platform, err)
		return
	}
	if queued > 0 {
		log.Printf("[insights] automatic pass queued %d programs for %s", queued, platform)
	}
}

// insightWindow validates a window length; zero means the default of 7 days.
func insightWindow(days int) (int, bool) {
	switch days {
	case 0:
		return 7, true
	case 7, 14, 30:
		return days, true
	}
	return 0, false
}

func (s *Server) programInsightStatus(w http.ResponseWriter, r *http.Request) {
	if s.programsDB() == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	writeJSON(w, 200, s.insightService().status())
}

// programBoardAnalyze queues analysis for the board's top programs. 202 with how many
// programs actually need a model call; 409 with a plain reason when no model is usable.
func (s *Server) programBoardAnalyze(w http.ResponseWriter, r *http.Request) {
	if s.programsDB() == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Days     int    `json:"days"`
		Platform string `json:"platform"`
		Limit    int    `json:"limit"`
		Force    bool   `json:"force"`
	}
	if err := decodeProgramRequest(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, err.Error())
		return
	}
	days, ok := insightWindow(req.Days)
	if !ok {
		writeErr(w, 400, "days must be 7, 14 or 30")
		return
	}
	platform := strings.TrimSpace(req.Platform)
	if platform != "" && !isProgramPlatform(platform) {
		writeErr(w, 400, "unknown platform")
		return
	}
	svc := s.insightService()
	if _, err := svc.provider(); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if err := svc.pausedError(svc.now()); err != nil {
		writeErr(w, 429, err.Error())
		return
	}
	limit := req.Limit
	if limit <= 0 {
		limit = svc.config().MaxPerRun
	}
	limit = min(max(limit, insightMinPerRun), insightMaxPerRun)

	queued, err := svc.enqueueTop(platform, days, limit, req.Force)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// A job that finishes before this line runs still means a run was started.
	writeJSON(w, 202, map[string]any{"started": queued > 0 || svc.running(), "queued": queued})
}

// programInsightGet returns the latest stored verdict for one program and window, or
// JSON null when there is none. An outdated verdict is returned and marked stale.
func (s *Server) programInsightGet(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid program id")
		return
	}
	days := 7
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		n, convErr := strconv.Atoi(raw)
		window, ok := insightWindow(n)
		if convErr != nil || !ok {
			writeErr(w, 400, "days must be 7, 14 or 30")
			return
		}
		days = window
	}
	program, err := pg.GetBountyProgram(id)
	if err != nil {
		if errors.Is(err, db.ErrBountyProgramNotFound) {
			writeErr(w, 404, "program not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	stored, err := pg.LatestProgramInsights([]int64{id}, days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	row, ok := stored[id]
	if !ok {
		writeJSON(w, 200, nil)
		return
	}
	insight, err := insightFromRow(row)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	fresh, err := pg.FreshAssetsForPrograms([]int64{id}, time.Now().AddDate(0, 0, -days), 1)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	insight.Stale = insightStale(program.LastChangeAt, newestFreshAt(fresh[id]), insight.GeneratedAt)
	writeJSON(w, 200, insight)
}

// programInsightGenerate analyzes one program now and returns the verdict. The model
// is called every time unless the request sets force to false and a verdict for the
// same input exists: a click on Analyze or Re-analyze means "run it again".
func (s *Server) programInsightGenerate(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid program id")
		return
	}
	var req struct {
		Days  int   `json:"days"`
		Force *bool `json:"force"`
	}
	if err := decodeProgramRequest(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, err.Error())
		return
	}
	days, ok := insightWindow(req.Days)
	if !ok {
		writeErr(w, 400, "days must be 7, 14 or 30")
		return
	}
	program, err := pg.GetBountyProgram(id)
	if err != nil {
		if errors.Is(err, db.ErrBountyProgramNotFound) {
			writeErr(w, 404, "program not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	svc := s.insightService()
	prov, err := svc.provider()
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if perr := svc.pausedError(svc.now()); perr != nil {
		writeErr(w, 429, perr.Error())
		return
	}

	since := time.Now().AddDate(0, 0, -days)
	rows, _, err := s.boardRowsSince(pg, program.Platform, since, false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var row *boardRowPayload
	for i := range rows {
		if rows[i].ID == id {
			row = &rows[i]
			break
		}
	}
	if row == nil {
		writeErr(w, 422, fmt.Sprintf("No assets were added to this program in the last %d days, so there is nothing to analyze.", days))
		return
	}
	cands, err := svc.candidatesFor(pg, []boardRowPayload{*row}, days, since)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	force := req.Force == nil || *req.Force
	ctx, cancel := context.WithTimeout(svc.baseContext(), insightSyncTimeout)
	defer cancel()
	insight, err := svc.generateNow(ctx, prov, cands[0], days, force)
	switch {
	case errors.Is(err, errInsightBusy):
		writeErr(w, 409, err.Error())
	case err != nil:
		writeErr(w, 502, err.Error())
	default:
		writeJSON(w, 200, insight)
	}
}

func (s *Server) programInsightConfigGet(w http.ResponseWriter, r *http.Request) {
	if s.programsDB() == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	writeJSON(w, 200, s.insightService().config())
}

// settingWrite is one settings row to store.
type settingWrite struct{ key, value string }

// programInsightConfigPut saves the settings. A field left out of the body keeps its
// value; a null profile_id means "follow the active profile". The profile must exist.
func (s *Server) programInsightConfigPut(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Enabled   *bool           `json:"enabled"`
		ProfileID json.RawMessage `json:"profile_id"`
		Auto      *bool           `json:"auto"`
		MaxPerRun *int            `json:"max_per_run"`
	}
	if err := decodeProgramRequest(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}

	var writes []settingWrite
	if req.Enabled != nil {
		writes = append(writes, settingWrite{settingInsightsEnabled, strconv.FormatBool(*req.Enabled)})
	}
	if req.Auto != nil {
		writes = append(writes, settingWrite{settingInsightsAuto, strconv.FormatBool(*req.Auto)})
	}
	if req.MaxPerRun != nil {
		clamped := min(max(*req.MaxPerRun, insightMinPerRun), insightMaxPerRun)
		writes = append(writes, settingWrite{settingInsightsMaxPerRun, strconv.Itoa(clamped)})
	}
	if raw := strings.TrimSpace(string(req.ProfileID)); raw != "" {
		value := ""
		if raw != "null" {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "profile_id must be a profile id or null")
				return
			}
			profile, err := pg.ProfileByID(id)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			if profile == nil {
				writeErr(w, 400, "unknown LLM profile")
				return
			}
			value = strconv.FormatInt(id, 10)
		}
		writes = append(writes, settingWrite{settingInsightsProfileID, value})
	}
	for _, write := range writes {
		if err := pg.SetSetting(write.key, write.value); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, s.insightService().config())
}
