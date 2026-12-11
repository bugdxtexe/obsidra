package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"obsidra/db"
	"obsidra/programs"
)

// Bounty program polling.
//
// One goroutine per server keeps each configured platform fresh: every tick it
// checks the platform's next_poll_at, lists programs (cheap, one page per 100),
// writes the new policy/state, and refreshes the scope of a bounded batch of
// programs so a platform with a thousand programs is walked gradually instead of
// hammering its API in one burst. Every poll compares against what is stored and
// appends the difference to program_events, which is what the history view reads.

const (
	settingProgramsH1User  = "programs.hackerone.username"
	settingProgramsH1Token = "programs.hackerone.token"

	// Bugcrowd API token, legacy session cookie, optional account label and
	// public-only switch live in settings like HackerOne's credentials.
	settingProgramsBugcrowdAPIToken   = "programs.bugcrowd.api_token"
	settingProgramsBugcrowdSession    = "programs.bugcrowd.session"
	settingProgramsBugcrowdLabel      = "programs.bugcrowd.label"
	settingProgramsBugcrowdPublicOnly = "programs.bugcrowd.public_only"

	programPollTick         = 30 * time.Second
	programPollDefaultEvery = 10 * time.Minute
	// programScopeBatchPerPoll bounds how many programs have their scope re-read in one
	// round. Due programs are served most overdue first, so under load detection
	// latency grows gracefully instead of the round failing.
	programScopeBatchPerPoll = 300
	// programRoundScopeBudget stops starting new scope reads in a round that has run
	// this long, so a slow platform cannot stretch the cadence of every other one.
	programRoundScopeBudget = 8 * time.Minute
	// hackerOneScopeBatchPerPoll / hackerOneRoundScopeBudget keep the HackerOne round
	// inside its published request budget: a full baseline has ~1000 programs, and
	// reading every scope in one round both exceeds the hourly cap and made the round
	// take over six minutes, during which the panel showed it as failed.
	hackerOneScopeBatchPerPoll = 80
	hackerOneRoundScopeBudget  = 5 * time.Minute
	// programStatsStaleAfter is how often the heavy public stats call is repeated; the
	// numbers move slowly and the scope read must stay cheap.
	programStatsStaleAfter = 24 * time.Hour
	// programScopeErrorBackoff parks a program whose scope document is unavailable
	// (terms-gated, moved shard, 404) so it cannot occupy a scope slot every round.
	programScopeErrorBackoff = 6 * time.Hour
	// Bugcrowd is slower (one request per second) and reads two requests per scope,
	// so its round is bounded tighter than the global budget; otherwise it would
	// delay the other platforms in the sequential round loop.
	// Bugcrowd has no researcher API: every scope read is one site request, and the
	// listing alone is ~22 pages. 120 scope reads per round plus history walks tripped
	// the site's protection (our IP got dial timeouts for bugcrowd.com while every
	// other host answered), so the round now stays small and slow.
	bugcrowdScopeBatchPerPoll = 60
	bugcrowdRoundScopeBudget  = 4 * time.Minute
	programPollMinInterval    = 5 * time.Minute
	programPollMaxInterval    = 6 * time.Hour
)

// ProgramPoller drives the poll rounds. Started once from server New.
//
// It depends on the database alone (not on Server) so a poll round can be run
// from a test without booting the HTTP server.
type ProgramPoller struct {
	pg   *db.DB
	busy atomic.Bool // true while a round is running; a second trigger is refused
	// scopeBatch caps how many programs have their scope refreshed per round. Tests
	// set it smaller to keep a live run short.
	scopeBatch int
	// skipScope disables scope refreshing entirely (rounds that only re-read the
	// listing). Used by tests; never set in production.
	skipScope bool
	// afterRound, when set, is called on its own goroutine after every round that
	// finished without error. The LLM hunt board uses it to refresh its insights.
	afterRound atomic.Pointer[func(platform string)]
	// scopeUpdated, when set, is called after one program's scope was read and
	// committed. The server uses it to keep the company snapshots (New-task dialog)
	// current: those used to keep the scope captured at link time, so a program whose
	// scope arrived later still showed "0 scope".
	scopeUpdated atomic.Pointer[func(programID int64)]
	// proxy routes platform traffic through an operator proxy. Resolved once from
	// OBSIDRA_PROGRAMS_PROXY: a platform that blocks this egress is only reachable that way.
	proxyOnce *sync.Once
	proxy     *url.URL
}

// SetScopeUpdated installs the callback run after a program's scope was committed.
func (p *ProgramPoller) SetScopeUpdated(fn func(programID int64)) {
	if fn == nil {
		p.scopeUpdated.Store(nil)
		return
	}
	p.scopeUpdated.Store(&fn)
}

// notifyScopeUpdated runs the scope callback in the background; a poll round must not
// wait on company snapshot bookkeeping.
func (p *ProgramPoller) notifyScopeUpdated(programID int64) {
	if fn := p.scopeUpdated.Load(); fn != nil {
		go (*fn)(programID)
	}
}

// SetAfterRound installs the callback run after each successful round.
func (p *ProgramPoller) SetAfterRound(fn func(platform string)) {
	if fn == nil {
		p.afterRound.Store(nil)
		return
	}
	p.afterRound.Store(&fn)
}

func (p *ProgramPoller) notifyRoundDone(platform string) {
	if fn := p.afterRound.Load(); fn != nil {
		go (*fn)(platform)
	}
}

func newProgramPoller(pg *db.DB) *ProgramPoller {
	return &ProgramPoller{pg: pg, scopeBatch: programScopeBatchPerPoll}
}

// clearInterruptedBackoff makes a restarted process poll immediately a platform whose
// previous round never finished. A network error during shutdown was classified as an
// egress block and parked the platform for 45 minutes; after every deploy that delay hit
// the scope backlog, so programs linked to a company kept showing the scope captured at
// link time (often zero rows) for up to an hour. An interrupted round is not a block.
func (p *ProgramPoller) clearInterruptedBackoff() {
	now := time.Now()
	for _, platform := range programPlatforms {
		st, err := p.pg.GetProgramPollState(platform)
		if err != nil || st.NextPollAt == nil || !st.NextPollAt.After(now) {
			continue
		}
		if st.LastFinishedAt != nil || st.LastStartedAt == nil {
			continue // cleanly finished round (or never started): keep its schedule
		}
		st.NextPollAt = nil
		if err := p.pg.SaveProgramPollState(st); err != nil {
			log.Printf("[programs] %s: clearing the interrupted-round backoff: %v", platform, err)
			continue
		}
		log.Printf("[programs] %s: previous round was interrupted by a restart; polling immediately instead of waiting for the parked retry", platform)
	}
}

// Run ticks until the context ends, polling any platform whose next_poll_at is due.
func (p *ProgramPoller) Run(ctx context.Context) {
	if p.pg == nil {
		return
	}
	p.clearInterruptedBackoff()
	t := time.NewTicker(programPollTick)
	defer t.Stop()
	// Give the server a moment to finish starting before the first poll.
	select {
	case <-ctx.Done():
		return
	case <-time.After(20 * time.Second):
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, platform := range programPlatforms {
				if !p.due(platform) {
					continue
				}
				// A failure is recorded in the poll state and retried next tick; it must
				// never take the server down.
				if err := p.pollOnce(ctx, platform); err != nil {
					log.Printf("[programs] poll %s: %v", platform, err)
				}
			}
		}
	}
}

// programPlatforms is the fixed list the poller walks. Adding a platform means a
// source in this package plus a credential reader here.
var programPlatforms = []string{programs.PlatformHackerOne, programs.PlatformHackenProof, programs.PlatformBugcrowd}

// programSource is one platform's read path: enumerate programs, then read one
// program's scope and public stats. HackerOne speaks REST+GraphQL directly;
// HackenProof reads through its MCP server.
type programSource interface {
	ListPrograms(ctx context.Context) ([]programs.Snapshot, error)
	FetchScopes(ctx context.Context, handle string) ([]programs.ScopeItem, error)
	FetchProgramStats(ctx context.Context, handle string) (*programs.ProgramStats, programs.BountyTable, error)
}

// scopeDetailSource is optional: a source whose per-program read returns more
// than scope (Bugcrowd's brief document carries policy, bounty table, state and
// launch date). applyProgram uses it instead of FetchScopes when available.
type scopeDetailSource interface {
	FetchScopesWithDetail(ctx context.Context, handle string) ([]programs.ScopeItem, programs.ScopeDetail, error)
}

// snapshotEnricher is optional: a source whose per-program fetch reveals fields
// the listing cannot know (HackenProof's title, policy and rewards live in the
// same get_program_info call as the scope). Called after FetchScopes so the
// change detection compares the enriched snapshot.
type snapshotEnricher interface {
	EnrichSnapshot(snap *programs.Snapshot) error
}

func (p *ProgramPoller) due(platform string) bool {
	st, err := p.pg.GetProgramPollState(platform)
	if err != nil {
		return false
	}
	if !st.Enabled {
		return false
	}
	if st.NextPollAt == nil {
		return true
	}
	return !time.Now().Before(*st.NextPollAt)
}

// Trigger starts one round for a platform in the background. It returns false when
// a round is already running.
func (p *ProgramPoller) Trigger(platform string) bool {
	if !p.busy.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer p.busy.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		if err := p.pollOnce(ctx, platform); err != nil {
			log.Printf("[programs] manual poll %s: %v", platform, err)
		}
	}()
	return true
}

// Busy reports whether a round is in flight.
func (p *ProgramPoller) Busy() bool { return p.busy.Load() }

// pollOnce runs one full round for a platform and records the outcome in the poll
// state. The returned error is the round failure, if any.
func (p *ProgramPoller) pollOnce(ctx context.Context, platform string) (err error) {
	st, err := p.pg.GetProgramPollState(platform)
	if err != nil {
		return err
	}
	interval := st.PollIntervalSeconds
	if interval <= 0 {
		interval = int(programPollDefaultEvery / time.Second)
	}

	started := time.Now()
	// notConfigured marks a round that did nothing because the platform has no
	// credentials. The deferred recorder below must not turn that into success: it
	// used to set last_ok=true whenever no error was returned, so Bugcrowd showed
	// "ok" next to "no credentials configured for bugcrowd".
	notConfigured := false
	st.LastStartedAt = &started
	st.LastFinishedAt = nil
	st.LastError = ""
	st.ProgramsSeen = 0
	st.ScopesSeen = 0
	st.ChangesSeen = 0
	defer func() {
		finished := time.Now()
		st.LastFinishedAt = &finished
		if notConfigured {
			ok := false
			st.LastOK = &ok
			st.LastFinishedAt = &finished
		} else if err != nil {
			st.LastError = err.Error()
			ok := false
			st.LastOK = &ok
			if delay, park := retryDelayForError(err); park {
				next := finished.Add(delay)
				st.NextPollAt = &next
			}
		} else {
			ok := true
			st.LastOK = &ok
			d := time.Duration(interval) * time.Second
			next := finished.Add(d)
			st.NextPollAt = &next
		}
		if serr := p.pg.SaveProgramPollState(st); serr != nil {
			log.Printf("[programs] saving poll state for %s: %v", platform, serr)
		}
		if err == nil && st.LastOK != nil && *st.LastOK && st.LastError == "" {
			p.notifyRoundDone(platform)
		}
	}()

	source, hint, ok, err := p.source(ctx, platform)
	if err != nil {
		return err
	}
	if !ok {
		// Not an error worth retrying every tick: park the platform until credentials
		// are saved, and make the reason visible on the Programs page.
		if platform == programs.PlatformBugcrowd {
			// Spec §6.11 asks the startup line to name the mode, unconfigured included.
			log.Printf("[programs] bugcrowd: polling not configured (no Hacker API token, no session cookie, and public_only off)")
		}
		st.LastError = "no credentials configured for " + platform
		notConfigured = true
		okFalse := false
		st.LastOK = &okFalse
		next := time.Now().Add(10 * time.Minute)
		st.NextPollAt = &next
		return nil
	}
	st.CredentialHint = hint
	if serr := p.pg.SaveProgramPollState(st); serr != nil {
		return serr
	}

	// The HackenProof source holds an MCP session; the HackerOne client has no
	// Close, so the release is behind the optional interface.
	if closer, okCast := source.(interface{ Close() }); okCast {
		defer closer.Close()
	}
	if platform == programs.PlatformBugcrowd {
		mode := "public-only"
		if c, okCast := source.(*programs.BugcrowdClient); okCast {
			switch {
			case c.APIToken != "" && c.Session != "":
				mode = "Hacker API + legacy session"
			case c.APIToken != "":
				mode = "Hacker API"
			case c.Session != "":
				mode = "session"
			}
		}
		log.Printf("[programs] bugcrowd: polling in %s mode", mode)
	}
	runErr := p.pollPlatform(ctx, source, platform, &st)
	if platform == programs.PlatformBugcrowd {
		runErr = p.reconnectBugcrowd(ctx, source, runErr)
	}
	recordCredentialExpiry(&st, source)
	return runErr
}

// reconnectBugcrowd retries a bugcrowd round once when the failed attempt ran with a session
// cookie that has since been REPLACED.
//
// A dead session otherwise parks the platform for ten minutes (retryDelayForError), which is
// right when nobody has a fresh cookie - but when one was saved while the round was running
// (another operator, a browser flow), the round failed on a stale value and the fresh one is
// sitting in settings. Reconnecting once here turns that into a normal poll instead of a park.
func (p *ProgramPoller) reconnectBugcrowd(ctx context.Context, used programSource, roundErr error) error {
	if !errors.Is(roundErr, programs.ErrBugcrowdSessionExpired) {
		return roundErr
	}
	usedClient, okCast := used.(*programs.BugcrowdClient)
	if !okCast {
		return roundErr
	}
	freshSource, _, replaced := p.bugcrowdSessionReplacement(usedClient)
	if !replaced {
		return roundErr
	}
	log.Printf("[programs] bugcrowd: the stored session cookie changed while the round ran; reconnecting once")
	defer func() {
		if closer, okCast := freshSource.(interface{ Close() }); okCast {
			closer.Close()
		}
	}()
	st, serr := p.pg.GetProgramPollState(programs.PlatformBugcrowd)
	if serr != nil {
		st = db.ProgramPollState{Platform: programs.PlatformBugcrowd, Enabled: true}
	}
	return p.pollPlatform(ctx, freshSource, programs.PlatformBugcrowd, &st)
}

// bugcrowdSessionReplacement reports whether the persisted session differs from the one a
// failed round ran with, and returns a source built on the fresh value. The bool is false when
// nothing changed (or the platform is now public-only/unconfigured), which is the signal the
// poller must NOT retry: retrying into the same dead cookie would fail the same way.
func (p *ProgramPoller) bugcrowdSessionReplacement(used *programs.BugcrowdClient) (programSource, *programs.BugcrowdClient, bool) {
	if used == nil {
		return nil, nil, false
	}
	freshSource, _, configured, err := p.bugcrowdSource()
	if err != nil || !configured {
		return nil, nil, false
	}
	freshClient, okCast := freshSource.(*programs.BugcrowdClient)
	if !okCast {
		if closer, okCast := freshSource.(interface{ Close() }); okCast {
			closer.Close()
		}
		return nil, nil, false
	}
	if freshClient.Session == "" || freshClient.Session == used.Session {
		if closer, okCast := freshSource.(interface{ Close() }); okCast {
			closer.Close()
		}
		return nil, nil, false
	}
	return freshSource, freshClient, true
}

// source builds one platform's read source plus a human hint for the poll panel.
// The boolean reports whether the platform is configured.
// platformProxy resolves the operator's proxy setting for platform traffic. A platform
// that blocks this egress can only be polled through one. OBSIDRA_PROGRAMS_PROXY_EXCLUDE
// keeps a platform that works directly (or times out through the proxy) on the direct path.
func (p *ProgramPoller) platformProxy(platform string) *url.URL {
	if p.proxyOnce == nil {
		p.proxyOnce = &sync.Once{}
	}
	p.proxyOnce.Do(func() {
		proxy, err := programs.PlatformProxyFromEnv(os.Getenv)
		if err != nil {
			log.Printf("[programs] %v", err)
			return
		}
		p.proxy = proxy
		if proxy != nil {
			log.Printf("[programs] platform requests routed through %s://%s", proxy.Scheme, proxy.Host)
		}
	})
	if p.proxy == nil {
		return nil
	}
	for _, name := range strings.Split(os.Getenv("OBSIDRA_PROGRAMS_PROXY_EXCLUDE"), ",") {
		if strings.EqualFold(strings.TrimSpace(name), platform) {
			return nil
		}
	}
	return p.proxy
}

func (p *ProgramPoller) source(ctx context.Context, platform string) (programSource, string, bool, error) {
	switch platform {
	case programs.PlatformHackerOne:
		user, token, ok := p.hackerOneCredentials()
		if !ok {
			return nil, "", false, nil
		}
		client := programs.NewHackerOneClient(user, token)
		client.Proxy = p.platformProxy(programs.PlatformHackerOne)
		return client, user, true, nil
	case programs.PlatformHackenProof:
		return p.hackenProofSource(ctx)
	case programs.PlatformBugcrowd:
		return p.bugcrowdSource()
	default:
		return nil, "", false, fmt.Errorf("unsupported program platform %q", platform)
	}
}

// bugcrowdSource builds the client from the stored Hacker API token, the
// legacy session, or the public-only switch. The API token is preferred; the
// session is optional and only supplies invitations/statistics the API does
// not expose.
func (p *ProgramPoller) bugcrowdSource() (programSource, string, bool, error) {
	apiToken, _, _ := p.pg.GetSetting(settingProgramsBugcrowdAPIToken)
	session, _, _ := p.pg.GetSetting(settingProgramsBugcrowdSession)
	label, _, _ := p.pg.GetSetting(settingProgramsBugcrowdLabel)
	publicOnly, _, _ := p.pg.GetSetting(settingProgramsBugcrowdPublicOnly)
	apiToken, session, label = strings.TrimSpace(apiToken), strings.TrimSpace(session), strings.TrimSpace(label)
	if apiToken == "" && session == "" && strings.TrimSpace(publicOnly) != "1" {
		return nil, "", false, nil
	}
	hint := label
	switch {
	case hint != "":
	case apiToken != "":
		hint = "Hacker API token"
	case session == "":
		hint = "public programs"
	default:
		hint = "session cookie"
	}
	client := programs.NewBugcrowdClient(session)
	client.APIToken = apiToken
	client.Proxy = p.platformProxy(programs.PlatformBugcrowd)
	return client, hint, true, nil
}

// scopeLimits is the per-platform scope batch and round budget: Bugcrowd is tight,
// every other platform keeps the poller's batch and the global budget.
func (p *ProgramPoller) scopeLimits(platform string) (int, time.Duration) {
	if platform == programs.PlatformBugcrowd {
		return bugcrowdScopeBatchPerPoll, bugcrowdRoundScopeBudget
	}
	if platform == programs.PlatformHackerOne {
		// HackerOne allows roughly 600 requests/hour. At a 10-minute cadence, 80 scope
		// reads per round keeps the round inside that budget (480/h plus the listing),
		// and the shorter deadline keeps one round from overrunning the next tick.
		return hackerOneScopeBatchPerPoll, hackerOneRoundScopeBudget
	}
	batch := p.scopeBatch
	if batch <= 0 {
		batch = programScopeBatchPerPoll
	}
	return batch, programRoundScopeBudget
}

// credentialExpiryReporter is optional: a source that knows when its credential
// expires reports it so the Programs page can show a countdown.
type credentialExpiryReporter interface {
	CredentialExpiry() (time.Time, bool)
}

// recordCredentialExpiry copies a source's expiry into the poll state. A source
// that cannot report one leaves the stored value alone.
func recordCredentialExpiry(st *db.ProgramPollState, src programSource) {
	if rep, ok := src.(credentialExpiryReporter); ok {
		if at, ok := rep.CredentialExpiry(); ok {
			st.CredentialExpiresAt = &at
		}
	}
}

// hackerOneCredentials reads the stored HackerOne credentials. The token is
// never returned to a client, only used to build the API client.
func (p *ProgramPoller) hackerOneCredentials() (user, token string, ok bool) {
	u, _, _ := p.pg.GetSetting(settingProgramsH1User)
	t, _, _ := p.pg.GetSetting(settingProgramsH1Token)
	user, token = strings.TrimSpace(u), strings.TrimSpace(t)
	return user, token, user != "" && token != ""
}

// pollPlatform is one platform's round: list every program, re-read the scope of the
// programs that are due, commit what changed, then recompute HuntScores.
func (p *ProgramPoller) pollPlatform(ctx context.Context, source programSource, platform string, st *db.ProgramPollState) error {
	snapshots, err := source.ListPrograms(ctx)
	if err != nil {
		return fmt.Errorf("listing programs: %w", err)
	}
	st.ProgramsSeen = len(snapshots)
	if w, ok := source.(interface{ InviteError() error }); ok {
		if ierr := w.InviteError(); ierr != nil {
			// Invitations fail open: log the degraded read, never fail the round.
			log.Printf("[programs] %s: pending invitations skipped: %v", platform, ierr)
		}
	}

	existing, err := p.pg.ProgramsByPlatform(platform)
	if err != nil {
		return fmt.Errorf("loading stored programs: %w", err)
	}
	byHandle := make(map[string]*db.BountyProgram, len(existing))
	for i := range existing {
		byHandle[existing[i].Handle] = &existing[i]
	}

	// A platform that has never been indexed, or a listing that introduces an implausible
	// number of programs at once, is a baseline: those programs are new to this instance,
	// not newly announced.
	unknown := 0
	for _, snap := range snapshots {
		if byHandle[snap.Handle] == nil {
			unknown++
		}
	}
	platformBaseline := st.BaselinedAt == nil
	baselineRound := platformBaseline || massDiscovery(unknown, len(existing))
	if !platformBaseline && baselineRound {
		log.Printf("[programs] %s: %d unknown programs appeared in one listing; treating them as a baseline, not as launches", platform, unknown)
	}

	// Insert every program identity before choosing the scope batch: the batch is chosen
	// from the store, so on the very first poll (empty table) this is what makes any
	// program eligible for a scope read at all.
	rounds := make(map[string]programRound, len(snapshots))
	for _, snap := range snapshots {
		ident := &db.BountyProgram{Platform: snap.Platform, Handle: snap.Handle, ExternalID: snap.ExternalID, Name: snap.Name, Baseline: baselineRound}
		id, isNew, err := p.pg.UpsertBountyProgram(ident)
		if err != nil {
			log.Printf("[programs] upserting %s: %v", snap.Handle, err)
			continue
		}
		round := programRound{ID: id, Created: isNew, Baseline: baselineRound}
		if prev := byHandle[snap.Handle]; prev != nil {
			round.Prev = prev
			round.Baseline = prev.Baseline
		}
		// Created rows keep round.Prev nil, per the programRound contract: a
		// synthetic zero row here made carryForward "restore" Private/Invited
		// from zeros and silently drop an invitation listing's access flags
		// (TestPollPlatformSkipsInvitedScopeRead proved the drop end-to-end).
		rounds[snap.Handle] = round
	}
	if platformBaseline && len(rounds) > 0 {
		// The first complete listing is stored: from here on a new program is news.
		if err := p.pg.SetProgramPollBaselined(platform, time.Now()); err != nil {
			log.Printf("[programs] marking %s as indexed: %v", platform, err)
		}
	}

	scopeBatch, scopeBudget := p.scopeLimits(platform)
	scopeDue := make(map[string]bool)
	if !p.skipScope {
		due, err := p.pg.ProgramsDueForScopeSync(platform, time.Now(), programs.HotRefresh, programs.WarmRefresh, programs.ColdRefresh, scopeBatch)
		if err != nil {
			return fmt.Errorf("selecting scope batch: %w", err)
		}
		for _, prog := range due {
			scopeDue[prog.Handle] = true
		}
	}

	started := time.Now()
	for _, snap := range snapshots {
		if err := ctx.Err(); err != nil {
			return err
		}
		round, ok := rounds[snap.Handle]
		if !ok {
			continue
		}
		fetch := scopeDue[snap.Handle] && !snap.Invited && time.Since(started) < scopeBudget
		if err := p.applyProgram(ctx, source, snap, round, fetch, st); err != nil {
			// One program failing must not abort the whole round; record and continue.
			log.Printf("[programs] %s: %v", snap.Handle, err)
		} else if fetch {
			p.notifyScopeUpdated(round.ID)
		}
	}

	p.recomputeScores(platform)
	return nil
}

// applyProgram reads one program and commits the result in a single transaction.
func (p *ProgramPoller) applyProgram(ctx context.Context, source programSource, snap programs.Snapshot, round programRound, fetchScope bool, st *db.ProgramPollState) error {
	now := time.Now()
	carryForward(snap.Platform, &snap, round.Prev, fetchScope)

	in := pollInput{Snap: snap, Round: round, FetchScope: fetchScope, Now: now}
	if fetchScope {
		var (
			scopes   []programs.ScopeItem
			err      error
			detail   programs.ScopeDetail
			isDetail bool
		)
		// IN-20: completeness starts UNASSERTED. It becomes true only below,
		// on a fully successful read whose source positively asserts it
		// (detail.ScopeComplete/total, or a paginated/single read that ran to
		// exhaustion with no truncation error).
		in.ScopeComplete = false
		if detailSrc, ok := source.(scopeDetailSource); ok {
			isDetail = true
			scopes, detail, err = detailSrc.FetchScopesWithDetail(ctx, snap.Handle)
			if err == nil {
				// The brief document is the only source of these fields for this
				// platform; apply before change detection so a real read is compared.
				if detail.PolicyFetched || detail.Policy != "" {
					in.Snap.Policy = detail.Policy
				}
				in.Snap.SubmissionState = detail.SubmissionState
				if detail.OpenScope != nil {
					in.Snap.OpenScope = *detail.OpenScope
				}
				in.Snap.StartedAcceptingAt = detail.StartedAcceptingAt
				if detail.OffersBounties != nil {
					in.Snap.OffersBounties = *detail.OffersBounties
				}
				in.TableFetched = detail.BountyFetched
				if detail.BountyFetched {
					in.Snap.BountyTable = detail.BountyTable
				}
				if detail.LastChangedAt != nil {
					in.PlatformChangedAt = *detail.LastChangedAt
				}
			}
		} else {
			scopes, err = source.FetchScopes(ctx, snap.Handle)
		}
		if errors.Is(err, programs.ErrScopeListingTruncated) {
			// HackerOne stops structured-scope listings at 9999 records. Keep the pages
			// already read, but never claim a new or removed asset from a partial list.
			// ScopeComplete stays false (IN-20): a truncated read asserts nothing.
			log.Printf("[programs] %s: scope listing truncated by the platform; keeping unlisted entries", snap.Handle)
		} else if errors.Is(err, programs.ErrScopeUnavailable) {
			// Unreadable documents (terms gate, moved shard, 404) must not be retried
			// every round while they starve the rest of the batch.
			if serr := p.pg.SetProgramScopeError(round.ID, now.Add(programScopeErrorBackoff)); serr != nil {
				log.Printf("[programs] %s: recording unavailable scope: %v", snap.Handle, serr)
			}
			return fmt.Errorf("fetching scope: %w", err)
		} else if err != nil {
			return fmt.Errorf("fetching scope: %w", err)
		}
		// The read fully succeeded. Assert completeness positively (IN-20):
		// a detail source must say so itself (with its total); a plain source
		// asserts it by having paged/read to exhaustion without error —
		// truncated reads returned ErrScopeListingTruncated above and never
		// reach here with the flag set.
		if !errors.Is(err, programs.ErrScopeListingTruncated) {
			if isDetail {
				if detail.ScopeComplete {
					in.ScopeComplete = true
					in.ScopeTotal = detail.ScopeTotal
					if in.ScopeTotal != nil && *in.ScopeTotal != len(scopes) {
						in.ScopeComplete = false
						log.Printf("[programs] %s: scope total %d != read %d items; treating listing as incomplete", snap.Handle, *in.ScopeTotal, len(scopes))
					}
				}
			} else {
				in.ScopeComplete = true
			}
		}
		if cerr := p.pg.ClearProgramScopeError(round.ID); cerr != nil {
			log.Printf("[programs] %s: clearing scope backoff: %v", snap.Handle, cerr)
		}
		in.Scopes = scopes
		st.ScopesSeen += len(scopes)
		// A platform that reports no program-level change date often still reports one per
		// asset (HackerOne's structured_scopes.updated_at). The newest of those is the
		// program's last change, and it is what the UI shows instead of "no change
		// recorded" next to assets it just dated.
		for _, item := range scopes {
			if item.UpdatedAt.After(in.PlatformChangedAt) {
				in.PlatformChangedAt = item.UpdatedAt
			}
		}

		// HackenProof's listing cannot know the title, policy, rewards or state: they
		// arrive with the per-program read, before change detection runs.
		if en, ok := source.(snapshotEnricher); ok {
			if err := en.EnrichSnapshot(&in.Snap); err != nil {
				log.Printf("[programs] enriching %s: %v", snap.Handle, err)
			}
		}

		if statsDue(in.Snap.Platform, round.Prev, now) {
			stats, table, err := source.FetchProgramStats(ctx, snap.Handle)
			if err != nil {
				// Stats are an enhancement, not a poll requirement.
				log.Printf("[programs] stats for %s: %v", snap.Handle, err)
			} else {
				in.Snap.Stats = stats
				in.StatsFetched = stats != nil
				if len(table.Rows) > 0 {
					in.Snap.BountyTable = table
				}
			}
		}

		rows, err := p.pg.ListProgramScope(round.ID, true)
		if err != nil {
			return fmt.Errorf("loading stored scope: %w", err)
		}
		in.Stored = rows
		if bc, ok := source.(*programs.BugcrowdClient); ok && strings.TrimSpace(bc.APIToken) != "" {
			in.Scopes = programs.ReconcileBugcrowdAPIScopes(in.Scopes, storedScopes(rows))
		}
	}

	out := planProgramPoll(in)
	res, err := p.pg.CommitProgramPoll(ctx, out.Commit)
	if err != nil {
		return fmt.Errorf("committing read: %w", err)
	}
	// Only real news counts as a change: baseline anchors are bookkeeping.
	if res.EventsWritten > 0 {
		for _, ev := range out.Commit.Events {
			if !ev.Baseline {
				st.ChangesSeen++
			}
		}
	}

	if in.StatsFetched && in.Snap.Stats != nil && statsChanged(round.Prev, in.Snap.Stats) {
		if err := p.pg.SaveProgramStatsPoint(round.ID, programJSON(in.Snap.Stats)); err != nil {
			log.Printf("[programs] saving stats point for %s: %v", snap.Handle, err)
		}
	}
	return nil
}

// statsDue reports whether the heavy public stats call should run: never read, or
// older than programStatsStaleAfter, or the bounty table is still unknown.
// Bugcrowd's document read is the authority on its bounty table, so an empty table
// is a fetched answer there, not "unknown"; without the distinction a VDP would
// cost one /statistics request per scope refresh forever.
func statsDue(platform string, prev *db.BountyProgram, now time.Time) bool {
	if prev == nil || prev.StatsCapturedAt == nil {
		return true
	}
	if platform == programs.PlatformBugcrowd {
		return now.Sub(*prev.StatsCapturedAt) >= programStatsStaleAfter
	}
	if len(prev.BountyTable) == 0 {
		return true
	}
	return now.Sub(*prev.StatsCapturedAt) >= programStatsStaleAfter
}

// retryDelayForError is how long a failed round waits before the next attempt when
// the error says the platform itself needs a pause. Retrying into a WAF block
// extends it, and a dead session keeps answering the public listing, so both get a
// real backoff instead of the plain tick.
func retryDelayForError(err error) (time.Duration, bool) {
	switch {
	case err == nil:
		return 0, false
	case errors.Is(err, programs.ErrBugcrowdBlocked):
		return time.Hour, true
	case errors.Is(err, programs.ErrBugcrowdSessionExpired), errors.Is(err, programs.ErrBugcrowdAPIAuth):
		return 10 * time.Minute, true
	case errors.Is(err, programs.ErrBugcrowdAPIRateLimited):
		return 5 * time.Minute, true
	case isNetworkBlock(err):
		// Dial timeouts and refused connections to a platform that is up for everyone
		// else mean our egress is being blocked. Retrying on the normal cadence only
		// deepens it, so park the platform for a while and let the block expire.
		return 45 * time.Minute, true
	default:
		return 0, false
	}
}

// isNetworkBlock reports an egress-level failure rather than a response from the
// platform: the request never got an HTTP status.
func isNetworkBlock(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"i/o timeout", "dial tcp", "connection refused", "no route to host", "tls handshake timeout",
		// A connection dropped mid-handshake or mid-response: the platform (or its CDN)
		// is refusing our egress rather than answering, which is the same situation as a
		// timeout and must not be retried on the normal cadence.
		"unexpected eof", "eof", "connection reset by peer", "broken pipe",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// recomputeScores refreshes the stored HuntScore of every program on a platform.
// The board endpoint recomputes too, so a stale stored score only affects sorting
// between polls.
func (p *ProgramPoller) recomputeScores(platform string) {
	rows, err := p.pg.ProgramBoard(platform, time.Now().Add(-7*24*time.Hour), 0)
	if err != nil {
		log.Printf("[programs] loading board for scores: %v", err)
		return
	}
	medians := computeBaseline(rows)
	for _, row := range rows {
		in := scoreInputForRow(row, medians)
		score := programs.ComputeScore(in)
		if err := p.pg.SetProgramHuntScore(row.ID, score.Value, programJSON(score.Factors)); err != nil {
			log.Printf("[programs] saving score for %s: %v", row.Handle, err)
		}
	}
}

// scoreBaseline is the platform comparison point for a relative score: the median
// fresh-scope count among programs that have any, and the median average bounty across
// the platform. Programs with nothing new are left out of the first: once freshness is
// truthful most programs have none, so a median over all of them is 0 and the relative
// grading would never apply.
type scoreBaseline struct {
	medianFresh  float64
	medianBounty float64
}

// computeBaseline takes the medians in one pass over the platform board.
func computeBaseline(rows []db.ProgramBoardRow) scoreBaseline {
	fresh := make([]float64, 0, len(rows))
	bounty := make([]float64, 0, len(rows))
	for _, row := range rows {
		if row.FreshScope > 0 {
			fresh = append(fresh, float64(row.FreshScope))
		}
		avg := 0.0
		if len(row.Stats) > 0 {
			var stats programs.ProgramStats
			if err := json.Unmarshal(row.Stats, &stats); err == nil {
				avg = stats.AverageBountyUpper
			}
		}
		if avg > 0 {
			bounty = append(bounty, avg)
		}
	}
	return scoreBaseline{medianFresh: median(fresh), medianBounty: median(bounty)}
}

func median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := make([]float64, len(values))
	copy(sorted, values)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	if len(sorted)%2 == 1 {
		return sorted[mid]
	}
	return (sorted[mid-1] + sorted[mid]) / 2
}

// scoreInputForRow adapts a board row to the score input.
func scoreInputForRow(row db.ProgramBoardRow, baseline scoreBaseline) programs.ScoreInput {
	stats := programs.ProgramStats{}
	if len(row.Stats) > 0 {
		_ = json.Unmarshal(row.Stats, &stats)
	}
	return programs.ScoreInput{
		Platform:                 row.Platform,
		FreshScope:               row.FreshScope,
		FreshBountyScope:         row.FreshBountyScope,
		TotalScope:               row.TotalScope,
		OffersBounties:           row.OffersBounties,
		OpenScope:                row.OpenScope,
		SubmissionState:          row.SubmissionState,
		AverageBounty:            stats.AverageBountyUpper,
		FirstResponseDays:        stats.FirstResponseDays,
		BountyTimeDays:           stats.BountyTimeDays,
		Competitiveness:          stats.Competitiveness,
		ResponseEfficiencyPct:    stats.ResponseEfficiencyPct,
		PlatformMedianFreshScope: baseline.medianFresh,
		PlatformMedianAvgBounty:  baseline.medianBounty,
	}
}

// sampleInputsToSnapshots converts stored rows to the snapshot shape used by the
// diff, so a program row can act as the previous state.
func snapshotFromRow(p db.BountyProgram) *programs.Snapshot {
	snap := &programs.Snapshot{
		Platform:        p.Platform,
		ExternalID:      p.ExternalID,
		Handle:          p.Handle,
		Name:            p.Name,
		State:           p.State,
		SubmissionState: p.SubmissionState,
		OffersBounties:  p.OffersBounties,
		OpenScope:       p.OpenScope,
		Private:         p.Private,
		Invited:         p.Invited,
		Policy:          p.Policy,
	}
	if p.StartedAcceptingAt != nil {
		t := *p.StartedAcceptingAt
		snap.StartedAcceptingAt = &t
	}
	if len(p.BountyTable) > 0 {
		_ = json.Unmarshal(p.BountyTable, &snap.BountyTable)
	}
	if len(p.Stats) > 0 {
		var stats programs.ProgramStats
		if err := json.Unmarshal(p.Stats, &stats); err == nil {
			snap.Stats = &stats
		}
	}
	return snap
}

func statsChanged(prev *db.BountyProgram, next *programs.ProgramStats) bool {
	if prev == nil || len(prev.Stats) == 0 {
		return true
	}
	var old programs.ProgramStats
	if err := json.Unmarshal(prev.Stats, &old); err != nil {
		return true
	}
	// CapturedAt changes every read, so compare the measures only.
	a, b := old, *next
	a.CapturedAt, b.CapturedAt = time.Time{}, time.Time{}
	return !reflect.DeepEqual(a, b)
}

func hashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func programJSON(v any) json.RawMessage {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	// PostgreSQL rejects a NUL character inside jsonb ("unsupported Unicode
	// escape sequence"), and platform scope text occasionally carries one, which
	// used to drop the whole history event. Valid JSON can only spell it as the
	// \
	// u0000 escape, so removing that sequence is safe.
	b = bytes.ReplaceAll(b, []byte(`\u0000`), nil)
	return b
}

// RefreshProgram re-reads one program's scope outside the poll cadence: the same work a
// round does for that program, without waiting for its turn in the scope batch. The
// operator needs this when a single program is the one being looked at (the hunt board
// card) and its stored scope is older than the platform's.
func (p *ProgramPoller) RefreshProgram(ctx context.Context, platform, handle string) error {
	if !p.busy.CompareAndSwap(false, true) {
		return errors.New("a poll is already running")
	}
	defer p.busy.Store(false)

	row, err := p.pg.GetBountyProgramByHandle(platform, handle)
	if err != nil {
		return err
	}
	if row == nil {
		return fmt.Errorf("program %s/%s is not tracked", platform, handle)
	}
	source, _, ok, err := p.source(ctx, platform)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s has no credentials configured", platform)
	}
	if closer, okCast := source.(interface{ Close() }); okCast {
		defer closer.Close()
	}
	snap := snapshotFromRow(*row)
	round := programRound{ID: row.ID, Prev: row, Baseline: row.Baseline}
	st := &db.ProgramPollState{Platform: platform}
	if err := p.applyProgram(ctx, source, *snap, round, true, st); err != nil {
		return err
	}
	// Synchronous for an explicit single-program refresh: the caller's next read (the
	// New-task dialog included) must see the fresh scope, not the link-time snapshot.
	if fn := p.scopeUpdated.Load(); fn != nil {
		(*fn)(row.ID)
	}
	p.recomputeScores(platform)
	return nil
}

// BackfillScopeDates dates scope that was stored before its platform's history was read,
// using one changelog request per program instead of a full scope re-read. Only programs
// whose newest brief version predates the window are dated: a program that changed inside
// the window needs its scope re-read to know which assets are new, and a round will do that.
// Returns how many programs and rows it dated.
func (p *ProgramPoller) BackfillScopeDates(ctx context.Context, platform string, limit int, window time.Duration) (programsDated, rowsDated int, err error) {
	source, _, ok, serr := p.source(ctx, platform)
	if serr != nil {
		return 0, 0, serr
	}
	if !ok {
		return 0, 0, fmt.Errorf("%s has no credentials configured", platform)
	}
	reader, ok := source.(interface {
		NewestVersionDate(ctx context.Context, handle string) (time.Time, error)
	})
	if !ok {
		return 0, 0, fmt.Errorf("%s does not publish a version history", platform)
	}
	if closer, okCast := source.(interface{ Close() }); okCast {
		defer closer.Close()
	}
	candidates, err := p.pg.ProgramsWithUndatedScope(platform, limit)
	if err != nil {
		return 0, 0, err
	}
	cutoff := time.Now().Add(-window)
	for _, program := range candidates {
		if ctx.Err() != nil {
			return programsDated, rowsDated, ctx.Err()
		}
		at, derr := reader.NewestVersionDate(ctx, program.Handle)
		if derr != nil {
			log.Printf("[programs] backfill %s: %v", program.Handle, derr)
			continue
		}
		if at.After(cutoff) {
			continue // changed inside the window: needs a scope re-read, not a bound
		}
		n, derr := p.pg.DateUndatedScope(program.ID, at, programs.AddedHistoryBound)
		if derr != nil {
			log.Printf("[programs] backfill %s: %v", program.Handle, derr)
			continue
		}
		programsDated++
		rowsDated += int(n)
		// The platform's own newest version is also this program's last change.
		when := at
		if uerr := p.pg.UpdateProgramAfterPoll(program.ID, db.ProgramPollUpdate{
			ExternalID: program.ExternalID, Name: program.Name, State: program.State,
			SubmissionState: program.SubmissionState, OffersBounties: program.OffersBounties,
			OpenScope: program.OpenScope, Private: program.Private, Invited: program.Invited,
			Policy: program.Policy, PolicyHash: hashText(program.Policy), PlatformChangedAt: &when,
		}); uerr != nil {
			log.Printf("[programs] backfill %s: recording last change: %v", program.Handle, uerr)
		}
	}
	return programsDated, rowsDated, nil
}
