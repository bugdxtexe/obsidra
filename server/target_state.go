package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/requestpolicy"
)

// Target lifecycle state.
//
// A live target is a stateful system that can reset under a run: lab instances wipe,
// staging deploys restart, and accounts/fixtures created minutes ago are gone. Measured
// on a real run (Tarnblisset 1980): the instance emitted 242 x HTTP 503 "Your instance is
// still starting" at 10:09, wiped every account, and the engine kept hunting for another
// 25 minutes, producing 15 meaningless "clean negative" facts that later closed three
// capture goals as exhausted. This monitor makes the reset an observable fact instead of
// an invisible corruption: every generation of target state is an epoch, and pre-epoch
// evidence can never prove a goal again.

const (
	targetProbeInterval = 60 * time.Second
	targetProbeTimeout  = 12 * time.Second
)

// targetState classes.
const (
	targetHealthy  = "healthy"
	targetStarting = "starting"
	targetStopped  = "stopped"
	targetUnknown  = "unknown"
)

// startTargetStateMonitor launches the per-task target probe once (idempotent).
func (e *Engine) startTargetStateMonitor(ctx context.Context, t *Task) {
	if t == nil || e == nil {
		return
	}
	// SV-8: check deleting BEFORE claiming the one-shot slot, mirroring
	// startDeadlineCoordinator. Claiming first burned the slot forever when
	// the first call raced a delete that was later aborted.
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.targetStateStarted.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) { e.targetStateLoop(loopCtx, t) })
}

// targetStateLoop probes until the task is terminal. A short initial delay keeps the
// probe out of the startup restore path.
func (e *Engine) targetStateLoop(ctx context.Context, t *Task) {
	if sleepCtx(ctx, 20*time.Second) {
		return
	}
	ticker := time.NewTicker(targetProbeInterval)
	defer ticker.Stop()
	host := ""
	for {
		if e.m != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		host = e.targetStateTick(ctx, t, host, e.probeTargetState)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// targetStateTick runs one monitor cycle and returns the host to remember for the
// next one. It never probes a paused task: pausing an engagement means "stop
// touching the target", and Engine.Pause deliberately keeps the task's routine
// goroutines alive for the resume path, so the monitor itself has to honour pause
// here. Before this guard every paused task kept issuing GET https://<host>/ every
// 60s through the capture proxy (measured live: nine paused engagements probing
// real bug-bounty targets while zero intents were running) — unsolicited traffic,
// a policy exposure, and a traffic-index write per probe.
//
// The host stays resolved while paused so a one-minute resume probes immediately
// instead of waiting for a later scope read.
func (e *Engine) targetStateTick(ctx context.Context, t *Task, host string, probe func(context.Context, *Task, string)) string {
	if t == nil || e == nil {
		return host
	}
	// Resolve lazily every cycle: the scope is often declared by the planner's
	// first round (or the operator) AFTER the task started, and a monitor that
	// captured an empty host at startup would never probe at all.
	if host == "" {
		host = e.primaryTargetHost(t)
	}
	if host == "" || !e.targetStateProbeAllowed(t) {
		return host
	}
	probe(ctx, t, host)
	return host
}

// targetStateProbeAllowed reports whether this task may contact its target right
// now: never while user-paused, and never once the status is terminal.
func (e *Engine) targetStateProbeAllowed(t *Task) bool {
	if t == nil || e == nil {
		return false
	}
	if e.IsPaused(t.ID) {
		return false
	}
	return e.m == nil || !isTerminalStatus(e.m.TaskStatus(t.ID))
}

// primaryTargetHost returns the exact host to probe: the first declared subdomain, else
// the first root domain (probed as "https://<root>/").
func (e *Engine) primaryTargetHost(t *Task) string {
	if e == nil || e.m == nil {
		return ""
	}
	as := e.m.Assets()
	if as == nil || t == nil {
		return ""
	}
	taskID, err := parseTaskID(t.ID)
	if err != nil || taskID <= 0 {
		return ""
	}
	scopes, err := as.ListTaskScope(taskID)
	if err != nil {
		return ""
	}
	var root string
	for _, sc := range scopes {
		d := strings.TrimSuffix(strings.TrimSpace(sc.Domain), ".")
		if d == "" || strings.ContainsAny(d, " *") {
			continue
		}
		switch sc.Kind {
		case "subdomain", "dependency":
			return d
		case "root_domain":
			if root == "" {
				root = d
			}
		}
	}
	return root
}

// probeTargetState classifies one probe and records an epoch transition.
func (e *Engine) probeTargetState(ctx context.Context, t *Task, host string) {
	ctx, cancel := context.WithTimeout(ctx, targetProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", requestpolicy.ResolveAssessmentUserAgent(""))
	transport := &http.Transport{
		// The instance's certificate (including the capture proxy's MITM CA) is
		// irrelevant to lifecycle detection.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	// Probe through the SAME egress the agents use. Targets on this platform are
	// reached through the capture proxy, so a direct probe fails with a connection
	// error and lifecycle detection would never fire. A task-specific proxy (jump
	// host / egress pool) wins when one is configured; otherwise the instance-wide
	// capture proxy is used.
	proxyAddr := ""
	if taskIDNum, perr := parseTaskID(t.ID); perr == nil && taskIDNum > 0 {
		if addr, _, ok := e.m.TaskProxy(taskIDNum); ok {
			proxyAddr = addr
		}
	}
	if proxyAddr == "" && e.m != nil {
		proxyAddr = e.m.ProxyAddr()
		if proxyAddr != "" && !strings.Contains(proxyAddr, "://") {
			proxyAddr = "http://" + proxyAddr
		}
	}
	if proxyAddr != "" {
		if u, uerr := url.Parse(proxyAddr); uerr == nil && u.Scheme != "" && u.Host != "" {
			transport.Proxy = http.ProxyURL(u)
		}
	}
	client := &http.Client{
		Timeout:       targetProbeTimeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	state := targetUnknown
	detail := ""
	if err != nil {
		state = targetUnknown
		detail = err.Error()
	} else {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		resp.Body.Close()
		state, detail = classifyTargetProbe(resp.StatusCode, string(body))
	}

	prev := targetHealthy
	if v, ok := e.targetState.Load(t.ID); ok {
		prev, _ = v.(string)
	} else {
		e.targetState.Store(t.ID, state)
		// A task whose FIRST observation is already a wiped/stopped target is not
		// starting clean: the state it was created against is gone. Record epoch 1 so
		// the planner is told instead of silently hunting a dead instance.
		if state == targetStarting || state == targetStopped {
			log.Printf("[target-state] task %s %s: first probe already %s (%s)", t.ID, host, state, detail)
			e.recordTargetEpoch(t, host, state, detail)
		}
		return
	}
	if state == prev {
		return
	}
	e.targetState.Store(t.ID, state)
	log.Printf("[target-state] task %s %s: %s -> %s (%s)", t.ID, host, prev, state, detail)

	switch state {
	case targetStarting, targetStopped:
		if prev == targetHealthy || prev == targetUnknown {
			e.recordTargetEpoch(t, host, state, detail)
		}
	}
}

// recordTargetEpoch writes the epoch-change fact and a planner hint that invalidates
// pre-reset evidence.
func (e *Engine) recordTargetEpoch(t *Task, host, state, detail string) {
	if t == nil || t.Store == nil {
		return
	}
	var epoch int64 = 1
	if v, ok := e.targetEpoch.Load(t.ID); ok {
		if n, ok := v.(int64); ok {
			epoch = n + 1
		}
	}
	e.targetEpoch.Store(t.ID, epoch)
	verb := "reset and wiped its state"
	if state == targetStopped {
		verb = "stopped"
	}
	summary := fmt.Sprintf("Target epoch %2d: the instance at %s %s at %s (%s). Accounts, sessions, seeded fixtures and case data created before this point are gone; clean-negative facts and surface verdicts recorded before this epoch are stale and cannot prove a goal.",
		epoch, host, verb, time.Now().UTC().Format(time.RFC3339), detail)
	payload := map[string]any{
		"summary":      summary,
		"detail":       "Detected by the engine's own target-state probe (GET https://" + host + "/ every 60s), not by model inference.",
		"confidence":   "observed",
		"target_epoch": epoch,
		"host":         host,
		"state":        state,
	}
	if _, err := t.Store.AddNode(db.KindFact, payload, 0, "confirmed", "system", nil); err != nil {
		log.Printf("[target-state] task %s epoch fact: %v", t.ID, err)
		return
	}
	hint := map[string]any{"text": fmt.Sprintf("TARGET EPOCH %d (%s): the target reset. Everything you learned about *state* before this point (accounts, sessions, seeded tenants, fixture contents, 'no flag found' sweeps) is stale. Re-register, re-verify the seeded fixtures named in the goal, and never use a pre-reset fact as evidence that the surface is exhausted.", epoch, host)}
	if _, err := t.Store.AddNode(db.KindHint, hint, 0, "active", "system", nil); err != nil {
		log.Printf("[target-state] task %s epoch hint: %v", t.ID, err)
	}
}

// latestTargetEpochFact returns the newest epoch fact for a task (0 = none).
func latestTargetEpochFact(ts *db.ExplorationStore) (id int64, summary string) {
	if ts == nil {
		return 0, ""
	}
	facts, err := ts.ListByKind(db.KindFact, 200)
	if err != nil {
		return 0, ""
	}
	for _, n := range facts { // newest first
		var p map[string]any
		if jsonUnmarshalNode(n.Payload, &p) != nil {
			continue
		}
		if _, ok := p["target_epoch"]; ok {
			s, _ := p["summary"].(string)
			return n.ID, s
		}
	}
	return 0, ""
}

// jsonUnmarshalNode is a tiny indirection so tests can stub node payload decoding.
func jsonUnmarshalNode(raw json.RawMessage, v any) error { return json.Unmarshal(raw, v) }

// classifyTargetProbe maps one HTTP probe onto a target-state class. It is the pure
// core of the epoch monitor: a 410 means the instance is gone, a 503 carrying the
// instance's own "still starting" page means it is restarting (state wiped), and any
// 2xx/3xx answers means it is serving normally.
func classifyTargetProbe(status int, body string) (state, detail string) {
	lower := strings.ToLower(body)
	switch {
	case status == http.StatusGone:
		return targetStopped, fmt.Sprintf("HTTP %d (instance stopped)", status)
	case status == http.StatusServiceUnavailable && strings.Contains(lower, "still starting"):
		return targetStarting, fmt.Sprintf("HTTP %d with the instance restart page", status)
	case status == http.StatusServiceUnavailable:
		return targetUnknown, fmt.Sprintf("HTTP %d", status)
	case status >= 200 && status < 400:
		return targetHealthy, fmt.Sprintf("HTTP %d", status)
	default:
		return targetUnknown, fmt.Sprintf("HTTP %d", status)
	}
}
