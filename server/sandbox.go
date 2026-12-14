package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"obsidra/agent"
	"obsidra/db"
	"obsidra/sandbox"
)

// SandboxClient is the subset of *sandbox.Client used by the panel server.
type SandboxClient interface {
	Health(ctx context.Context) (sandbox.HealthResponse, error)
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
	Kill(ctx context.Context, taskID string) (sandbox.KillResponse, error)
	Delete(ctx context.Context, taskID string) (sandbox.DeleteResponse, error)
}

// initSandbox wires the Obsidra sandbox runner client from the environment
// (OBSIDRA_SANDBOX, OBSIDRA_RUNNER_URL, OBSIDRA_RUNNER_TOKEN; see
// sandbox.PanelConfigFromEnv). Default mode is off and byte-identical:
// no executor is installed and every caller below is a no-op. In docker
// mode the agent package's process-wide executor routes worker/planner/
// main/chat Bash through the runner, and task admission refuses to start a
// task while the runner is unreachable (checkSandboxReady).
func (s *Server) initSandbox() {
	cfg, err := sandbox.PanelConfigFromEnv()
	if err != nil {
		// A misspelled mode must not silently look like a healthy off
		// deployment, but it also must not brick the panel boot that
		// existing off-mode installs rely on: log loudly and stay off.
		log.Printf("[sandbox] ERROR: %v — sandbox disabled (set OBSIDRA_SANDBOX=off or =docker)", err)
		s.sandboxMode = sandbox.ModeOff
		return
	}
	s.sandboxMode = cfg.Mode
	if cfg.Mode != sandbox.ModeDocker {
		return
	}
	client := sandbox.NewClient(cfg.RunnerURL, cfg.RunnerToken)
	s.sandboxClient = client
	agent.SetSandboxExecutor(&agent.SandboxExecutor{
		Mode:          sandbox.ModeDocker,
		Runner:        client,
		PolicyFor:     s.taskSandboxPolicyFor,
		TaskDirFor:    func(taskID int64) string { return filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10)) },
		OnUnavailable: s.pauseTaskForSandboxFailure,
		CaptureCACert: s.m.ProxyCACert,
		CaptureToken:  s.m.ProxyCaptureToken,
	})
	log.Printf("[sandbox] docker mode enabled: runner at %s (agent Bash executes only inside per-task worker containers)", cfg.RunnerURL)
}

// sandboxRequired reports whether this panel runs agent commands in docker
// sandbox mode.
func (s *Server) sandboxRequired() bool {
	return s.sandboxMode == sandbox.ModeDocker
}

// pauseTaskForSandboxFailure shares the engine pause transition so runtime,
// UI and persisted pause state agree. The task's commands already failed
// closed in the agent tool; this stops the rest of the run from burning LLM
// turns against a dead runner. Deletion/terminal guards still apply inside
// the engine pause path.
func (s *Server) pauseTaskForSandboxFailure(taskID string, runnerErr error) {
	if _, ok := s.m.Task(taskID); !ok {
		return
	}
	log.Printf("[sandbox] runner unavailable for task %s (%v): pausing task (no local fallback)", taskID, runnerErr)
	s.engine.Pause(taskID, agent.Causef("sandbox_unavailable", "sandbox runner unavailable; task paused",
		"the sandbox runner (OBSIDRA_SANDBOX=docker) could not be reached, so no command ran locally; the task paused instead of executing unconfined and resumes once the runner is healthy: %v", runnerErr))
}

// sandboxHealthTTL bounds how stale a cached runner health probe may be.
// Admission runs under the concurrency lock, so the probe result is cached
// and probed at most once per TTL instead of one network call per task.
const sandboxHealthTTL = 5 * time.Second

// checkSandboxReady verifies obsidra-runner is reachable and connected to
// Docker. In off mode it always passes. The result is cached for
// sandboxHealthTTL; a failed probe is re-tried on the next expiry so a
// recovered runner admits queued tasks without a panel restart.
func (s *Server) checkSandboxReady(ctx context.Context) error {
	if !s.sandboxRequired() {
		return nil
	}
	if s.sandboxClient == nil {
		return fmt.Errorf("%w: OBSIDRA_SANDBOX=docker but no runner client is configured (set OBSIDRA_RUNNER_URL and OBSIDRA_RUNNER_TOKEN)", sandbox.ErrRunnerUnavailable)
	}
	s.sandboxHealthMu.Lock()
	defer s.sandboxHealthMu.Unlock()
	if s.sandboxHealthErr != nil || s.sandboxHealthOK {
		if !s.sandboxHealthAt.IsZero() && time.Since(s.sandboxHealthAt) < sandboxHealthTTL {
			if s.sandboxHealthErr != nil {
				return s.sandboxHealthErr
			}
			return nil
		}
	}
	hctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(hctx)
	s.sandboxHealthAt = time.Now()
	if err != nil {
		s.sandboxHealthOK = false
		s.sandboxHealthErr = fmt.Errorf("cannot start task: sandbox runner unavailable (%w)", err)
		return s.sandboxHealthErr
	}
	if !h.OK || !h.Docker {
		s.sandboxHealthOK = false
		s.sandboxHealthErr = fmt.Errorf("cannot start task: %w (health ok=%v docker=%v)", sandbox.ErrDockerUnavailable, h.OK, h.Docker)
		return s.sandboxHealthErr
	}
	s.sandboxHealthOK = true
	s.sandboxHealthErr = nil
	return nil
}

// sandboxGate is the admission gate's view of checkSandboxReady: blocked=true
// with a human-readable reason when docker mode is on but the runner cannot
// take work. Off mode never blocks.
func (s *Server) sandboxGate() (blocked bool, reason string) {
	if !s.sandboxRequired() {
		return false, ""
	}
	if err := s.checkSandboxReady(context.Background()); err != nil {
		return true, err.Error()
	}
	return false, ""
}

// releaseTaskSandbox stops the task's worker/proxy containers and removes its
// per-task network. A failure is returned so task deletion can refuse and be
// retried rather than stranding containers whose files are about to vanish.
func (s *Server) releaseTaskSandbox(ctx context.Context, taskID string) error {
	if !s.sandboxRequired() {
		return nil
	}
	if s.sandboxClient == nil {
		log.Printf("[sandbox] WARNING: release task %s sandbox: no runner client — proceeding with delete; any stranded containers are label-recovered when a runner next starts", taskID)
		return nil
	}
	// Runner unreachable: nothing can be released right now, and refusing
	// the delete would wedge task lifecycle on infrastructure that may not
	// exist in this deployment (e.g. CI without the sandbox overlay). The
	// runner recovers managed containers by label on startup, so proceeding
	// is safe; a REACHABLE runner returning an error still refuses (below),
	// since that can strand live containers whose files are about to vanish.
	hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
	_, herr := s.sandboxClient.Health(hctx)
	hcancel()
	if herr != nil && sandbox.IsUnavailable(herr) {
		log.Printf("[sandbox] WARNING: release task %s sandbox: runner unreachable (%v) — proceeding with delete; orphans label-recovered on runner start", taskID, herr)
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if _, err := s.sandboxClient.Delete(ctx, taskID); err != nil && !errors.Is(err, sandbox.ErrNotFound) {
		return fmt.Errorf("release task %s sandbox: %w", taskID, err)
	}
	return nil
}

// taskSandboxPolicyFor resolves one task's current sandbox egress policy from
// the panel stores. It runs on every sandbox exec, so scope approvals,
// revocations, exclusions and block-rule edits apply mid-run. Any read or
// validation failure is an error (fail closed: no partial grants), mirroring
// ARTEX's taskSandboxRunInfoChecked.
func (s *Server) taskSandboxPolicyFor(ctx context.Context, taskID int64) ([]string, []string, []sandbox.DenyRule, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, nil, nil, errors.New("sandbox policy unavailable: no database")
	}
	if taskID <= 0 {
		return nil, nil, nil, fmt.Errorf("sandbox policy unavailable: invalid task id %d", taskID)
	}
	assets := s.m.Assets()
	scope, err := assets.ListTaskScope(taskID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sandbox policy unavailable: read task scope: %w", err)
	}
	in := sandboxPolicyInputs{Scope: scope}
	seenCompany := map[int64]bool{}
	for _, row := range scope {
		if row.Kind == "company" && row.CompanyID != nil && *row.CompanyID > 0 && !seenCompany[*row.CompanyID] {
			seenCompany[*row.CompanyID] = true
			rules, err := s.m.PG().Companies().GetScope(*row.CompanyID)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("sandbox policy unavailable: read company scope: %w", err)
			}
			in.CompanyRules = append(in.CompanyRules, rules...)
		}
	}
	exclusions, err := listTaskScopeExclusionDomains(ctx, s.m.pg, taskID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sandbox policy unavailable: read scope exclusions: %w", err)
	}
	in.Exclusions = exclusions
	assetDomains, assetCIDRs, aerr := s.taskAssetEgressHosts(ctx, taskID)
	if aerr != nil {
		return nil, nil, nil, fmt.Errorf("sandbox policy unavailable: read task assets: %w", aerr)
	}
	in.AssetDomains, in.AssetCIDRs = assetDomains, assetCIDRs
	block, allow, err := assets.TaskInterceptRulesSplit(taskID)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sandbox policy unavailable: read task intercept rules: %w", err)
	}
	in.TaskBlock, in.TaskAllow = block, allow
	global, err := s.m.pg.ListAssetInterceptRules()
	if err != nil {
		log.Printf("[sandbox] task %d: read global block rules: %v", taskID, err)
		return nil, nil, nil, fmt.Errorf("sandbox policy unavailable: read global block rules: %w", err)
	}
	in.GlobalBlock = global
	domains, cidrs, deny, ignored, err := buildSandboxPolicy(in)
	if err != nil {
		return nil, nil, nil, err
	}
	if ignored > 0 {
		log.Printf("[sandbox] task %d: %d block rule(s) have no network-layer equivalent; target gate still enforces them", taskID, ignored)
	}
	return domains, cidrs, deny, nil
}

// listTaskScopeExclusionDomains reads the guard exclusion domains of a task
// (task_scope_exclusion). There is no AssetStore list accessor, and the store
// is the panel's own table, so the query lives here.
func listTaskScopeExclusionDomains(ctx context.Context, pg *db.DB, taskID int64) ([]string, error) {
	rows, err := pg.QueryContext(ctx, `SELECT COALESCE(domain,'') FROM task_scope_exclusion WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

// sandboxPolicyInputs is everything buildSandboxPolicy needs, fetched by
// taskSandboxPolicyFor. Keeping the derivation pure makes the scope→policy
// mapping unit-testable without a database.
type sandboxPolicyInputs struct {
	Scope        []db.TaskScope
	CompanyRules []db.ScopeRule
	Exclusions   []string
	TaskAllow    []db.AssetInterceptRule
	TaskBlock    []db.AssetInterceptRule
	GlobalBlock  []db.AssetInterceptRule
	// AssetDomains/AssetCIDRs: hosts from assets linked to the task
	// (task_asset_links). Seeded targets live here, not in task_scope, so
	// without them a seeded task's own target would be egress-denied.
	AssetDomains []string
	AssetCIDRs   []string
}

// taskAssetEgressHosts returns routable hosts from assets linked to the task
// (seeded target service/root-domain/IP assets). Fail closed on read error.
func (s *Server) taskAssetEgressHosts(ctx context.Context, taskID int64) ([]string, []string, error) {
	rows, err := s.m.pg.QueryContext(ctx, `SELECT DISTINCT COALESCE(a.domain,''),COALESCE(a.root_domain,''),COALESCE(a.ip::text,'')
FROM assets a JOIN task_asset_links l ON l.asset_id=a.id WHERE l.task_id=$1`, taskID)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var domains, cidrs []string
	for rows.Next() {
		var domain, rootDomain, ip string
		if err := rows.Scan(&domain, &rootDomain, &ip); err != nil {
			return nil, nil, err
		}
		if domain != "" {
			domains = append(domains, domain)
		}
		if rootDomain != "" && rootDomain != domain {
			domains = append(domains, rootDomain)
		}
		if ip != "" {
			cidrs = append(cidrs, ip)
		}
	}
	return domains, cidrs, rows.Err()
}

// buildSandboxPolicy derives the per-task sandbox egress policy (allowlist
// domains/CIDRs plus narrow deny rules) from the task's scope rows, company
// scope, guard exclusions and intercept rules:
//
//   - allow: task_scope domain rows (root_domain/subdomain/dependency),
//     ip/cidr nets, company-scope domains/nets, and task-level allow
//     intercept rules (exact_domain/domain_suffix, cidr/exact_ip).
//   - deny: task_scope_exclusion domains (domain_suffix, matching the
//     reachability gate's exclusion semantics), task-level block rules and
//     global block rules, restricted to kinds with a network-layer
//     equivalent (exact_domain, domain_suffix, fuzzy_domain, exact_ip,
//     cidr). URL/fuzzy-IP block kinds stay enforced by the target gate only
//     and are counted in the returned ignored count.
//
// Any malformed entry fails the whole derivation: returning partial grants
// after a read/validation failure would silently widen or narrow egress, so
// callers get an error and no policy.
func buildSandboxPolicy(in sandboxPolicyInputs) (domains, cidrs []string, deny []sandbox.DenyRule, ignored int, err error) {
	var errs []error
	seenDom := map[string]bool{}
	seenCIDR := map[string]bool{}
	seenDeny := map[string]bool{}
	addDom := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" {
			return
		}
		if !seenDom[d] {
			seenDom[d] = true
			domains = append(domains, d)
		}
	}
	addCIDR := func(c string) {
		c = strings.TrimSpace(c)
		if c == "" {
			return
		}
		if canon, cerr := canonScopeCIDR(c); cerr != nil {
			errs = append(errs, fmt.Errorf("invalid scope CIDR %q: %v", c, cerr))
			return
		} else {
			c = canon
		}
		if !seenCIDR[c] {
			seenCIDR[c] = true
			cidrs = append(cidrs, c)
		}
	}
	addDeny := func(kind, pattern string) {
		switch kind {
		case "exact_domain", "domain_suffix", "fuzzy_domain", "exact_ip", "cidr":
		default:
			ignored++
			return
		}
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			errs = append(errs, fmt.Errorf("deny rule %q has an empty pattern", kind))
			return
		}
		key := kind + "\x00" + strings.ToLower(pattern)
		if seenDeny[key] {
			return
		}
		seenDeny[key] = true
		deny = append(deny, sandbox.DenyRule{Kind: kind, Pattern: pattern})
	}
	for _, row := range in.Scope {
		switch row.Kind {
		case "domain", "root_domain", "subdomain", "dependency":
			if row.Domain != "" {
				addDom(row.Domain)
			} else {
				addDom(row.Value)
			}
		case "cidr", "ip", "ip_range":
			if row.Net != "" {
				addCIDR(row.Net)
			} else {
				addCIDR(row.Value)
			}
		case "company":
			// Expanded from CompanyRules by the fetcher.
		default:
			// icp/keyword rows carry no routable host and never widen egress.
		}
	}
	for _, d := range in.AssetDomains {
		addDom(d)
	}
	for _, c := range in.AssetCIDRs {
		addCIDR(c)
	}
	for _, r := range in.CompanyRules {
		switch r.Kind {
		case "domain":
			addDom(r.Domain)
		case "ip", "cidr":
			addCIDR(r.Net)
		}
	}
	for _, r := range in.TaskAllow {
		if !r.Enabled {
			continue
		}
		switch r.Kind {
		case "exact_domain", "domain_suffix":
			addDom(r.Pattern)
		case "cidr", "exact_ip":
			addCIDR(r.Pattern)
		}
	}
	// Guard exclusions narrow the allowlist: an excluded domain (and its
	// subdomains) is denied even when an allow entry above granted it.
	for _, d := range in.Exclusions {
		addDeny("domain_suffix", d)
	}
	for _, r := range in.TaskBlock {
		if r.Enabled {
			addDeny(r.Kind, r.Pattern)
		}
	}
	for _, r := range in.GlobalBlock {
		if r.Enabled {
			addDeny(r.Kind, r.Pattern)
		}
	}
	sort.Slice(deny, func(i, j int) bool {
		if deny[i].Kind != deny[j].Kind {
			return deny[i].Kind < deny[j].Kind
		}
		return deny[i].Pattern < deny[j].Pattern
	})
	if len(errs) > 0 {
		return nil, nil, nil, ignored, errors.Join(errs...)
	}
	return domains, cidrs, deny, ignored, nil
}

// canonScopeCIDR canonicalizes one scope network entry: a bare IP becomes its
// single-host CIDR, anything else must parse as a prefix.
func canonScopeCIDR(c string) (string, error) {
	if strings.Contains(c, "/") {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			return "", err
		}
		return pfx.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(c)
	if err != nil {
		// net.ParseIP also accepts IPv4-in-IPv6 forms netip rejects in some
		// spellings; keep one canonical path: try the stdlib parser.
		ip := net.ParseIP(c)
		if ip == nil {
			return "", err
		}
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String() + "/32", nil
		}
		return ip.String() + "/128", nil
	}
	if addr.Is4() {
		return addr.String() + "/32", nil
	}
	return addr.String() + "/128", nil
}
