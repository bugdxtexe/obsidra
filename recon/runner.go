package recon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"obsidra/db"
)

// Options configures the real store and the two archive endpoints. Base URLs are
// primarily useful for hermetic fixtures; empty values select the public services.
type Options struct {
	Store              *db.ReconStore
	Client             *http.Client
	WaybackBaseURL     string
	CommonCrawlBaseURL string
	// URLScanBaseURL and URLScanAPIKey configure the URLScan.io adapter. The key is
	// required at call time (the adapter refuses honestly without one) rather than at
	// construction, so an instance that does not use URLScan still starts.
	URLScanBaseURL string
	URLScanAPIKey  string
	// Owner identifies this process as the holder of a source-run lease. Empty falls
	// back to a stable per-process identity so two processes never share one by default.
	Owner string
	// Lease overrides how long one claim lasts. Zero uses db.ReconRunLease.
	Lease time.Duration
}

// Runner owns invocation lifecycle. Sources own page parsing and batch commits.
type Runner struct {
	store              *db.ReconStore
	client             *http.Client
	waybackBaseURL     string
	commonCrawlBaseURL string
	urlScanBaseURL     string
	urlScanAPIKey      string
	owner              string
	lease              time.Duration
	// renewLeaseFn overrides RenewRunLease (tests); nil uses the store.
	renewLeaseFn func(id int64, owner string, lease time.Duration) error
}

func New(opts Options) *Runner {
	runner := &Runner{
		store: opts.Store, client: opts.Client,
		waybackBaseURL: opts.WaybackBaseURL, commonCrawlBaseURL: opts.CommonCrawlBaseURL,
		urlScanBaseURL: opts.URLScanBaseURL, urlScanAPIKey: opts.URLScanAPIKey,
		owner: opts.Owner, lease: opts.Lease,
	}
	if runner.owner == "" {
		runner.owner = defaultRunnerOwner()
	}
	if runner.lease <= 0 {
		runner.lease = db.ReconRunLease
	}
	return runner
}

// defaultRunnerOwner builds a per-process identity: host, pid and a random suffix so two
// processes on one host (the realistic case) never collide.
func defaultRunnerOwner() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown-host"
	}
	return fmt.Sprintf("%s-%d-%x", host, os.Getpid(), time.Now().UnixNano())
}

func parseBaseURL(raw, fallback string) (*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		raw = fallback
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("source endpoint configuration is invalid")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("source endpoint scheme must be HTTP or HTTPS")
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		return nil, errors.New("source endpoint query is invalid")
	}
	return u, nil
}

func (r *Runner) configuredSource(name string) (Source, error) {
	if r == nil || r.store == nil {
		return nil, errors.New("recon store is not configured")
	}
	var base *url.URL
	var err error
	switch name {
	case "wayback":
		base, err = parseBaseURL(r.waybackBaseURL, defaultWaybackBaseURL)
	case "commoncrawl":
		base, err = parseBaseURL(r.commonCrawlBaseURL, defaultCommonCrawlBaseURL)
	case "urlscan":
		base, err = parseBaseURL(r.urlScanBaseURL, defaultURLScanBaseURL)
	default:
		return nil, errors.New("unknown recon source")
	}
	if err != nil {
		return nil, errors.New("source endpoint configuration is invalid")
	}
	client := sourceHTTPClient(r.client, base)
	switch name {
	case "wayback":
		return newWaybackSource(client, base), nil
	case "urlscan":
		return newURLScanSource(client, base, r.urlScanAPIKey), nil
	default:
		return newCommonCrawlSource(client, base), nil
	}
}

func cloneMap(input map[string]any) map[string]any {
	output := map[string]any{}
	for key, value := range input {
		output[key] = value
	}
	return output
}

func (r *Runner) Run(ctx context.Context, source string, req Request) (db.ReconRun, error) {
	name := strings.ToLower(strings.TrimSpace(source))
	adapter, err := r.configuredSource(name)
	if err != nil {
		return db.ReconRun{}, err
	}
	target, err := normalizeTarget(req.Target)
	if err != nil {
		return db.ReconRun{}, err
	}
	req.Target = target.host
	if req.PageSize == 0 {
		req.PageSize = defaultPageSize
	}
	if req.PageSize < 0 || req.PageSize > maxPageSize {
		return db.ReconRun{}, errors.New("recon page size is outside the supported bounds")
	}

	var run db.ReconRun
	if req.Resume {
		previous, currentErr := r.store.Current(req.TaskID, name, req.Target)
		if currentErr != nil {
			return db.ReconRun{}, errors.New("recon resume checkpoint could not be read")
		}
		if previous != nil && previous.Status == "running" && previous.FinishedAt == nil {
			run = *previous
		} else if previous != nil {
			run, err = r.store.Start(db.ReconRun{
				TaskID: req.TaskID, Source: name, Target: req.Target,
				Cursor: cloneMap(previous.Cursor), Counts: cloneMap(previous.Counts),
			})
		}
	}
	if run.ID == 0 && err == nil {
		run, err = r.store.Start(db.ReconRun{
			TaskID: req.TaskID, Source: name, Target: req.Target,
			Cursor: map[string]any{}, Counts: map[string]any{"pages": 0, "records": 0, "accepted": 0},
		})
	}
	if err != nil {
		return db.ReconRun{}, errors.New("recon source run could not be started")
	}

	// Claim the run before touching it. The lease is what makes two processes unable to
	// run the same source+target at once, and it is deliberately not a transaction: a
	// process that dies mid-run leaves a lease that EXPIRES, so the next process resumes
	// from the committed cursor instead of the run being stuck forever.
	claimed, claimErr := r.store.ClaimRun(run.ID, r.owner, r.lease)
	if claimErr != nil {
		return run, errors.New("recon source run could not be claimed")
	}
	if !claimed {
		return run, errors.New("recon source run is claimed by another process; retry after its lease expires")
	}
	// TR-3 (runner side): if lease renewal fails — the lease expired and
	// another process claimed the run, or the store is unreachable — cancel
	// the run context so the source stops instead of committing/finishing
	// over the new owner. (DB-side fencing of commits is the db lane's.)
	leaseCtx, stopLease, leaseLost := r.watchLease(ctx, run.ID)
	defer func() {
		stopLease()
		_ = r.store.ReleaseRunLease(run.ID, r.owner)
	}()

	ctx = withSourceExecution(leaseCtx, sourceExecution{runID: run.ID, target: target})
	runErr := adapter.Run(ctx, r.store, req, func(db.Observation) error { return nil })
	if runErr == nil && leaseLost.Load() {
		runErr = errors.New("recon run lease lost; stopped before finishing over the new owner")
	}
	run.Status = "done"
	run.FinishedAt = nil
	run.LastError = ""
	if runErr != nil {
		run.Status = "failed"
		run.LastError = safeRunError(name, runErr).Error()
	}
	if err := r.store.Finish(run); err != nil {
		return run, errors.New("recon source terminal state could not be persisted")
	}
	persisted, currentErr := r.store.Current(req.TaskID, name, req.Target)
	if currentErr != nil || persisted == nil || persisted.ID != run.ID {
		return run, errors.New("recon source result could not be read")
	}
	if runErr != nil {
		return *persisted, safeRunError(name, runErr)
	}
	return *persisted, nil
}

// watchLease derives the run context and renews the run lease at a third of
// the lease interval so a slow page cannot lose the claim. The FIRST renewal
// failure cancels the derived context and records the loss (TR-3): the source
// must stop rather than keep committing over whoever now owns the run. The
// returned stop func cancels and waits for the renewal goroutine to exit.
func (r *Runner) watchLease(ctx context.Context, runID int64) (context.Context, func(), *atomic.Bool) {
	leaseCtx, cancel := context.WithCancel(ctx)
	lost := &atomic.Bool{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		interval := r.lease / 3
		if interval <= 0 {
			interval = time.Millisecond
		}
		// Renew at a third of the lease so a slow page cannot lose the claim.
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-leaseCtx.Done():
				return
			case <-ticker.C:
				renew := r.renewLeaseFn
				if renew == nil {
					renew = r.store.RenewRunLease
				}
				if err := renew(runID, r.owner, r.lease); err != nil {
					lost.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	stop := func() {
		cancel()
		<-done
	}
	return leaseCtx, stop, lost
}

func safeRunError(source string, err error) error {
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: %w", source, context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w", source, context.DeadlineExceeded)
	}
	return fmt.Errorf("%s: %w", source, err)
}
