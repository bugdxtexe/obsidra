// Command obsidra runs the Obsidra backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"obsidra/agent"
	"obsidra/config"
	"obsidra/guard"
	"obsidra/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
  ___  ____   ____ ___ ____  ____      _
 / _ \| __ ) / ___|_ _|  _ \|  _ \    / \
| | | |  _ \ \___ \| || | | | |_) |  / _ \
| |_| | |_) | ___) | || |_| |  _ <  / ___ \
 \___/|____/ |____/___|____/|_| \_\/_/   \_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI Autonomous Penetration Testing System")
	fmt.Printf("  Version %s  ·  %s/%s  ·  %s  ·  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The supervising start
// script reads it (0 = normal stop, anything else = crash and retry), so the
// body lives in a function that can *return* rather than os.Exit past its own
// defers.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", ":8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		oobDNS  = flag.String("oob-dns", os.Getenv("OBSIDRA_OOB_DNS_ADDR"), "out-of-band DNS collaborator listen address, e.g. :53 (empty to disable)")
		// One-off repair: relink legacy duplicate findings into their canonical case and
		// recover findings.duplicate_of from triage prose, then exit. Used after upgrading
		// to the schema that introduced duplicate_of.
		backfillFindings = flag.Int64("backfill-findings", 0, "repair duplicate links/cases for one task id, then exit")
		// Import a program's declared scope into one task's scope, then exit.
		importProgramScope = flag.String("import-program-scope", "", "import declared program assets (\"taskID:programID\"), then exit")
		seedScopeGoals     = flag.Int64("seed-scope-goals", 0, "seed structured goals from the task's imported program scope, then exit")
		// Deterministic local benchmark campaign: mount the benchmark target on
		// loopback, exercise Obsidra's recorded pipeline, then persist the recall
		// snapshot/report JSON and exit. No LLM or live target is used.
		benchmarkCampaign = flag.String("benchmark-campaign", "", "run one deterministic local benchmark campaign and write its JSON report to this path, then exit")
	)
	flag.Parse()

	// Operator-configured recon exemptions: hosts a hunter reads but that are never the
	// target (private intel services, a vendor docs portal). Comma-separated, suffix
	// matched; the built-in recon list stays the default.
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_EGRESS_EXEMPT_HOSTS")); raw != "" {
		guard.SetExtraExemptHosts(strings.Split(raw, ","))
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" - resolved against the CWD - is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] config file: %s", cfgPath)
		if _, err := config.Load(); err != nil {
			log.Fatalf("[config] %v", err)
		}
	} else {
		log.Printf("[config] config file: %s (does not exist -- will only try the OBSIDRA_PG_DSN environment variable)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	if *backfillFindings > 0 {
		n, err := mgr.PG().BackfillFindingCases(sigCtx, *backfillFindings)
		if err != nil {
			log.Fatalf("backfill findings for task %d: %v", *backfillFindings, err)
		}
		log.Printf("backfill findings task=%d: %d duplicate link(s) repaired", *backfillFindings, n)
		return 0
	}
	if *seedScopeGoals > 0 {
		n, err := mgr.PG().CreateGoalsFromScope(*seedScopeGoals)
		if err != nil {
			log.Fatalf("seed goals from scope for task %d: %v", *seedScopeGoals, err)
		}
		log.Printf("seed scope goals task=%d: %d goal(s) created", *seedScopeGoals, n)
		return 0
	}
	if raw := strings.TrimSpace(*importProgramScope); raw != "" {
		taskPart, programPart, ok := strings.Cut(raw, ":")
		if !ok {
			log.Fatalf("import-program-scope wants taskID:programID, got %q", raw)
		}
		taskID, terr := strconv.ParseInt(strings.TrimSpace(taskPart), 10, 64)
		programID, perr := strconv.ParseInt(strings.TrimSpace(programPart), 10, 64)
		if terr != nil || perr != nil || taskID <= 0 || programID <= 0 {
			log.Fatalf("import-program-scope wants positive taskID:programID, got %q", raw)
		}
		n, err := mgr.PG().ImportProgramScope(taskID, programID)
		if err != nil {
			log.Fatalf("import program %d scope into task %d: %v", programID, taskID, err)
		}
		log.Printf("import program scope task=%d program=%d: %d scope row(s) added", taskID, programID, n)
		return 0
	}
	if raw := strings.TrimSpace(*benchmarkCampaign); raw != "" {
		out, err := filepath.Abs(raw)
		if err != nil {
			log.Fatalf("benchmark-campaign output path %q: %v", raw, err)
		}
		res, err := server.RunLocalBenchmarkCampaign(sigCtx, mgr.PG(), server.LocalBenchmarkCampaignOptions{
			ArtifactPath: out,
			DataDir:      *dataDir,
		})
		if err != nil {
			log.Fatalf("benchmark campaign: %v", err)
		}
		log.Printf("[benchmark-campaign] task=%d exploration=%d requests=%d wall_ms=%d vulnerability_recall=%.6f evidence_recall=%.6f precision=%.6f artifact=%s",
			res.TaskID, res.ExplorationID, res.Requests, res.WallMS,
			res.Evaluation.VulnerabilityRecall, res.Evaluation.EvidenceRecall, res.Evaluation.Precision, res.ArtifactPath)
		fmt.Printf("benchmark campaign: task=%d bugs=%d vulnerability_recall=%.6f evidence_recall=%.6f precision=%.6f artifact=%s\n",
			res.TaskID, res.Corpus.GroundTruthBugs, res.Evaluation.VulnerabilityRecall, res.Evaluation.EvidenceRecall, res.Evaluation.Precision, res.ArtifactPath)
		return 0
	}

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill directory: %s", skillDir)
	// The signing key must survive a redeploy and must not sit in the agent-browsable
	// workspace. Default it into a dot-directory of the (mounted) data dir: the image
	// layer is replaced on every build, which used to log every session out.
	keyDir := strings.TrimSpace(os.Getenv("OBSIDRA_KEY_DIR"))
	if keyDir == "" {
		keyDir = filepath.Join(*dataDir, ".keys")
	}
	srv, err := server.New(ctx, mgr, skillDir, *dataDir, keyDir)
	if err != nil {
		log.Fatalf("server init: %v", err)
	}
	// Agent bash commands run inside this container as root; a task that rewrites
	// /etc/resolv.conf takes the database and the console down with it. Watchdog only
	// acts when the boot resolver was the Docker-embedded one (127.0.0.11).
	srv.StartResolverWatchdog()
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		// IdleTimeout bounds how long a keep-alive connection may sit idle
		// waiting for the next request. It does not apply while a handler is
		// running, so long-lived SSE streams (/api/logs/stream, task event
		// streams) are unaffected. ReadTimeout is deliberately not set: it
		// deadlines reading the entire request including the body, which is
		// unsafe for long-lived streaming handlers. Slow header reads are
		// already bounded by ReadHeaderTimeout, and request bodies are capped
		// per handler in server.decode (SV-2).
		IdleTimeout: 120 * time.Second,
	}

	go func() {
		log.Printf("Obsidra %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Self-hosted Browser API gateway (2Captcha-style CDP connection URIs).
	// Disabled unless OBSIDRA_BROWSER_API_ADDR is set; the control-plane
	// routes under /api/browser/* are always available on the console API.
	browserAPIAddr := strings.TrimSpace(os.Getenv("OBSIDRA_BROWSER_API_ADDR"))
	var browserAPIHTTP *http.Server
	if browserAPIAddr != "" {
		if err := srv.StartBrowserAPI(ctx); err != nil {
			log.Fatalf("[browser-api] start: %v", err)
		}
		handler, err := srv.BrowserAPIHandler()
		if err != nil {
			log.Fatalf("[browser-api] handler: %v", err)
		}
		browserAPIHTTP = &http.Server{
			Addr:              browserAPIAddr,
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		go func() {
			log.Printf("[browser-api] CDP gateway listening on %s", browserAPIAddr)
			if err := browserAPIHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("[browser-api] gateway stopped: %v", err)
			}
		}()
	}

	// The DNS collaborator is opt-in and must never take the console down: a port 53
	// that is already taken (systemd-resolved, another agent) is a configuration problem
	// for the operator to see, not a reason to stop serving the UI.
	if err := srv.StartConfiguredOOBDNS(*oobDNS); err != nil {
		log.Printf("[oob] dns collaborator disabled: %v", err)
	}

	// One way out: a signal (normal stop, exit 0; the start script stops looping).
	<-ctx.Done()

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	if browserAPIHTTP != nil {
		browserAPICtx, cancelBrowserAPI := context.WithTimeout(context.Background(), 15*time.Second)
		_ = browserAPIHTTP.Shutdown(browserAPICtx)
		srv.ShutdownBrowserAPI(browserAPICtx)
		cancelBrowserAPI()
	}
	srv.StopOOBDNS()
	// Persist the shutdown recovery synchronously: the process is about to exit, so the
	// per-intent goroutines' own requeue branch may never run. Running intents of live
	// tasks go back to the frontier here, before the DB connection closes.
	rqCtx, cancelRQ := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelRQ()
	if n, err := mgr.RequeueInterruptedIntents(rqCtx); err != nil {
		log.Printf("[shutdown] requeue running intents: %v", err)
	} else if n > 0 {
		log.Printf("[shutdown] requeued %d running intent(s)", n)
	}
	return 0
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
