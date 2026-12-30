package browser

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The Obscura planner's launch shape is the security boundary of the engine
// start: what identity it presents, where its egress goes, whether it may
// reach private networks, and that its bearer never lands in the docker argv.

func planFor(t *testing.T, cfg SessionConfig) LaunchSpec {
	t.Helper()
	planner, err := NewObscuraCDPLaunchPlanner(ObscuraCDPConfig{
		Image: "obscura@sha256:" + strings.Repeat("ab", 32),
	})
	if err != nil {
		t.Fatalf("planner: %v", err)
	}
	return planner.LaunchPlan(cfg)
}

func TestObscuraLaunchPlanServesCDPWithTheLeasePolicy(t *testing.T) {
	spec := planFor(t, SessionConfig{
		UA:          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0",
		ProfilePath: "/data/protected/tasks/1/browser/9",
		BearerCDP:   strings.Repeat("c", 64),
	})
	joined := strings.Join(spec.Args, " ")
	want := []string{
		"serve", "--host", "0.0.0.0", "--port", "9222",
		"--stealth",
		"--user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/158.0.0.0",
		"--storage-dir", containerProfileDir,
	}
	for _, part := range want {
		if !strings.Contains(joined, part) {
			t.Fatalf("launch args missing %q: %v", part, spec.Args)
		}
	}
	// Never: private network without authorization or file access. --stealth is
	// Obscura's own stealth mode (consistent fingerprint, wreq TLS, tracker
	// blocklist) and IS required — it is not a fingerprint override.
	for _, forbidden := range []string{"--allow-private-network", "--allow-file-access"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("launch args must not carry %q: %v", forbidden, spec.Args)
		}
	}
	if spec.Port != 9222 {
		t.Fatalf("the spec must publish the engine port for endpoint mapping, got %d", spec.Port)
	}
	if len(spec.Env) != 1 || !strings.HasPrefix(spec.Env[0], "OBSCURA_CDP_TOKEN=") {
		t.Fatalf("the CDP bearer must be the only engine environment entry, got %v", spec.Env)
	}
}

func TestObscuraLaunchPlanAuthorizesPrivateNetworkOnlyWhenTheLeaseDoes(t *testing.T) {
	plain := planFor(t, SessionConfig{BearerCDP: strings.Repeat("c", 64)})
	if strings.Contains(strings.Join(plain.Args, " "), "--allow-private-network") {
		t.Fatalf("private network must default to denied: %v", plain.Args)
	}
	// An explicit proxy needs the flag because Obscura SSRF-checks the proxy
	// host too; the capture proxy is a private Docker service.
	proxy := mustPlannerURL(t, "http://obsidra:8788")
	proxied := planFor(t, SessionConfig{Proxy: proxy, BearerCDP: strings.Repeat("c", 64)})
	if !strings.Contains(strings.Join(proxied.Args, " "), "--allow-private-network") {
		t.Fatalf("a proxy lease must allow Obscura to reach the private capture proxy: %v", proxied.Args)
	}
	lab := planFor(t, SessionConfig{AllowPrivateNetwork: true, BearerCDP: strings.Repeat("c", 64)})
	if !strings.Contains(strings.Join(lab.Args, " "), "--allow-private-network") {
		t.Fatalf("an explicitly authorized lab lease must pass --allow-private-network: %v", lab.Args)
	}
	labProxy := planFor(t, SessionConfig{AllowPrivateNetwork: true, Proxy: proxy, BearerCDP: strings.Repeat("c", 64)})
	if !strings.Contains(strings.Join(labProxy.Args, " "), "--allow-private-network") {
		t.Fatalf("an explicitly authorized lab lease with a proxy must pass --allow-private-network: %v", labProxy.Args)
	}
}

func TestObscuraLaunchPlanCarriesExplicitProxyOnly(t *testing.T) {
	proxy := mustPlannerURL(t, "http://obsidra:8788")
	spec := planFor(t, SessionConfig{Proxy: proxy, BearerCDP: strings.Repeat("c", 64)})
	if got := strings.Join(spec.Args, " "); !strings.Contains(got, "--proxy "+proxy.String()) {
		t.Fatalf("an explicit proxy must reach the engine through its own flag: %v", spec.Args)
	}
	if !strings.Contains(strings.Join(spec.Args, " "), "--allow-private-network") {
		t.Fatalf("an explicit proxy must let Obscura reach the private capture proxy: %v", spec.Args)
	}
}

func mustPlannerURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func TestObscuraPlannerRefusesUnpinnedImages(t *testing.T) {
	for _, bad := range []string{
		"obscura:latest",
		"obscura",
		"obscura@sha256:abcd",
		"docker.io/library/obscura@md5:" + strings.Repeat("ab", 32),
	} {
		if _, err := NewObscuraCDPLaunchPlanner(ObscuraCDPConfig{Image: bad}); !errors.Is(err, ErrDockerImageNotPinned) {
			t.Fatalf("image %q must be refused as unpinned, got %v", bad, err)
		}
	}
}

func TestDockerLauncherKeepsTheBearerOutOfArgv(t *testing.T) {
	fake := newSupFakeDocker()
	launcher := NewDockerLauncher(fake.run)
	secret := "OBSCURA_CDP_TOKEN=" + strings.Repeat("d", 64)
	spec := LaunchSpec{
		LeaseID: 11,
		Engine:  ObscuraCDPEngine,
		Image:   "obscura@sha256:" + strings.Repeat("ab", 32),
		Args:    []string{"serve"},
		Env:     []string{secret},
		Port:    9222,
	}
	proc, err := launcher.Start(context.Background(), spec)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = proc.Kill() })

	runs := fake.callsWithVerb("run")
	if len(runs) != 1 {
		t.Fatalf("expected exactly one docker run, got %d", len(runs))
	}
	runArgv := runs[0]
	for _, arg := range runArgv {
		if strings.Contains(arg, strings.TrimPrefix(secret, "OBSCURA_CDP_TOKEN=")) {
			t.Fatalf("the bearer value must never appear in the docker argv: %v", runArgv)
		}
	}
	envPath := supArgAfter(runArgv, "--env-file")
	if envPath == "" {
		t.Fatalf("the engine environment must travel through --env-file: %v", runArgv)
	}
	// The file is removed once docker has consumed it.
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatalf("the staged env file must be removed after start (stat err = %v)", err)
	}
	// The container name is never a bare numeric: docker would resolve a bare
	// number as another container's ID prefix.
	name := supArgAfter(runArgv, "--name")
	if name == "" || name == strconv.FormatInt(spec.LeaseID, 10) {
		t.Fatalf("the container name must carry a non-numeric prefix, got %q", name)
	}
}

// hangingRemoveRunner answers run/inspect normally but never returns from rm
// until its context is cancelled, modelling a wedged docker CLI.
type hangingRemoveRunner struct {
	mu    sync.Mutex
	calls [][]string
}

func (h *hangingRemoveRunner) run(ctx context.Context, args ...string) (string, error) {
	h.mu.Lock()
	h.calls = append(h.calls, append([]string(nil), args...))
	h.mu.Unlock()
	switch args[0] {
	case "rm":
		<-ctx.Done()
		return "", ctx.Err()
	case "inspect":
		return "4242", nil
	default:
		return "ok", nil
	}
}

func TestDockerLauncherKillTimeoutAndFailedRemoval(t *testing.T) {
	fake := &hangingRemoveRunner{}
	launcher := NewDockerLauncherWithConfig(fake.run, DockerLaunchConfig{CommandTimeout: 15 * time.Millisecond})
	spec := LaunchSpec{
		LeaseID: 13,
		Engine:  ObscuraCDPEngine,
		Image:   "obscura@sha256:" + strings.Repeat("ab", 32),
		Args:    []string{"serve"},
	}
	proc, err := launcher.Start(context.Background(), spec)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	// The rm call outlives the command timeout: Kill must return a typed error
	// instead of hanging, and the container must stay tracked as alive.
	start := time.Now()
	err = proc.Kill()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("a hung docker rm must not block past the command timeout, took %s", elapsed)
	}
	if !errors.Is(err, ErrLaunchKill) {
		t.Fatalf("a timed-out docker rm must be a typed kill error, got %v", err)
	}
	if proc.Exited() {
		t.Fatal("a container whose removal failed must stay tracked as alive")
	}
}

// A container engine published on an ephemeral loopback port is only reachable
// once the mapping is read back, so the launcher reports the discovered endpoint
// and the supervisor dials it. Without this a containerised deployment with no
// shared docker network could start an engine nobody could reach.
func TestDockerLauncherReportsThePublishedEndpoint(t *testing.T) {
	fake := newSupFakeDocker()
	launcher := NewDockerLauncher(fake.run)
	proc, err := launcher.Start(context.Background(), LaunchSpec{
		LeaseID: 21,
		Engine:  ObscuraCDPEngine,
		Image:   "obscura@sha256:" + strings.Repeat("ab", 32),
		Args:    []string{"serve"},
		Port:    9222,
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = proc.Kill() })
	if got := proc.Endpoint(); got != "http://127.0.0.1:49153" {
		t.Fatalf("discovered endpoint = %q, want the published loopback mapping", got)
	}
}

// A shared-network deployment needs no discovery: its address follows from the
// lease, so the launcher must not invent one.
func TestDockerLauncherOnASharedNetworkReportsNoEndpoint(t *testing.T) {
	fake := newSupFakeDocker()
	launcher := NewDockerLauncherWithConfig(fake.run, DockerLaunchConfig{Network: "obsidra_default"})
	// The readiness probe is the test seam for "the engine is listening now"; this
	// test is about endpoint discovery, not the bind race.
	launcher.(*dockerLauncher).probe = func(context.Context, string) error { return nil }
	proc, err := launcher.Start(context.Background(), LaunchSpec{
		LeaseID: 22,
		Engine:  ObscuraCDPEngine,
		Image:   "obscura@sha256:" + strings.Repeat("ab", 32),
		Args:    []string{"serve"},
		Port:    9222,
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = proc.Kill() })
	if got := proc.Endpoint(); got != "" {
		t.Fatalf("a shared-network engine must report no endpoint, got %q", got)
	}
}

// A published container is dialled as 127.0.0.1:<port>, but Obscura validates the
// Host header against the name it advertises, so the launcher must report both the
// endpoint AND the Host that endpoint requires.
func TestDockerLauncherReportsTheAdvertisedHost(t *testing.T) {
	fake := newSupFakeDocker()
	launcher := NewDockerLauncher(fake.run)
	proc, err := launcher.Start(context.Background(), LaunchSpec{
		LeaseID: 23,
		Engine:  ObscuraCDPEngine,
		Image:   "obscura@sha256:" + strings.Repeat("ab", 32),
		Args:    []string{"serve"},
		Port:    9222,
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = proc.Kill() })
	if got := proc.AdvertisedHost(); got != "obsidra-engine-23:9222" {
		t.Fatalf("advertised host = %q, want the container name and engine port", got)
	}
}

// TestDockerLauncherWaitsForTheEngineToListen: docker run returns as soon as the
// container is created, while the engine still needs a moment to bind CDP. The
// launcher must wait for the bind, or the backend's first fetch races it and
// reports "endpoint is unavailable" for a healthy engine.
func TestDockerLauncherWaitsForTheEngineToListen(t *testing.T) {
	fake := newSupFakeDocker()
	launcher := NewDockerLauncherWithConfig(fake.run, DockerLaunchConfig{Network: "obsidra_default"}).(*dockerLauncher)
	calls := 0
	var probed string
	launcher.probe = func(_ context.Context, addr string) error {
		calls++
		probed = addr
		if calls < 3 {
			return errors.New("connection refused")
		}
		return nil
	}
	launcher.readyTimeout = 2 * time.Second
	proc, err := launcher.Start(context.Background(), LaunchSpec{
		LeaseID: 31,
		Engine:  ObscuraCDPEngine,
		Image:   "obscura@sha256:" + strings.Repeat("ab", 32),
		Args:    []string{"serve"},
		Port:    9222,
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = proc.Kill() })
	if calls < 3 {
		t.Fatalf("probed %d times, want at least 3 (two failures then success)", calls)
	}
	if probed != "obsidra-engine-31:9222" {
		t.Fatalf("probed %q, want the lease-named container address", probed)
	}
}

// TestDockerLauncherFailsWhenTheEngineNeverListens: a container that runs but never
// binds must fail as a launch error and be removed, not be handed to the caller.
func TestDockerLauncherFailsWhenTheEngineNeverListens(t *testing.T) {
	fake := newSupFakeDocker()
	launcher := NewDockerLauncherWithConfig(fake.run, DockerLaunchConfig{Network: "obsidra_default"}).(*dockerLauncher)
	launcher.probe = func(context.Context, string) error { return errors.New("connection refused") }
	launcher.readyTimeout = 80 * time.Millisecond
	_, err := launcher.Start(context.Background(), LaunchSpec{
		LeaseID: 32,
		Engine:  ObscuraCDPEngine,
		Image:   "obscura@sha256:" + strings.Repeat("ab", 32),
		Args:    []string{"serve"},
		Port:    9222,
	})
	if !errors.Is(err, ErrLaunchFailed) {
		t.Fatalf("start error = %v, want ErrLaunchFailed", err)
	}
	if len(fake.callsWithVerb("rm")) == 0 {
		t.Fatal("a container that never listens must be removed")
	}
}
