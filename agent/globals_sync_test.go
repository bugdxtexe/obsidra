package agent

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	acperm "obsidra-sdk/permission"
	"obsidra/account"
)

// TestPackageGlobalsConcurrentToggleRead: host-wired package globals (triage
// toggle, traffic-binding policy, account/vision/surface authorizers/fetchers,
// wrap-up overrides) are written by the server and read by agent loops on
// other goroutines. Every write must go through a setter and every read must
// snapshot under the lock, mirroring hooks.go — run under -race.
func TestPackageGlobalsConcurrentToggleRead(t *testing.T) {
	// Snapshot the host wiring BEFORE toggling, restore exactly that after.
	// (Reading Current* in the cleanup would read back the test's own stubs.)
	origTriage := CurrentTriageAgentEnabled()
	origBinding := CurrentFindingTrafficBindingEnabled()
	origAccountAuth := CurrentAuthorizeAccountAction()
	origConfigLoader := CurrentAccountConfigLoader()
	origIdentity := CurrentAccountIdentityForTask()
	origAliases := CurrentAccountResearcherAliases()
	origAliasFamily := CurrentAccountAliasFamilyForTask()
	origVision := CurrentAuthorizeVisionAnalysis()
	origSurfaceFetch := CurrentSurfaceFetch()
	origSurfaceFetchHeaders := CurrentSurfaceFetchHeaders()
	origWrapup := CurrentWrapupOverride()
	origWrapupTurns := CurrentWrapupMaxTurnsOverride()
	origTimeoutWrapup := CurrentWrapupTaskTimeoutOverride()
	origTimeoutTurns := CurrentWrapupTaskTimeoutTurnsOverride()
	t.Cleanup(func() {
		SetTriageAgentEnabled(origTriage)
		SetFindingTrafficBindingEnabled(origBinding)
		SetAuthorizeAccountAction(origAccountAuth)
		SetAccountConfigLoader(origConfigLoader)
		SetAccountIdentityForTask(origIdentity)
		SetAccountResearcherAliases(origAliases)
		SetAccountAliasFamilyForTask(origAliasFamily)
		SetAuthorizeVisionAnalysis(origVision)
		SetSurfaceFetch(origSurfaceFetch)
		SetSurfaceFetchHeaders(origSurfaceFetchHeaders)
		SetWrapupOverride(origWrapup)
		SetWrapupMaxTurnsOverride(origWrapupTurns)
		SetWrapupTaskTimeoutOverride(origTimeoutWrapup)
		SetWrapupTaskTimeoutTurnsOverride(origTimeoutTurns)
	})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = CurrentTriageAgentEnabled()
				_ = findingTrafficBindingEnabled()
				_ = CurrentAuthorizeAccountAction()
				_ = CurrentAccountConfigLoader()
				_ = CurrentAccountIdentityForTask()
				_ = CurrentAccountResearcherAliases()
				_ = CurrentAccountAliasFamilyForTask()
				_ = CurrentAuthorizeVisionAnalysis()
				_ = CurrentSurfaceFetch()
				_ = CurrentSurfaceFetchHeaders()
				_ = resolveWrapup("worker")
				_ = resolveWrapupTurns("worker")
				_ = resolveTaskTimeoutWrapup("worker")
				_ = resolveTaskTimeoutTurns("worker")
			}
		}()
	}
	for i := 0; i < 200; i++ {
		on := i%2 == 0
		SetTriageAgentEnabled(on)
		SetFindingTrafficBindingEnabled(func() bool { return on })
		SetAuthorizeAccountAction(func(context.Context, string, json.RawMessage) acperm.Decision { return acperm.Allowed() })
		SetAccountConfigLoader(func() (account.Config, error) { return account.Config{}, nil })
		SetAccountIdentityForTask(func(int64) (string, error) { return "", nil })
		SetAccountResearcherAliases(func() (map[string]string, error) { return nil, nil })
		SetAccountAliasFamilyForTask(func(int64) (string, error) { return "", nil })
		SetAuthorizeVisionAnalysis(func(context.Context, json.RawMessage) acperm.Decision { return acperm.Allowed() })
		SetSurfaceFetch(func(context.Context, string) (int, string, []byte, error) { return 200, "", nil, nil })
		SetSurfaceFetchHeaders(func(context.Context, string, map[string]string) (int, string, []byte, map[string][]string, error) {
			return 200, "", nil, nil, nil
		})
		SetWrapupOverride(func(string) (string, bool) { return "wrap", on })
		SetWrapupMaxTurnsOverride(func(string) (int, bool) { return 3, on })
		SetWrapupTaskTimeoutOverride(func(string) (string, bool) { return "tt", on })
		SetWrapupTaskTimeoutTurnsOverride(func(string) (int, bool) { return 4, on })
	}
	close(stop)
	wg.Wait()
}

// TestPlannerWorkerResolverSettersRaceFree: the per-run resolver setters
// (non-streaming / noa / max-tokens / constraints / compaction window / fresh
// context) are toggled from settings while runs read them. Concurrent toggle
// and read must be race-free under -race.
func TestPlannerWorkerResolverSettersRaceFree(t *testing.T) {
	p := NewPlanner(nil, "m", "", nil, 1000, 0)
	w := NewWorker(nil, "m", "", nil, 1000, 0)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = p.nonStreaming()
				_ = p.maxTokens()
				_ = p.compactionWindow()
				_ = p.wantConstraints()
				_ = p.noaResolver()
				_ = w.nonStreaming()
				_ = w.maxTokens()
				_ = w.compactionWindow()
				_ = w.wantConstraints()
				_ = w.freshContext()
				_ = w.noaResolver()
			}
		}()
	}
	for i := 0; i < 200; i++ {
		on := i%2 == 0
		p.SetNonStreaming(func() bool { return on })
		p.SetNoaEnabled(func() bool { return on })
		p.SetMaxTokens(func() int { return i })
		p.SetConstraintInject(func() bool { return on })
		p.SetCompactionWindowResolver(func() int { return 1000 + i })
		w.SetNonStreaming(func() bool { return on })
		w.SetNoaEnabled(func() bool { return on })
		w.SetMaxTokens(func() int { return i })
		w.SetConstraintInject(func() bool { return on })
		w.SetCompactionWindowResolver(func() int { return 1000 + i })
		w.SetFreshContext(func() bool { return on })
	}
	close(stop)
	wg.Wait()
}
