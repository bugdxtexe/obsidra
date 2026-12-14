package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"
)

// IN-8: the subresource gate denies private/link-local/unspecified literal
// targets unless the lease allows private network access.
func TestSubresourcePrivateGate(t *testing.T) {
	deny := NewPolicyGate(PolicyGateDeps{})
	for _, raw := range []string{
		"https://10.0.0.5/app.js",
		"https://192.168.1.10/app.js",
		"https://172.16.0.9/app.js",
		"https://100.64.1.1/app.js",
		"https://169.254.169.254/latest/meta-data/",
		"https://0.0.0.0/app.js",
		"https://[fe80::1]/app.js",
		"https://[fd00::1]/app.js",
	} {
		d, err := deny.Check(context.Background(), mustURL(t, raw), KindSubresource)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if d.Allowed {
			t.Errorf("%s: subresource allowed by default, want denied", raw)
		}
	}
	for _, raw := range []string{"https://cdn.example.com/app.js", "https://8.8.8.8/app.js"} {
		d, err := deny.Check(context.Background(), mustURL(t, raw), KindSubresource)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if !d.Allowed {
			t.Errorf("%s: subresource denied, want allowed", raw)
		}
	}

	allow := NewPolicyGate(PolicyGateDeps{AllowPrivateNetwork: true})
	d, err := allow.Check(context.Background(), mustURL(t, "https://10.0.0.5/app.js"), KindSubresource)
	if err != nil || !d.Allowed {
		t.Fatalf("AllowPrivateNetwork lease subresource to 10.0.0.5 = %+v err=%v, want allowed", d, err)
	}
}

// IN-9: browser_auto_approve never mints for file upload; run_code_unsafe
// stays classifier-gated; browser_evaluate auto-mints.
func TestAutoApproveExcludesRunCodeAndUpload(t *testing.T) {
	fake := newFakeApprovalDeps()
	fake.leases[8] = fakeLeaseRow{status: "active"}
	deps := fake.deps()
	deps.AutoApprove = func(action string, _ json.RawMessage) bool { return true }
	var audited []string
	var auditMu sync.Mutex
	deps.AuditAutoApprove = func(action string, leaseID int64, _ string) {
		auditMu.Lock()
		defer auditMu.Unlock()
		audited = append(audited, fmt.Sprintf("%s:%d", action, leaseID))
	}
	flow, err := NewApprovalFlow(deps)
	if err != nil {
		t.Fatal(err)
	}

	for _, action := range []string{"browser_run_code_unsafe", "browser_file_upload"} {
		d := flow.Authorize(context.Background(), 7, action, json.RawMessage(`{}`))
		if d.Allowed || d.Outcome != OutcomeApprovalRequired {
			t.Errorf("%s under auto-approve = %+v, want APPROVAL_REQUIRED (excluded from auto-mint)", action, d)
			continue
		}
		// Reset the pending ask so the next excluded action asks fresh.
		fake.mu.Lock()
		delete(fake.leases, 7)
		fake.leases[7] = fakeLeaseRow{status: "active", awaiting: ""}
		fake.mu.Unlock()
		flow2, _ := NewApprovalFlow(deps)
		flow = flow2
	}

	// browser_evaluate and another sensitive action auto-approve, audited.
	flow3, _ := NewApprovalFlow(deps)
	de := flow3.Authorize(context.Background(), 8, "browser_evaluate", json.RawMessage(`{"function":"() => fetch('/x')"}`))
	if !de.Allowed || de.Token == "" {
		t.Fatalf("browser_evaluate under auto-approve = %+v, want allowed with token", de)
	}
	d := flow3.Authorize(context.Background(), 8, "browser_type", json.RawMessage(`{}`))
	if !d.Allowed || d.Token == "" {
		t.Fatalf("browser_type under auto-approve = %+v, want allowed with token", d)
	}
	auditMu.Lock()
	defer auditMu.Unlock()
	found := false
	for _, a := range audited {
		if a == "browser_evaluate:8" {
			found = true
		}
		if a == "browser_type:8" {
			found = true
		}
	}
	if !found {
		t.Fatalf("auto-mint audit seam not called for browser_type (audited=%v)", audited)
	}
}

// IN-30: the approval flow must not hold ONE global lock across DB calls —
// a slow lease store call for lease A must not stall lease B's authorization.
func TestApprovalFlowDoesNotBlockOtherLeasesDuringIO(t *testing.T) {
	fake := newFakeApprovalDeps()
	fake.leases[8] = fakeLeaseRow{status: "active"}
	release7 := make(chan struct{})
	entered8 := make(chan struct{}, 1)
	var once sync.Once
	deps := fake.deps()
	deps.LoadLease = func(leaseID int64) (LeaseState, error) {
		if leaseID == 7 {
			<-release7
		}
		if leaseID == 8 {
			once.Do(func() { close(entered8) })
		}
		return fake.load(leaseID)
	}
	flow, err := NewApprovalFlow(deps)
	if err != nil {
		t.Fatal(err)
	}

	done7 := make(chan ActionDecision, 1)
	go func() {
		done7 <- flow.Authorize(context.Background(), 7, "browser_type", json.RawMessage(`{}`))
	}()

	// Lease 8 must ride through while 7 is parked inside LoadLease.
	done8 := make(chan ActionDecision, 1)
	go func() {
		done8 <- flow.Authorize(context.Background(), 8, "browser_type", json.RawMessage(`{}`))
	}()

	select {
	case d8 := <-done8:
		if d8.Outcome != OutcomeApprovalRequired {
			t.Fatalf("lease 8 decision = %+v, want APPROVAL_REQUIRED", d8)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("lease 8 authorization blocked behind lease 7's in-flight DB call (global lock across IO)")
	}
	close(release7)
	select {
	case d7 := <-done7:
		if d7.Outcome != OutcomeApprovalRequired {
			t.Fatalf("lease 7 decision = %+v, want APPROVAL_REQUIRED", d7)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("lease 7 authorization never completed after release")
	}
	<-entered8
}
