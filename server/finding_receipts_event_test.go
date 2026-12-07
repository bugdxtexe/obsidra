package server

import (
	"strings"
	"testing"
)

// TestAppendVerificationEventSurfacesSinkFailure: a host-executed receipt
// verifies the finding BEFORE the audit event is written, so the event insert
// cannot be rolled back with it. The helper must therefore propagate the sink
// failure to the caller (the tool surfaces it in its result) instead of
// swallowing it and leaving a verified finding with no audit trail.
func TestAppendVerificationEventSurfacesSinkFailure(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)

	// Happy path: the sink accepts the event.
	if err := s.appendVerificationEvent(f.FindingID, 42, "https://evidence.local/app.apk"); err != nil {
		t.Fatalf("happy-path verification event failed: %v", err)
	}

	// Broken sink: the failure must come back, naming the broken table.
	if _, err := s.m.pg.Exec(`ALTER TABLE findings_events RENAME TO findings_events_receipt_broken`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`ALTER TABLE findings_events_receipt_broken RENAME TO findings_events`) })

	err := s.appendVerificationEvent(f.FindingID, 43, "https://evidence.local/app.apk")
	if err == nil {
		t.Fatal("broken audit sink must surface an error, not swallow it")
	}
	if !strings.Contains(err.Error(), "findings_events") {
		t.Fatalf("error should name the audit sink, got: %v", err)
	}
}
