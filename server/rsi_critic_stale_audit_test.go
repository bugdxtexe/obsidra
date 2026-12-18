package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// A critic review is an opinion about one evidence packet. If evidence changes
// while the (up to 60s) critic call is in flight, the verdict must not be
// applied to the new packet: no operator-driven overturn/downgrade.
func TestAuditStaleOperatorCriticVerdictDoesNotMutateChangedFinding(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	t.Setenv("OBSIDRA_CRITIC", "")
	rsiCleanupSetting(t, pg, db.SettingRSICriticMode, db.SettingRSIAutomationPaused)
	if err := pg.SetSetting(db.SettingRSICriticMode, db.RSICriticModeOn); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("audit stale critic operator task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "audit stale operator critic", "high", "summary", "old evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })
	if err := pg.SetFindingVerification(fid, db.VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(ctx, `UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	hooked := false
	var bumpErr error
	s.criticChallengeFn = func(ctx context.Context, evidence string) (string, string, error) {
		if !hooked {
			hooked = true
			// A worker strengthens/changes the finding while the critic call is in flight.
			_, bumpErr = pg.ExecContext(ctx, `UPDATE findings SET evidence_version=evidence_version+1, report='new evidence report', evidence='new evidence body' WHERE id=$1`, fid)
		}
		return db.CriticVerdictOverturn, "stale review overturns claim", nil
	}
	rec := rsiMemoryCall(s.rsiFindingChallenge, http.MethodPost,
		"/api/rsi/findings/"+fmt.Sprint(fid)+"/challenge",
		`{"reason":"operator asks for review","evidence":"old evidence text"}`,
		map[string]string{"id": fmt.Sprint(fid)})
	if bumpErr != nil {
		t.Fatalf("concurrent finding update failed: %v", bumpErr)
	}
	f, err := pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("load finding: %v %v", f, err)
	}
	t.Logf("stale operator critic: http=%d finding.status=%q evidence_version=%d body=%s", rec.Code, f.Status, f.EvidenceVersion, rec.Body.String())
	if rec.Code == http.StatusOK {
		t.Fatalf("stale critic verdict was accepted: %s", rec.Body.String())
	}
	if f.EvidenceVersion != 1 || f.Status != db.FindingConfirmed {
		t.Fatalf("stale critic verdict mutated changed finding: status=%q evidence_version=%d, want confirmed/1", f.Status, f.EvidenceVersion)
	}
}

// The automatic sweeper has the same stale-packet path and must also refuse to
// apply a verdict recorded against an older evidence_version.
func TestAuditStaleSweeperCriticVerdictDoesNotMutateChangedFinding(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	t.Setenv("OBSIDRA_CRITIC", "")
	rsiCleanupSetting(t, pg, db.SettingRSICriticMode, db.SettingRSIAutomationPaused)
	if err := pg.SetSetting(db.SettingRSICriticMode, db.RSICriticModeOn); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSetting(db.SettingRSIAutomationPaused, "false"); err != nil {
		t.Fatal(err)
	}
	task, err := pg.CreateTask("audit stale critic sweeper task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	fid, err := pg.AddFinding(task.ID, 0, "idor", "audit stale sweeper critic", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.DeleteFinding(fid) })
	if err := pg.SetFindingVerification(fid, db.VerificationVerified, 3, "proof"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.ExecContext(ctx, `UPDATE findings SET report='## proof report' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.SetFindingStatus(fid, db.FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.RecordFindingCounterevidence(ctx, fid, "new durable counterevidence for stale sweeper audit", "operator"); err != nil {
		t.Fatal(err)
	}
	hooked := false
	var bumpErr error
	s.criticChallengeFn = func(ctx context.Context, evidence string) (string, string, error) {
		if strings.Contains(evidence, fmt.Sprintf(`"finding_id":%d`, fid)) && !hooked {
			hooked = true
			_, bumpErr = pg.ExecContext(ctx, `UPDATE findings SET evidence_version=evidence_version+1, evidence='changed by concurrent worker' WHERE id=$1`, fid)
			return db.CriticVerdictOverturn, "stale sweeper overturn", nil
		}
		return db.CriticVerdictUpheld, "unrelated candidate", nil
	}
	s.runRSICriticSweeperTick(ctx, time.Now().UTC().Add(2*time.Second))
	if bumpErr != nil {
		t.Fatalf("concurrent finding update failed: %v", bumpErr)
	}
	f, err := pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("load finding: %v %v", f, err)
	}
	reviews, _, rerr := pg.ListCriticReviews(ctx, fid, 20, 0)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var latest *db.CriticReview
	if len(reviews) > 0 {
		latest = &reviews[0]
	}
	t.Logf("stale sweeper critic: hooked=%v finding.status=%q evidence_version=%d reviews=%d latest=%+v", hooked, f.Status, f.EvidenceVersion, len(reviews), latest)
	if !hooked || f.EvidenceVersion != 1 {
		t.Fatalf("test premise failed: hooked=%v evidence_version=%d (want hook executed and version 1)", hooked, f.EvidenceVersion)
	}
	if f.Status != db.FindingConfirmed {
		t.Fatalf("stale sweeper verdict mutated changed finding to %q", f.Status)
	}
	// The stale verdict may be retained as history, but must not have been
	// applied. The key assertion is that this finding stayed confirmed at the
	// new evidence version.
	_ = latest
}
