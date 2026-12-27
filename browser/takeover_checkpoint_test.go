package browser

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"obsidra/db"
)

func TestManagerCheckpointWithMetaWritesPageURLAndTakeoverProvenance(t *testing.T) {
	lease := supTestLease(t, 71, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()
	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer sess.Close(ctx)
	if err := sess.Navigate(ctx, "https://scope.test/start"); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	seq, err := h.mgr.CheckpointWithMeta(ctx, lease.ID, CheckpointMeta{PageURL: "https://scope.test/login", TakeoverID: 42, Operator: "obsidra"})
	if err != nil || seq != 1 {
		t.Fatalf("CheckpointWithMeta = %d, %v", seq, err)
	}
	env := mgrReadCheckpoint(t, lease.ArtifactRoot, seq)
	if env.Version != checkpointVersion || env.PageURL != "https://scope.test/login" || env.TakeoverID != 42 || env.Operator != "obsidra" {
		t.Fatalf("checkpoint envelope = %+v", env)
	}
	if env.LeaseID != lease.ID || env.TaskID != lease.TaskID || env.Engine != lease.Engine {
		t.Fatalf("checkpoint provenance = %+v", env)
	}
}

func TestManagerRestoreRejectsInvalidCheckpointPageURL(t *testing.T) {
	lease := supTestLease(t, 72, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()
	env := checkpointEnvelope{
		Version: 2, LeaseID: lease.ID, TaskID: lease.TaskID, Engine: lease.Engine, Seq: 1,
		CreatedAt: time.Now().UTC(), StorageState: json.RawMessage(`{"cookies":[],"origins":[]}`),
		PageURL: "javascript:alert(1)",
	}
	if err := writeCheckpointFile(lease.ArtifactRoot, env); err != nil {
		t.Fatalf("write checkpoint: %v", err)
	}
	if _, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner); !errors.Is(err, ErrManagerCheckpointImport) {
		t.Fatalf("OpenSession err = %v, want ErrManagerCheckpointImport", err)
	}
}

func TestManagerRestoreNavigatesToCheckpointPageURL(t *testing.T) {
	lease := supTestLease(t, 73, "fake-engine")
	backend := mgrNewBackend("fake-engine", "sleep 300", true)
	h := mgrNewHarness(t, lease, map[string]Backend{"fake-engine": backend}, SuperviseOptions{}, mgrExplicitOpts)
	ctx := context.Background()
	env := checkpointEnvelope{
		Version: 2, LeaseID: lease.ID, TaskID: lease.TaskID, Engine: lease.Engine, Seq: 1,
		CreatedAt: time.Now().UTC(), StorageState: json.RawMessage(`{"cookies":[],"origins":[]}`),
		PageURL: "https://scope.test/restored",
	}
	if err := writeCheckpointFile(lease.ArtifactRoot, env); err != nil {
		t.Fatalf("write checkpoint: %v", err)
	}
	sess, err := h.mgr.OpenSession(ctx, lease.ID, lease.Owner)
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}
	defer sess.Close(ctx)
	status, ok := h.mgr.Status(lease.ID)
	if !ok || status.ResumedFrom != 1 {
		t.Fatalf("status after restore = %+v, %v", status, ok)
	}
}

var _ = db.BrowserLeaseStatusActive
