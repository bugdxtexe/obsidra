package server

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	pgdb "obsidra/db"
	"obsidra/traffic"
)

type reconArchiveServerFixture struct {
	server        *Server
	job           *pgdb.TaskArchive
	taskID        int64
	assetID       int64
	host          string
	trafficMarker string
}

func newReconArchiveServerFixture(t *testing.T, label string) reconArchiveServerFixture {
	t.Helper()
	dataDir := t.TempDir()
	m, err := NewManager(dataDir, "")
	if err != nil {
		t.Skipf("open isolated archive manager (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	tr, err := traffic.Open(filepath.Join(dataDir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m.traffic = tr
	task, err := m.CreateTask("recon archive "+label, "coordinate traffic and observation ownership", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID := mustTaskID(t, task.ID)
	// Pause before New starts restoreTaskRuntimes. Otherwise that startup path
	// can still launch goal seeding for this brand-new task after the fixture
	// replaces s.ctx with the live test context; those exploration_nodes/edges/
	// activity writes would race the snapshot and correctly trip PLAT-03's new
	// stale-snapshot conflict. Archive is only legal for a quiescent task.
	if err := m.pg.SetPaused(taskID, true); err != nil {
		t.Fatal(err)
	}
	host := fmt.Sprintf("archive-%s-%d.example.test", label, taskID)
	assetID, err := m.Assets().UpsertRootDomain(pgdb.UpsertRootDomainReq{Domain: host, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.DeleteTask(taskID)
		_, _ = m.Assets().DeleteByIDs([]int64{assetID})
	})
	trafficTree := filepath.Join(dataDir, "traffic", host, "GET", label)
	if err := os.MkdirAll(trafficTree, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(trafficTree, "request.http")
	if err := os.WriteFile(marker, []byte("ordinary archived traffic"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
 VALUES(?,?,?,?,?,?,?,?,?,?,?)`, label, 1, host, "GET", "/", "https://"+host+"/", 200, "text/plain", 0, 0, filepath.Join(host, "GET", label)); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, err := New(ctx, m, dataDir, dataDir, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	s.archiveWG.Wait()
	<-s.side.done
	// The background workers are stopped, but the direct archive call still needs
	// a live context for evidence and stage operations.
	s.ctx = t.Context()
	archive, err := m.pg.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	job, err := m.pg.ClaimTaskArchiveJob(t.Context())
	if err != nil || job == nil || job.ID != archive.ID || job.State != pgdb.Archiving {
		t.Fatalf("claim archive fixture: job=%+v err=%v", job, err)
	}
	return reconArchiveServerFixture{server: s, job: job, taskID: taskID, assetID: assetID, host: host, trafficMarker: marker}
}

func waitForReconArchivePhase(t *testing.T, fixture reconArchiveServerFixture, done <-chan error, want string) {
	t.Helper()
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var phase string
		if err := fixture.server.m.pg.QueryRow(`SELECT phase FROM task_archives WHERE id=$1`, fixture.job.ID).Scan(&phase); err != nil {
			t.Fatal(err)
		}
		if phase == want {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("archive returned before phase %q: %v", want, err)
		case <-deadline.C:
			t.Fatalf("archive did not reach phase %q; current=%q", want, phase)
		case <-ticker.C:
		}
	}
}

func assertReconArchiveTraffic(t *testing.T, fixture reconArchiveServerFixture, wantRows int, wantAssetRows int) {
	t.Helper()
	var trafficRows int
	if err := fixture.server.m.traffic.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE host=?`, fixture.host).Scan(&trafficRows); err != nil {
		t.Fatal(err)
	}
	if trafficRows != wantRows {
		t.Fatalf("traffic rows=%d, want %d", trafficRows, wantRows)
	}
	_, statErr := os.Stat(fixture.trafficMarker)
	if wantRows == 1 && statErr != nil {
		t.Fatalf("traffic file missing after archive: %v", statErr)
	}
	if wantRows == 0 && !os.IsNotExist(statErr) {
		t.Fatalf("traffic file survived ordinary cleanup: %v", statErr)
	}
	var assets int
	if err := fixture.server.m.pg.QueryRow(`SELECT count(*) FROM assets WHERE id=$1`, fixture.assetID).Scan(&assets); err != nil {
		t.Fatal(err)
	}
	if assets != wantAssetRows {
		t.Fatalf("asset rows=%d, want %d", assets, wantAssetRows)
	}
}

func TestReconArchiveLateGlobalLinkPreservesTraffic(t *testing.T) {
	fixture := newReconArchiveServerFixture(t, "late-global-link")
	obs, err := fixture.server.m.pg.Recon().Upsert(pgdb.Observation{
		Kind: "endpoint", Canonical: fmt.Sprintf("https://%s/late-global", fixture.host),
		Sources: []map[string]any{{"source": "runtime"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = fixture.server.m.pg.Exec(`DELETE FROM recon_observations WHERE id=$1`, obs.ID) })
	dsn, _, err := pgdb.DSN()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	writer.SetMaxOpenConns(1)
	tx, err := writer.Begin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	if _, err := tx.Exec(`UPDATE recon_observations SET promoted_asset_id=$1 WHERE id=$2`, fixture.assetID, obs.ID); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- fixture.server.archiveTask(fixture.job) }()
	waitForReconArchivePhase(t, fixture, done, "compact_database")
	// The promotion was uncommitted during the snapshot. Committed before compaction's
	// table lock, it is foreign ownership and must be part of the traffic host check.
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("archive with late global link failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("archive did not finish after late link committed")
	}
	assertReconArchiveTraffic(t, fixture, 1, 1)
	var linked int
	if err := fixture.server.m.pg.QueryRow(`SELECT count(*) FROM recon_observations WHERE id=$1 AND promoted_asset_id=$2`, obs.ID, fixture.assetID).Scan(&linked); err != nil {
		t.Fatal(err)
	}
	if linked != 1 {
		t.Fatal("late global observation lost its asset link")
	}
}

func TestReconArchiveStillDeletesOrdinaryExclusiveTraffic(t *testing.T) {
	fixture := newReconArchiveServerFixture(t, "ordinary-exclusive")
	if err := fixture.server.archiveTask(fixture.job); err != nil {
		t.Fatal(err)
	}
	assertReconArchiveTraffic(t, fixture, 0, 0)
	var archived int
	if err := fixture.server.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1 AND archived_at IS NOT NULL`, fixture.taskID).Scan(&archived); err != nil {
		t.Fatal(err)
	}
	if archived != 1 {
		t.Fatal("ordinary archive did not compact its task row")
	}
}
