package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/traffic"
)

// taskBindingStore builds a Store backed only by the traffic SQLite index (no
// PostgreSQL), enough to exercise ownership checks and transcript snapshots in
// prepare/prepareBound.
func taskBindingStore(t *testing.T) (*Store, *traffic.Traffic, string) {
	t.Helper()
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("open traffic: %v", err)
	}
	t.Cleanup(func() { tr.Close() })
	return New(nil, tr, filepath.Join(dir, "evidence")), tr, dir
}

func seedTaskExchange(t *testing.T, tr *traffic.Traffic, id string, taskID int64, respBody []byte) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,duration_ms)
VALUES(?,?,'fixture.local','POST','/test',?,200,'text/plain',2,?,'',?,0)`, id, time.Now().Unix(), "https://fixture.local/"+id, len(respBody), taskID); err != nil {
		t.Fatalf("seed exchange %s: %v", id, err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, "POST /test HTTP/1.1\nHost: fixture.local\n", []byte("{}"), "HTTP 200\nContent-Type: text/plain\n", respBody); err != nil {
		t.Fatalf("seed exchange body %s: %v", id, err)
	}
}

func seedStreamExchange(t *testing.T, tr *traffic.Traffic, id string, taskID int64, contentType string, status int, respHead, reqBody string, msgs [][3]string) {
	t.Helper()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,duration_ms)
VALUES(?,?,'stream.local','GET','/stream',?,?,?,?,0,'',?,0)`, id, time.Now().Unix(), "https://stream.local/"+id, status, contentType, len(reqBody), taskID); err != nil {
		t.Fatalf("seed stream exchange %s: %v", id, err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,NULL)`,
		id, "GET /stream HTTP/1.1\nHost: stream.local\n", []byte(reqBody), respHead); err != nil {
		t.Fatalf("seed stream body %s: %v", id, err)
	}
	for i, m := range msgs {
		if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,truncated) VALUES(?,?,?,?,?,?,?,0,?,?,0)`,
			id, i+1, time.Now().Unix(), m[0], 1, m[1], "", len(m[2]), []byte(m[2])); err != nil {
			t.Fatalf("seed stream message %s/%d: %v", id, i+1, err)
		}
	}
}

func TestPrepareBoundEnforcesTaskOwnership(t *testing.T) {
	s, tr, _ := taskBindingStore(t)
	ctx := context.Background()
	seedTaskExchange(t, tr, "owned", 7, []byte("owned body"))
	seedTaskExchange(t, tr, "other", 8, []byte("other body"))
	seedTaskExchange(t, tr, "unowned", 0, []byte("unowned body"))

	// Legacy prepare (used by Record/Bind) stays permissive: every exchange is
	// accepted regardless of attribution.
	legacy, err := s.prepare(ctx, []db.TrafficRef{{TrafficID: "other"}, {TrafficID: "unowned"}})
	if err != nil || len(legacy) != 2 {
		t.Fatalf("legacy prepare len=%d err=%v, want 2,nil", len(legacy), err)
	}

	// Strict task binding accepts only the task's own exchange.
	out, err := s.prepareBound(ctx, 7, []db.TrafficRef{{TrafficID: "owned", Role: "proof"}}, false)
	if err != nil || len(out) != 1 {
		t.Fatalf("prepareBound(owned) len=%d err=%v", len(out), err)
	}
	if out[0].Snapshot.RespLen != int64(len("owned body")) || out[0].Snapshot.URL != "https://fixture.local/owned" {
		t.Fatalf("owned snapshot=%+v", out[0].Snapshot)
	}
	for _, id := range []string{"other", "unowned", "missing"} {
		if _, err := s.prepareBound(ctx, 7, []db.TrafficRef{{TrafficID: id}}, false); err == nil {
			t.Fatalf("prepareBound accepted %q for task 7", id)
		} else if id == "other" && !strings.Contains(err.Error(), "does not belong to this task") {
			t.Fatalf("other-task error=%v, want does-not-belong", err)
		} else if id == "unowned" && !strings.Contains(err.Error(), "does not belong to this task") {
			t.Fatalf("unowned error=%v, want does-not-belong", err)
		} else if id == "missing" && !strings.Contains(err.Error(), "does not exist in the live capture") {
			t.Fatalf("missing error=%v, want does-not-exist", err)
		}
	}
	if _, err := s.prepareBound(ctx, 0, []db.TrafficRef{{TrafficID: "owned"}}, false); err == nil {
		t.Fatal("task-bound prepare without a task owner succeeded")
	}

	// Operator path: the finding's own task traffic OR an unowned exchange, never
	// another task's exchange.
	if out, err := s.prepareBound(ctx, 7, []db.TrafficRef{{TrafficID: "owned"}, {TrafficID: "unowned"}}, true); err != nil || len(out) != 2 {
		t.Fatalf("allowUnowned(task 7) len=%d err=%v, want 2,nil", len(out), err)
	}
	if _, err := s.prepareBound(ctx, 7, []db.TrafficRef{{TrafficID: "other"}}, true); err == nil {
		t.Fatal("allowUnowned accepted another task's exchange")
	}
	// Unassigned finding (owner 0): only unowned exchanges.
	if out, err := s.prepareBound(ctx, 0, []db.TrafficRef{{TrafficID: "unowned"}}, true); err != nil || len(out) != 1 {
		t.Fatalf("allowUnowned(owner 0) len=%d err=%v, want 1,nil", len(out), err)
	}
	if _, err := s.prepareBound(ctx, 0, []db.TrafficRef{{TrafficID: "owned"}}, true); err == nil {
		t.Fatal("allowUnowned(owner 0) accepted task-owned exchange")
	}
}

func TestPrepareBoundUsesStreamTranscriptAsEvidence(t *testing.T) {
	s, tr, _ := taskBindingStore(t)
	ctx := context.Background()

	// WebSocket: client and server messages become the request and response
	// bodies of the evidence snapshot, framed with explicit byte lengths.
	seedStreamExchange(t, tr, "ws-1", 7, "websocket", 101, "HTTP/1.1 101 Switching Protocols\n",
		"", [][3]string{
			{"c2s", "message", `{"op":"subscribe"}`},
			{"s2c", "message", `{"ok":true}`},
		})
	// SSE: only the server messages become the response; the request stays the
	// ordinary recorded request.
	seedStreamExchange(t, tr, "sse-1", 7, "text/event-stream", 200, "HTTP 200\nContent-Type: text/event-stream\n",
		"{}", [][3]string{
			{"s2c", "tick", `{"n":2}`},
		})

	out, err := s.prepareBound(ctx, 7, []db.TrafficRef{{TrafficID: "ws-1"}, {TrafficID: "sse-1"}}, false)
	if err != nil || len(out) != 2 {
		t.Fatalf("prepareBound streams len=%d err=%v", len(out), err)
	}
	ws := out[0].Snapshot
	wantC2S := fmt.Sprintf("#1 bytes=%d\n%s\n", len(`{"op":"subscribe"}`), `{"op":"subscribe"}`)
	wantS2C := fmt.Sprintf("#2 bytes=%d\n%s\n", len(`{"ok":true}`), `{"ok":true}`)
	if ws.ContentType != "websocket" || ws.Status != 101 {
		t.Fatalf("ws snapshot metadata=%+v", ws)
	}
	if ws.ReqLen != int64(len(wantC2S)) || ws.RespLen != int64(len(wantS2C)) {
		t.Fatalf("ws snapshot lengths req=%d resp=%d, want %d/%d", ws.ReqLen, ws.RespLen, len(wantC2S), len(wantS2C))
	}
	if want := sha256Hex(wantC2S); ws.ReqHash != want {
		t.Fatalf("ws req hash=%s, want %s", ws.ReqHash, want)
	}
	if want := sha256Hex(wantS2C); ws.RespHash != want {
		t.Fatalf("ws resp hash=%s, want %s", ws.RespHash, want)
	}
	req, err := readBody(s, ws, "request")
	if err != nil || req != wantC2S {
		t.Fatalf("ws request body=%q err=%v, want %q", req, err, wantC2S)
	}
	resp, err := readBody(s, ws, "response")
	if err != nil || resp != wantS2C {
		t.Fatalf("ws response body=%q err=%v, want %q", resp, err, wantS2C)
	}

	sse := out[1].Snapshot
	wantSSE := fmt.Sprintf("#1 bytes=%d tick\n%s\n", len(`{"n":2}`), `{"n":2}`)
	if sse.ContentType != "text/event-stream" || sse.ReqLen != 2 || sse.ReqHash != sha256Hex("{}") {
		t.Fatalf("sse snapshot request not preserved: %+v", sse)
	}
	if sse.RespLen != int64(len(wantSSE)) || sse.RespHash != sha256Hex(wantSSE) {
		t.Fatalf("sse snapshot response len=%d hash=%s, want %d/%s", sse.RespLen, sse.RespHash, len(wantSSE), sha256Hex(wantSSE))
	}
	resp, err = readBody(s, sse, "response")
	if err != nil || resp != wantSSE {
		t.Fatalf("sse response body=%q err=%v, want %q", resp, err, wantSSE)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func readBody(s *Store, snapshot db.TrafficEvidenceSnapshot, side string) (string, error) {
	f, _, err := s.OpenBody(snapshot, side)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	return string(b), err
}

func TestTaskBoundAPIsValidateBeforeTouchingDatabase(t *testing.T) {
	s, tr, _ := taskBindingStore(t)
	ctx := context.Background()
	seedTaskExchange(t, tr, "owned", 7, []byte("ok"))

	if ok, err := s.TrafficExistsForTask(ctx, 7, "owned"); err != nil || !ok {
		t.Fatalf("TrafficExistsForTask(7)=%v,%v want true,nil", ok, err)
	}
	if ok, err := s.TrafficExistsForTask(ctx, 8, "owned"); err != nil || ok {
		t.Fatalf("TrafficExistsForTask(8)=%v,%v want false,nil", ok, err)
	}
	if ok, err := s.TrafficExistsForTask(ctx, 7, "missing"); err != nil || ok {
		t.Fatalf("TrafficExistsForTask(missing)=%v,%v want false,nil", ok, err)
	}
	var nilStore *Store
	if _, err := nilStore.TrafficExistsForTask(ctx, 7, "owned"); err == nil {
		t.Fatal("nil store TrafficExistsForTask succeeded")
	}
	noTraffic := &Store{}
	if _, err := noTraffic.TrafficExistsForTask(ctx, 7, "owned"); err == nil {
		t.Fatal("store without traffic TrafficExistsForTask succeeded")
	}

	if _, err := s.BindForTask(ctx, 0, 1, nil); err == nil {
		t.Fatal("BindForTask without task succeeded")
	}
	if _, err := s.RecordForTask(ctx, db.RecordFindingInput{}, nil); err == nil {
		t.Fatal("RecordForTask without task succeeded")
	}
	if _, err := s.BindForTask(ctx, 7, 1, []db.TrafficRef{{TrafficID: "owned"}}); err == nil {
		// No PostgreSQL in this unit test: s.DB is nil, so the call must fail
		// cleanly rather than panic.
		t.Fatal("BindForTask with nil DB succeeded")
	}
}

// TestBindForTaskOwnershipWithPostgres covers the finding-ownership checks and
// end-to-end task-bound binding against PostgreSQL. It is skipped unless
// OBSIDRA_PG_DSN is configured (same convention as the other evidence tests).
func TestBindForTaskOwnershipWithPostgres(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	seedTaskExchange(t, s.Traffic, "owned-1", in.TaskID, []byte("owned proof"))
	seedTaskExchange(t, s.Traffic, "other-1", in.TaskID+999999, []byte("other proof"))
	seedTaskExchange(t, s.Traffic, "unowned-1", 0, []byte("unowned proof"))

	// RecordForTask refuses another task's exchange and writes nothing.
	if _, err := s.RecordForTask(ctx, in, []db.TrafficRef{{TrafficID: "other-1", Role: "proof"}}); err == nil {
		t.Fatal("RecordForTask accepted another task's exchange")
	}
	rec, err := s.RecordForTask(ctx, in, []db.TrafficRef{{TrafficID: "owned-1", Role: "proof"}})
	if err != nil {
		t.Fatalf("RecordForTask owned: %v", err)
	}
	if len(rec.Traffic.Bindings) != 1 || rec.Traffic.Bindings[0].Snapshot.RespLen != int64(len("owned proof")) {
		t.Fatalf("RecordForTask bindings=%+v", rec.Traffic)
	}

	// Same-task binding works; unowned/other-task are refused.
	if out, err := s.BindForTask(ctx, in.TaskID, rec.FindingID, []db.TrafficRef{{TrafficID: "owned-1"}}); err != nil || len(out.Bindings) != 1 {
		t.Fatalf("BindForTask same task len=%d err=%v", len(out.Bindings), err)
	}
	if _, err := s.BindForTask(ctx, in.TaskID, rec.FindingID, []db.TrafficRef{{TrafficID: "unowned-1"}}); err == nil {
		t.Fatal("BindForTask accepted unowned exchange")
	}
	if _, err := s.BindForTask(ctx, in.TaskID, rec.FindingID, []db.TrafficRef{{TrafficID: "other-1"}}); err == nil {
		t.Fatal("BindForTask accepted another task's exchange")
	}

	// A finding owned by another task is refused before its traffic is read.
	otherTask, err := s.DB.CreateTask("evidence other task "+t.Name(), "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.DeleteFindingsByTask(otherTask.ID); s.DB.DeleteTask(otherTask.ID) })
	inOther := in
	inOther.TaskID = otherTask.ID
	inOther.ExplorationID = otherTask.ExplorationID
	otherRec, err := s.RecordForTask(ctx, inOther, nil)
	if err != nil {
		t.Fatalf("RecordForTask other task (empty refs): %v", err)
	}
	seedTaskExchange(t, s.Traffic, "other-owned", otherTask.ID, []byte("other task proof"))
	if _, err := s.BindForTask(ctx, in.TaskID, otherRec.FindingID, []db.TrafficRef{{TrafficID: "other-owned"}}); !errors.Is(err, errFindingOfAnotherTask) {
		t.Fatalf("cross-task finding binding err=%v, want errFindingOfAnotherTask", err)
	}
	// The operator path accepts an unowned exchange on the task's finding but
	// still refuses the other task's traffic.
	if out, err := s.BindAllowUnowned(ctx, rec.FindingID, []db.TrafficRef{{TrafficID: "unowned-1"}}); err != nil || len(out.Bindings) != 2 {
		t.Fatalf("BindAllowUnowned len=%d err=%v, want 2,nil", len(out.Bindings), err)
	}
	if _, err := s.BindAllowUnowned(ctx, rec.FindingID, []db.TrafficRef{{TrafficID: "other-1"}}); err == nil {
		t.Fatal("BindAllowUnowned accepted another task's exchange")
	}
	if _, err := s.RecordForTask(ctx, in, []db.TrafficRef{{TrafficID: "missing"}}); err == nil {
		t.Fatal("RecordForTask accepted a missing exchange")
	} else if !strings.Contains(err.Error(), fmt.Sprintf("traffic %s", "missing")) {
		t.Fatalf("missing exchange error=%v", err)
	}
}
