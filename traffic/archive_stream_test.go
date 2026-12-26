package traffic

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTrafficArchivePreservesTaskStreamMessagesAndTiming verifies the portable
// archive carries task attribution, duration and WebSocket/SSE messages
// (including spilled payload blobs), not just ordinary HTTP exchanges.
func TestTrafficArchivePreservesTaskStreamMessagesAndTiming(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	const (
		id   = "stream-archive-1"
		host = "stream-archive.example"
	)
	big := make([]byte, maxStreamInline+32)
	for i := range big {
		big[i] = byte('a' + i%26)
	}
	sum := sha256.Sum256(big)
	hash := hex.EncodeToString(sum[:])
	blobPath := filepath.Join(dir, "_blobs", "sha256", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(blobPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blobPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,duration_ms)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`, id, 100, host, "GET", "/stream", "wss://"+host+"/stream", 101,
		"websocket", 0, 0, "", 77, 456); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		id, "GET /stream HTTP/1.1\nHost: "+host+"\n", []byte{}, "HTTP/1.1 101 Switching Protocols\n", []byte{}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id, 1, 101, "c2s", 1, "", "", 0, 5, []byte("hello"), nil, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id, 2, 102, "s2c", 2, "", "", 0, len(big), []byte("preview"), hash, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`, hash, id); err != nil {
		t.Fatal(err)
	}

	archiveDir := filepath.Join(t.TempDir(), "traffic")
	if n, err := tr.ExportHosts([]string{host}, archiveDir); err != nil || n != 1 {
		t.Fatalf("ExportHosts n=%d err=%v", n, err)
	}
	raw, err := os.ReadFile(filepath.Join(archiveDir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !containsAll(string(raw), `"task_id":77`, `"duration_ms":456`, `"stream_messages"`, `"payload_blob":"`+hash+`"`) {
		t.Fatalf("archive manifest missing task/timing/stream fields: %s", raw)
	}
	stage, err := tr.StageDeleteHostsExact([]string{host})
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.Commit(); err != nil {
		t.Fatal(err)
	}
	if n, err := tr.ImportArchive(archiveDir); err != nil || n != 1 {
		t.Fatalf("ImportArchive n=%d err=%v", n, err)
	}
	var taskID, duration int64
	if err := tr.DB().QueryRow(`SELECT task_id,duration_ms FROM exchanges WHERE id=?`, id).Scan(&taskID, &duration); err != nil {
		t.Fatal(err)
	}
	if taskID != 77 || duration != 456 {
		t.Fatalf("restored task=%d duration=%d, want 77/456", taskID, duration)
	}
	msgs, total, err := tr.StreamMessages(id, 0, 10)
	if err != nil || total != 2 || len(msgs) != 2 {
		t.Fatalf("restored stream messages total=%d len=%d err=%v", total, len(msgs), err)
	}
	if msgs[0].Seq != 1 || msgs[0].Payload != "hello" || msgs[1].Blob != hash {
		t.Fatalf("restored stream messages = %+v", msgs)
	}
	restored, err := os.ReadFile(filepath.Join(dir, "_blobs", "sha256", hash[:2], hash+".bin"))
	if err != nil || string(restored) != string(big) {
		t.Fatalf("restored stream payload blob err=%v len=%d want=%d", err, len(restored), len(big))
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
