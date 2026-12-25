package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A pre-SQLite exchange lives only in request.http/response.http as whole raw
// messages. Exporting it must split head and body; otherwise the imported row
// carries the body in req_head/resp_head with empty body fields, and evidence
// verification fails because it reads 0 bytes when req_len says more.
func TestTrafficArchiveLegacyRoundTripSplitsHeadAndBody(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	const (
		host = "legacy-archive.example"
		id   = "legacy-archive-1"
	)
	reqHead := "POST /old HTTP/1.1\nHost: legacy-archive.example\nContent-Type: text/plain\n"
	reqBody := []byte("legacy-request-body-123")
	respHead := "HTTP/1.1 200 OK\nContent-Type: text/plain\n"
	respBody := []byte("legacy-response-body-456")
	rel := filepath.Join(sanitize(host), "POST", id)
	exDir := filepath.Join(dir, rel)
	if err := os.MkdirAll(exDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exDir, "request.http"), append([]byte(reqHead+"\n"), reqBody...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(exDir, "response.http"), append([]byte(respHead+"\n"), respBody...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, 1, host, "POST", "/old", "https://"+host+"/old", 200,
		"text/plain", len(reqBody), len(respBody), rel); err != nil {
		t.Fatal(err)
	}

	archiveDir := filepath.Join(t.TempDir(), "archive")
	count, err := tr.ExportHosts([]string{host}, archiveDir)
	if err != nil || count != 1 {
		t.Fatalf("ExportHosts count=%d err=%v", count, err)
	}
	raw, err := os.ReadFile(filepath.Join(archiveDir, "traffic.json"))
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ArchiveSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Exchanges) != 1 {
		t.Fatalf("archive exchanges = %d, want 1", len(snapshot.Exchanges))
	}
	exported := snapshot.Exchanges[0]
	if strings.Contains(exported.ReqHead, string(reqBody)) || strings.Contains(exported.RespHead, string(respBody)) {
		t.Fatalf("legacy body remained inside head: req=%q resp=%q", exported.ReqHead, exported.RespHead)
	}
	if !bytes.Equal(exported.ReqBody, reqBody) || !bytes.Equal(exported.RespBody, respBody) {
		t.Fatalf("legacy body not split: req=%q resp=%q", exported.ReqBody, exported.RespBody)
	}

	// Re-import into a fresh store, as a restore would.
	tr2, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr2.Close()
	imported, err := tr2.ImportArchive(archiveDir)
	if err != nil || imported != 1 {
		t.Fatalf("ImportArchive imported=%d err=%v", imported, err)
	}
	req, resp, err := tr2.Get(id)
	if err != nil {
		t.Fatalf("Get restored legacy exchange: %v", err)
	}
	if !strings.Contains(req, string(reqBody)) || !strings.Contains(resp, string(respBody)) {
		t.Fatalf("restored raw text missing body: req=%q resp=%q", req, resp)
	}
	// Evidence streaming must read exactly the recorded body lengths; this is
	// the length/checksum check that failed when the body stayed in the head.
	if err := tr2.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
		rb, err := io.ReadAll(e.Request)
		if err != nil {
			return err
		}
		pb, err := io.ReadAll(e.Response)
		if err != nil {
			return err
		}
		if int64(len(rb)) != e.ReqLen || !bytes.Equal(rb, reqBody) {
			t.Errorf("restored request body len=%d want %d body=%q", len(rb), e.ReqLen, rb)
		}
		if int64(len(pb)) != e.RespLen || !bytes.Equal(pb, respBody) {
			t.Errorf("restored response body len=%d want %d body=%q", len(pb), e.RespLen, pb)
		}
		if strings.Contains(e.ReqHead, string(reqBody)) || strings.Contains(e.RespHead, string(respBody)) {
			t.Errorf("body leaked back into restored head: req=%q resp=%q", e.ReqHead, e.RespHead)
		}
		return nil
	}); err != nil {
		t.Fatalf("ReadEvidence restored exchange: %v", err)
	}
}

// Archives written before the legacy split carry the whole raw message in
// req_head/resp_head with empty body fields. Import repairs that shape when
// the trailing body length matches the recorded length.
func TestTrafficArchiveImportsOldWholeMessageInHead(t *testing.T) {
	const (
		host = "old-archive.example"
		id   = "old-archive-1"
	)
	reqBody := []byte("old-archive-request-body")
	respBody := []byte("old-archive-response-body")
	snapshot := ArchiveSnapshot{
		Version: 1,
		Exchanges: []ArchiveExchange{{
			ID: id, TS: 1, Host: host, Method: "GET", URLTemplate: "/x",
			URL: "https://" + host + "/x", Status: 200, ContentType: "text/plain",
			ReqLen: len(reqBody), RespLen: len(respBody),
			ReqHead:  "GET /x HTTP/1.1\nHost: " + host + "\n\n" + string(reqBody),
			RespHead: "HTTP/1.1 200 OK\nContent-Type: text/plain\n\n" + string(respBody),
		}},
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	archiveDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(archiveDir, "traffic.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	imported, err := tr.ImportArchive(archiveDir)
	if err != nil || imported != 1 {
		t.Fatalf("ImportArchive imported=%d err=%v", imported, err)
	}
	if err := tr.ReadEvidence(context.Background(), []string{id}, func(e EvidenceExchange) error {
		rb, _ := io.ReadAll(e.Request)
		pb, _ := io.ReadAll(e.Response)
		if !bytes.Equal(rb, reqBody) || !bytes.Equal(pb, respBody) {
			t.Errorf("repaired bodies = %q / %q", rb, pb)
		}
		if int64(len(rb)) != e.ReqLen || int64(len(pb)) != e.RespLen {
			t.Errorf("repaired lengths = %d/%d, want %d/%d", len(rb), len(pb), e.ReqLen, e.RespLen)
		}
		if strings.Contains(e.ReqHead, string(reqBody)) || strings.Contains(e.RespHead, string(respBody)) {
			t.Errorf("body still in head: %q / %q", e.ReqHead, e.RespHead)
		}
		return nil
	}); err != nil {
		t.Fatalf("ReadEvidence old archive: %v", err)
	}
}
