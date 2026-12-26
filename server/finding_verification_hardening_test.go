package server

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra/db"
	"obsidra/evidence"
)

// hardenedSnapshot stores raw as a response body in a database-less evidence
// store (same layout as evidence.hashPath) and returns the snapshot bound to it.
func hardenedSnapshot(t *testing.T, head string, raw []byte) (*evidence.Store, db.TrafficEvidenceSnapshot) {
	t.Helper()
	sum := sha256.Sum256(raw)
	hash := hex.EncodeToString(sum[:])
	dir := t.TempDir()
	path := filepath.Join(dir, "blobs", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return &evidence.Store{Dir: dir}, db.TrafficEvidenceSnapshot{RespHead: head, RespHash: hash, RespLen: int64(len(raw))}
}

func assessHardenedResponse(t *testing.T, rawURL, head string, raw []byte, quotes ...string) (status, note string) {
	t.Helper()
	store, snap := hardenedSnapshot(t, head, raw)
	snap.URL = rawURL
	bb, err := readClassifiedResponse(store, snap)
	if err != nil {
		t.Fatal(err)
	}
	return assessBoundQuotes(quotes, []boundBody{bb})
}

const (
	hardHeadURL = "https://target.example/go"
	proxyHead   = "HTTP 302\n" +
		"Location: https://evil.example/cb?x=Set-Cookie: role=admin\n" +
		"Set-Cookie: sid=abc123; Path=/; HttpOnly\n" +
		"Set-Cookie: theme=dark\n" +
		"X-Frame-Options: DENY\n" +
		"X-Empty:\n" +
		"Content-Type: text/html\n" +
		"Content-Length: 0\n" +
		"Content-Encoding: identity\n" +
		"Date: Tue, 01 Dec 2026 10:00:00 GMT\n"
	wireHead = "HTTP/1.1 302 Moved Temporarily\r\n" +
		"LOCATION:https://evil.example/\r\n" +
		"X-Folded: first\r\n" +
		"\t second: part\r\n" +
		"X-Late:\r\n" +
		" value on the next line\r\n" +
		"X-Injected:  yes  please \r\n" +
		"\r\n" +
		" X-Indented: not a header\r\n"
)

func TestHeaderLineQuotesAreCompleteAndExact(t *testing.T) {
	const location = "Location: https://evil.example/cb?x=Set-Cookie: role=admin"
	cases := []struct {
		name, head, quote string
		verified          bool
	}{
		{"redirect", proxyHead, location, true},
		{"name in other case, whitespace runs", proxyHead, "  LOCATION:   https://evil.example/cb?x=Set-Cookie:   role=admin ", true},
		{"value in other case", proxyHead, "Location: https://EVIL.example/cb?x=Set-Cookie: role=admin", false},
		{"start of the value", proxyHead, "Location: https://evil.example", false},
		{"value without the name", proxyHead, "https://evil.example/cb?x=Set-Cookie: role=admin", false},
		{"another header's name", proxyHead, "Refresh: https://evil.example/cb?x=Set-Cookie: role=admin", false},
		{"header text inside another value", proxyHead, "Set-Cookie: role=admin", false},
		{"complete cookie", proxyHead, "Set-Cookie: sid=abc123; Path=/; HttpOnly", true},
		{"cookie without its attributes", proxyHead, "Set-Cookie: sid=abc123", false},
		{"second of two equal names", proxyHead, "Set-Cookie: theme=dark", true},
		{"values of two lines joined", proxyHead, "Set-Cookie: sid=abc123; Path=/; HttpOnly, theme=dark", false},
		{"security header", proxyHead, "X-Frame-Options: DENY", true},
		{"no value", proxyHead, "X-Empty:", false},
		{"no value beside a header", proxyHead, location + "\nX-Empty: ", true},
		{"no value that is recorded beside a header", proxyHead, location + "\nX-Other:", false},
		{"value left out beside a header", proxyHead, location + "\nX-Frame-Options:", false},
		{"not a header line", proxyHead, "X-Frame-Options DENY", false},
		{"two lines", proxyHead, location + "\r\n\r\nX-Frame-Options: DENY\r\n", true},
		{"one line of two is not recorded", proxyHead, location + "\nX-Frame-Options: SAMEORIGIN", false},
		{"status line alone", proxyHead, "HTTP/1.1 302 Found", false},
		{"status line as recorded", proxyHead, "HTTP 302", false},
		{"status line and header", proxyHead, "HTTP/1.1 302 Found\n" + location, true},
		{"recorded status line and header", proxyHead, "HTTP 302\n" + location, true},
		{"wrong status", proxyHead, "HTTP/1.1 200 OK\n" + location, false},
		{"status line without a code", proxyHead, "HTTP/1.1\n" + location, false},
		{"claim in the status line", proxyHead, "HTTP 302 uid=0(root) gid=0(root)\n" + location, false},
		{"claim in the protocol", proxyHead, "HTTP/1.1,uid=0(root) 302 Found\n" + location, false},
		{"content type metadata alone", proxyHead, "Content-Type: text/html", false},
		{"content length metadata alone", proxyHead, "Content-Length: 0", false},
		{"date metadata alone", proxyHead, "date: Tue, 01 Dec 2026 10:00:00 GMT", false},
		{"status line and metadata", proxyHead, "HTTP 302\nContent-Length: 0", false},
		{"metadata beside a header", proxyHead, location + "\nContent-Length: 0", true},
		{"wrong metadata beside a header", proxyHead, location + "\nContent-Length: 7", false},
		{"CRLF head", wireHead, "Location: https://evil.example/", true},
		{"injected header", wireHead, "X-Injected: yes please", true},
		{"folded value on one line", wireHead, "X-Folded: first second: part", true},
		{"first part of a folded value", wireHead, "X-Folded: first", false},
		{"value that starts on the next line", wireHead, "X-Late: value on the next line", true},
		{"text after the head", wireHead, "X-After-Head: not a header", false},
		{"no head", "", location, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, note := assessHardenedResponse(t, hardHeadURL, tc.head, []byte("moved"), tc.quote)
			if tc.verified {
				if status != db.VerificationVerified || note != "" {
					t.Fatalf("status=%s note=%q, want verified", status, note)
				}
			} else if status != db.VerificationUnverified || !strings.Contains(note, "not found") {
				t.Fatalf("status=%s note=%q, want unverified", status, note)
			}
		})
	}
}

func TestHeaderLinesOfOneQuoteMustStandInOneResponse(t *testing.T) {
	s1, snap1 := hardenedSnapshot(t, "HTTP 302\nLocation: https://evil.example/\n", nil)
	b1, err := readClassifiedResponse(s1, snap1)
	if err != nil {
		t.Fatal(err)
	}
	s2, snap2 := hardenedSnapshot(t, "HTTP 200\nX-Second: response\n", []byte("user admin: x7"))
	b2, err := readClassifiedResponse(s2, snap2)
	if err != nil {
		t.Fatal(err)
	}
	bodies := []boundBody{b1, b2}
	for quote, want := range map[string]string{
		"X-Second: response": db.VerificationVerified,
		"Location: https://evil.example/\nX-Second: response": db.VerificationUnverified,
		"HTTP 302\nX-Second: response":                        db.VerificationUnverified,
	} {
		if status, note := assessBoundQuotes([]string{quote, "user admin: x7"}, bodies); status != want {
			t.Errorf("%q: status=%s note=%q, want %s", quote, status, note, want)
		}
	}
}

func TestCallbackReceiptAndBeaconDoNotVerify(t *testing.T) {
	const callback, headerQuote = "https://target.example/callback", "X-Request-Id: 4711-abc"
	cases := []struct {
		name, url, code, body, status string
	}{
		{"ordinary response", callback, "200", "uid=1000(admin)", db.VerificationVerified},
		{"receipt status", callback, "202", "queued", db.VerificationUnverified},
		{"acknowledgement", callback, "200", `{"accepted":true}`, db.VerificationUnverified},
		{"acknowledgement with output", callback, "200", `{"accepted":true,"result":"uid=1000(admin)"}`, db.VerificationUnverified},
		{"broken acknowledgement", callback, "200", `{"accepted":true`, db.VerificationUnverified},
		{"acknowledgement that is not text", callback, "200", "{\"accepted\":true,\"id\":\"\xff\"}", db.VerificationNotAssessed},
		{"answer without a body", callback, "200", "", db.VerificationUnverified},
		{"redirect without a body", callback, "302", "", db.VerificationVerified},
		{"no body on another path", hardHeadURL, "200", "", db.VerificationVerified},
		{"beacon", hardHeadURL, "200", `{"hostname":"box","user":"exec","cwd":"/workspace","cmd":"id"}`, db.VerificationUnverified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, note := assessHardenedResponse(t, tc.url, "HTTP "+tc.code+"\nX-Request-Id: 4711-abc\n", []byte(tc.body), headerQuote)
			if status != tc.status {
				t.Fatalf("status=%s note=%q, want %s", status, note, tc.status)
			}
			if status == db.VerificationUnverified && strings.Contains(note, "not found") {
				t.Fatalf("note=%q does not say that the response is a receipt", note)
			}
		})
	}
}

func TestCallbackAcknowledgementOutputMembers(t *testing.T) {
	withOutput := `{"accepted": true, "message": "payload received", "result": "uid=1000(admin)"}`
	if status, note := assessHardenedResponse(t, "https://target.example/callback", "HTTP 200\n", []byte(withOutput), "uid=1000(admin)"); status != db.VerificationVerified {
		t.Fatalf("output of mixed acknowledgement: status=%s note=%q", status, note)
	}
	if status, note := assessHardenedResponse(t, "https://target.example/callback", "HTTP 200\n", []byte(withOutput), `"accepted": true`); status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
		t.Fatalf("acknowledgement member: status=%s note=%q", status, note)
	}
	if status, note := assessHardenedResponse(t, "https://target.example/callback", "HTTP 200\n", []byte(withOutput), "payload received"); status != db.VerificationUnverified || !strings.Contains(note, "receipt") {
		t.Fatalf("absent acknowledgement text: status=%s note=%q", status, note)
	}
	plain := `{"accepted":true,"a":"root","z":"admin"}`
	if status, note := assessHardenedResponse(t, "https://target.example/callback", "HTTP 200\n", []byte(plain), `"root" "admin"`); status != db.VerificationUnverified || !strings.Contains(note, "not found") {
		t.Fatalf("cross-field quote: status=%s note=%q", status, note)
	}
}

func TestNoteOfRefusedQuoteHidesCookieValue(t *testing.T) {
	for _, quote := range []string{
		"Set-Cookie: sid=abc123",
		"HTTP 302\r\nset-cookie:sid=abc123; Path=/\r\nSet-Cookie: theme=abc123",
		"Set-Cookie : sid=abc123",
		`"Set-Cookie": "sid=abc123; Path=/"`,
		`('set-cookie', 'sid=abc123; Path=/')`,
	} {
		_, note := assessHardenedResponse(t, hardHeadURL, proxyHead, nil, quote)
		if !strings.Contains(note, "not found") || !strings.Contains(note, "sid=") || strings.Contains(note, "123") {
			t.Errorf("%q: note=%q, want the cookie name without its value", quote, note)
		}
	}
}

func storedGzip(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A compressed body whose wire bytes exceed verificationReadCap must still be
// decoded as a stream up to the cap; pre-truncating the compressed input
// before decode would fail the whole read.
func TestCompressedBodyAboveReadCapIsStreamDecoded(t *testing.T) {
	const late = "text behind the cap"
	prefix := "user admin: x7 end of dump"
	filler := strings.Repeat("0123456789abcde ", (verificationReadCap+1<<20)/16)
	text := []byte(prefix + filler + late)
	raw := storedGzip(t, text)
	if len(raw) <= verificationReadCap {
		t.Fatalf("fixture compressed to only %d bytes, need > %d", len(raw), verificationReadCap)
	}
	const head = "HTTP 200\nContent-Type: text/html\nContent-Encoding: gzip\n"
	if status, note := assessHardenedResponse(t, hardHeadURL, head, raw, prefix); status != db.VerificationVerified {
		t.Errorf("quote before the cap: status=%s note=%q", status, note)
	}
	if status, note := assessHardenedResponse(t, hardHeadURL, head, raw, late); status != db.VerificationNotAssessed || !strings.Contains(note, "incomplete") {
		t.Errorf("quote behind the cap: status=%s note=%q", status, note)
	}
	// A compressed stream cut before its end is a decode failure, never raw bytes.
	store, snap := hardenedSnapshot(t, head, raw[:verificationReadCap/2])
	if bb, err := readBoundResponse(store, snap); err == nil {
		t.Errorf("stream that ends before the cap: %d bytes of text, want an error", len(bb.text))
	}
}

func TestDecodeEvidenceBodyEmptyEncodedBodyStaysEmpty(t *testing.T) {
	for _, head := range []string{
		"HTTP 200\nContent-Encoding: gzip\n",
		"HTTP 304\r\nCONTENT-ENCODING: GZIP\r\n",
		"HTTP 200\nContent-Encoding: deflate\n",
		"HTTP 200\nContent-Encoding: br\n",
	} {
		for _, raw := range [][]byte{nil, {}} {
			out, truncated, err := decodeEvidenceBody(head, raw, verificationReadCap)
			if err != nil || truncated || len(out) != 0 {
				t.Fatalf("head %q: out=%q truncated=%v err=%v, want empty body and no error", head, out, truncated, err)
			}
		}
	}
}

func TestDecodeEvidenceBodyUnknownEncodingAndTwoLayersFail(t *testing.T) {
	raw := storedGzip(t, []byte("hello"))
	for _, head := range []string{
		"HTTP 200\nContent-Encoding: compress\n",
		"HTTP 200\nContent-Encoding: gzip, br\n",
		"HTTP 200\nContent-Encoding: gzip\nContent-Encoding: gzip\n",
	} {
		out, _, err := decodeEvidenceBody(head, raw, verificationReadCap)
		if err == nil || !strings.Contains(err.Error(), "unsupported content-encoding") || out != nil {
			t.Fatalf("head %q: out=%d bytes err=%v, want unsupported content-encoding", head, len(out), err)
		}
	}
}

func TestHeaderLineBesideUnusableBody(t *testing.T) {
	const head = "HTTP 200\nX-Injected: yes please\n"
	for name, body := range map[string]string{
		"binary": "PNG\x00\xff",
		"cut":    strings.Repeat("filler text ", verificationReadCap/12+1),
	} {
		if status, note := assessHardenedResponse(t, hardHeadURL, head, []byte(body), "X-Injected: yes please"); status != db.VerificationVerified {
			t.Errorf("%s body: status=%s note=%q, want verified", name, status, note)
		}
		if status, note := assessHardenedResponse(t, hardHeadURL, head, []byte(body), "X-Injected: no thanks"); status != db.VerificationNotAssessed {
			t.Errorf("%s body, absent header: status=%s note=%q, want not_assessed", name, status, note)
		}
	}
}

func TestValidateVerificationBindingRejectsSnapshotMismatch(t *testing.T) {
	snap := db.TrafficEvidenceSnapshot{
		SourceTrafficID: "traffic-1", CapturedAt: 1700000000,
		URL: "https://target.example/users", Method: "GET", Status: 200,
		ReqHash: strings.Repeat("a", 64), RespHash: strings.Repeat("b", 64),
	}.Normalize()
	snap.ID = db.TrafficSnapshotID(snap)
	valid := db.FindingTrafficBinding{Role: "proof", SnapshotID: snap.ID, Snapshot: snap}
	if err := validateVerificationBinding(valid); err != nil {
		t.Fatalf("valid binding rejected: %v", err)
	}
	cases := map[string]func(*db.FindingTrafficBinding){
		"wrong role":           func(b *db.FindingTrafficBinding) { b.Role = "baseline" },
		"missing source":       func(b *db.FindingTrafficBinding) { b.Snapshot.SourceTrafficID = "" },
		"missing snapshot id":  func(b *db.FindingTrafficBinding) { b.SnapshotID = "" },
		"differing snapshot":   func(b *db.FindingTrafficBinding) { b.SnapshotID = "other" },
		"content changed":      func(b *db.FindingTrafficBinding) { b.Snapshot.RespHash = strings.Repeat("c", 64) },
		"binding id but no id": func(b *db.FindingTrafficBinding) { b.Snapshot.ID = "" },
	}
	for name, mutate := range cases {
		b := valid
		mutate(&b)
		if err := validateVerificationBinding(b); err == nil {
			t.Errorf("%s: invalid binding accepted", name)
		}
	}
}
