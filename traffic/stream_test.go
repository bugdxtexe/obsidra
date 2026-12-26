package traffic

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// TestLibMutexFound is the upgrade guard for the reflection access into
// go-mitmproxy's WebSocketData/SSEData mutex: if a library upgrade renames or
// removes it, stream recording silently stops reading messages.
func TestLibMutexFound(t *testing.T) {
	if libMutex(&mproxy.WebSocketData{}) == nil {
		t.Fatal("go-mitmproxy WebSocketData has no usable mu field; stream message recording would be disabled")
	}
	if libMutex(&mproxy.SSEData{}) == nil {
		t.Fatal("go-mitmproxy SSEData has no usable mu field; stream event recording would be disabled")
	}
	if libMutex(nil) != nil || libMutex((*mproxy.WebSocketData)(nil)) != nil {
		t.Fatal("libMutex returned a lock for nil input")
	}
}

func newWebSocketTestFlow(host, path string) *mproxy.Flow {
	u, _ := url.Parse("https://" + host + path)
	return &mproxy.Flow{
		Request: &mproxy.Request{
			Method: "GET",
			URL:    u,
			Proto:  "HTTP/1.1",
			Header: http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "User-Agent": {"stream-test"}},
		},
		Response:    &mproxy.Response{StatusCode: http.StatusSwitchingProtocols, Header: http.Header{}},
		ConnContext: &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{}},
		WebSocket:   &mproxy.WebSocketData{},
	}
}

func newSSETestFlow(host, path string) *mproxy.Flow {
	u, _ := url.Parse("https://" + host + path)
	return &mproxy.Flow{
		Request: &mproxy.Request{
			Method: "GET",
			URL:    u,
			Proto:  "HTTP/1.1",
			Header: http.Header{"Accept": {"text/event-stream"}, "User-Agent": {"stream-test"}},
		},
		Response: &mproxy.Response{
			StatusCode: 200,
			Header:     http.Header{"Content-Type": {"text/event-stream; charset=utf-8"}, "Cache-Control": {"no-cache"}},
		},
		ConnContext: &mproxy.ConnContext{ClientConn: &mproxy.ClientConn{}},
		SSE:         &mproxy.SSEData{},
	}
}

func waitExchangeByPath(t *testing.T, tr *Traffic, path string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var id string
		err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url LIKE ? ORDER BY rowid DESC LIMIT 1`, "%"+path).Scan(&id)
		if err == nil {
			return id
		}
		if time.Now().After(deadline) {
			t.Fatalf("no exchange recorded for %s: %v", path, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitStreamCount(t *testing.T, tr *Traffic, id string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, kind, err := tr.StreamInfo(id)
		if err == nil && n == want {
			if kind == "" {
				t.Fatalf("exchange %s has no stream kind", id)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stream messages=%d kind=%q err=%v, want %d", n, kind, err, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWebSocketStreamRecording(t *testing.T) {
	tr, _ := openTraffic(t)
	s := &sink{t: tr}
	f := newWebSocketTestFlow("ws.example.test", "/socket")
	// Task attribution comes from the connection (the WebSocket flow has no
	// Requestheaders of its own in the library).
	tr.connTasks.Store(f.ConnContext.ClientConn, int64(42))

	s.WebSocketStart(f)
	clientMsg := []byte(`{"op":"subscribe","id":7}`)
	serverMsg := []byte(`{"event":"update","id":7}`)
	f.WebSocket.Messages = append(f.WebSocket.Messages,
		&mproxy.WebSocketMessage{Type: wsText, Content: clientMsg, FromClient: true, Timestamp: time.Unix(1700000001, 0)})
	s.WebSocketMessage(f)
	f.WebSocket.Messages = append(f.WebSocket.Messages,
		&mproxy.WebSocketMessage{Type: wsText, Content: serverMsg, FromClient: false, Timestamp: time.Unix(1700000002, 0)})
	s.WebSocketMessage(f)
	s.WebSocketEnd(f)

	id := onlyExchangeID(t, tr)
	var status int
	var ct, rawURL string
	var taskID, reqLen, respLen int64
	if err := tr.DB().QueryRow(`SELECT status,content_type,url,task_id,req_len,resp_len FROM exchanges WHERE id=?`, id).
		Scan(&status, &ct, &rawURL, &taskID, &reqLen, &respLen); err != nil {
		t.Fatal(err)
	}
	if status != 101 || ct != "websocket" {
		t.Fatalf("exchange status=%d content_type=%q, want 101 websocket", status, ct)
	}
	if rawURL != "wss://ws.example.test/socket" {
		t.Fatalf("exchange url=%q, want wss://ws.example.test/socket", rawURL)
	}
	if taskID != 42 {
		t.Fatalf("task_id=%d, want 42", taskID)
	}
	if reqLen != int64(len(clientMsg)) || respLen != int64(len(serverMsg)) {
		t.Fatalf("stream lengths req=%d resp=%d, want %d/%d", reqLen, respLen, len(clientMsg), len(serverMsg))
	}

	// Ordinary exchange readers still work (empty stored body; messages live in
	// stream_messages).
	req, resp, err := tr.Get(id)
	if err != nil {
		t.Fatalf("Get(stream exchange): %v", err)
	}
	if !strings.Contains(req, "GET /socket HTTP/1.1") || !strings.Contains(resp, "101 Switching Protocols") {
		t.Fatalf("Get returned unexpected raw text:\nREQ:%s\nRESP:%s", req, resp)
	}

	msgs, total, err := tr.StreamMessages(id, 0, 50)
	if err != nil || total != 2 || len(msgs) != 2 {
		t.Fatalf("StreamMessages total=%d len=%d err=%v, want 2", total, len(msgs), err)
	}
	if msgs[0].Direction != "c2s" || msgs[0].Type != "text" || msgs[0].Payload != string(clientMsg) || msgs[0].Size != len(clientMsg) {
		t.Fatalf("message[0]=%+v", msgs[0])
	}
	if msgs[1].Direction != "s2c" || msgs[1].Type != "text" || msgs[1].Payload != string(serverMsg) {
		t.Fatalf("message[1]=%+v", msgs[1])
	}
	if msgs[0].Seq != 1 || msgs[1].Seq != 2 {
		t.Fatalf("sequence numbers=%d,%d want 1,2", msgs[0].Seq, msgs[1].Seq)
	}

	c2s, s2c, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("StreamTranscript ok=%v err=%v", ok, err)
	}
	wantC2S := fmt.Sprintf("#1 bytes=%d\n%s\n", len(clientMsg), clientMsg)
	wantS2C := fmt.Sprintf("#2 bytes=%d\n%s\n", len(serverMsg), serverMsg)
	if string(c2s) != wantC2S {
		t.Fatalf("c2s transcript=%q, want %q", c2s, wantC2S)
	}
	if string(s2c) != wantS2C {
		t.Fatalf("s2c transcript=%q, want %q", s2c, wantS2C)
	}
	if ok, err := tr.ExchangeExistsForTask(context.Background(), 42, id); err != nil || !ok {
		t.Fatalf("stream exchange not owned by task 42: %v,%v", ok, err)
	}
}

func TestSSEStreamRecording(t *testing.T) {
	tr, _ := openTraffic(t)
	s := &sink{t: tr}
	f := newSSETestFlow("sse.example.test", "/events")

	s.SSEStart(f)
	e1 := &mproxy.SSEEvent{Event: "message", Data: "hello", Raw: "data: hello\n\n", Time: time.Unix(1700000010, 0)}
	e2 := &mproxy.SSEEvent{Event: "ping", ID: "17", Retry: 500, Data: `{"n":1}`, Raw: "event: ping\nid: 17\ndata: {\"n\":1}\n\n", Time: time.Unix(1700000011, 0)}
	f.SSE.Events = append(f.SSE.Events, e1)
	s.SSEMessage(f)
	f.SSE.Events = append(f.SSE.Events, e2)
	s.SSEMessage(f)
	s.SSEEnd(f)

	id := onlyExchangeID(t, tr)
	var status int
	var ct string
	var taskID int64
	if err := tr.DB().QueryRow(`SELECT status,content_type,task_id FROM exchanges WHERE id=?`, id).Scan(&status, &ct, &taskID); err != nil {
		t.Fatal(err)
	}
	if status != 200 || !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("exchange status=%d content_type=%q", status, ct)
	}
	if taskID != 0 {
		t.Fatalf("unattributed SSE task_id=%d, want 0", taskID)
	}
	count, kind, err := tr.StreamInfo(id)
	if err != nil || count != 2 || kind != "sse" {
		t.Fatalf("StreamInfo=(%d,%q,%v), want 2,sse,nil", count, kind, err)
	}
	msgs, _, err := tr.StreamMessages(id, 0, 50)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("StreamMessages len=%d err=%v", len(msgs), err)
	}
	if msgs[0].Type != "event" || msgs[0].Direction != "s2c" || msgs[0].Event != "message" || msgs[0].Payload != "hello" {
		t.Fatalf("event[0]=%+v", msgs[0])
	}
	if msgs[1].Event != "ping" || msgs[1].EventID != "17" || msgs[1].Retry != 500 || msgs[1].Payload != `{"n":1}` {
		t.Fatalf("event[1]=%+v", msgs[1])
	}
	_, s2c, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("StreamTranscript ok=%v err=%v", ok, err)
	}
	want := "#1 bytes=5\nhello\n#2 bytes=7 ping\n{\"n\":1}\n"
	if string(s2c) != want {
		t.Fatalf("s2c transcript=%q, want %q", s2c, want)
	}
	// SSE has no client-to-server messages: a filtered c2s page is empty.
	c2sPage, err := tr.StreamMessagePageByDirection(id, "c2s", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if c2sPage.Total != 0 || len(c2sPage.Items) != 0 {
		t.Fatalf("c2s page=%+v, want empty", c2sPage)
	}
	if _, err := tr.StreamMessagePageByDirection(id, "sideways", 0, 50); err != ErrBadStreamDirection {
		t.Fatalf("bad direction err=%v, want ErrBadStreamDirection", err)
	}
}

func TestStreamMessageSpillAndTranscript(t *testing.T) {
	tr, _ := openTraffic(t)
	s := &sink{t: tr}
	f := newWebSocketTestFlow("ws.example.test", "/big")
	s.WebSocketStart(f)

	// Above maxStreamInline (4 KiB) and above the blobPreview inline preview: the
	// payload spills to the blob store and the transcript reads it whole.
	big := strings.Repeat("0123456789abcdef", 640) // 10 KiB
	f.WebSocket.Messages = append(f.WebSocket.Messages,
		&mproxy.WebSocketMessage{Type: wsText, Content: []byte(big), FromClient: false, Timestamp: time.Unix(1700000020, 0)})
	s.WebSocketMessage(f)
	// Binary message: shown base64 in StreamMessages, "hex:" in the transcript.
	binary := []byte{0x00, 0x01, 0xfe, 0xff, 'A'}
	f.WebSocket.Messages = append(f.WebSocket.Messages,
		&mproxy.WebSocketMessage{Type: wsBinary, Content: binary, FromClient: true, Timestamp: time.Unix(1700000021, 0)})
	s.WebSocketMessage(f)
	s.WebSocketEnd(f)

	id := onlyExchangeID(t, tr)
	msgs, _, err := tr.StreamMessages(id, 0, 50)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("StreamMessages len=%d err=%v", len(msgs), err)
	}
	if msgs[0].Blob == "" {
		t.Fatalf("large message did not spill to a blob: %+v", msgs[0])
	}
	if len(msgs[0].Payload) != streamPreview {
		t.Fatalf("preview len=%d, want %d", len(msgs[0].Payload), streamPreview)
	}
	if msgs[0].Size != len(big) {
		t.Fatalf("message size=%d, want %d", msgs[0].Size, len(big))
	}
	if msgs[1].Type != "binary" || msgs[1].Encoding != "base64" || msgs[1].Payload != "AAH+/0E=" {
		t.Fatalf("binary message=%+v", msgs[1])
	}

	c2s, s2c, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("StreamTranscript ok=%v err=%v", ok, err)
	}
	wantS2C := fmt.Sprintf("#1 bytes=%d\n%s\n", len(big), big)
	if string(s2c) != wantS2C {
		t.Fatalf("s2c transcript len=%d, want %d (payload spilled/truncated?)", len(s2c), len(wantS2C))
	}
	wantC2S := "#2 bytes=14\nhex:0001feff41\n"
	if string(c2s) != wantC2S {
		t.Fatalf("c2s transcript=%q, want %q", c2s, wantC2S)
	}
}

func TestStreamLimitsStoreMetaMarker(t *testing.T) {
	tr, _ := openTraffic(t)
	s := &sink{t: tr}
	f := newSSETestFlow("sse.example.test", "/limited")
	s.SSEStart(f)
	f.SSE.Events = append(f.SSE.Events, &mproxy.SSEEvent{Event: "message", Data: "first", Raw: "data: first\n\n", Time: time.Unix(1700000030, 0)})
	s.SSEMessage(f)
	s.SSEEnd(f)
	id := onlyExchangeID(t, tr)

	// Simulate an exchange that has already stored its message budget, then
	// push one more: the recorder keeps one 'meta' limit marker instead.
	st := &streamState{id: id, kind: "sse", seq: 1, stored: maxStreamMessages}
	tr.persistStream(st, []streamRow{{ts: time.Unix(1700000031, 0).Unix(), direction: "s2c", kind: 0, event: "message", size: 5, payload: []byte("later"), ctype: "text/event-stream"}})
	if !st.dropped || st.droppedMsgs != 1 || st.droppedBytes != 5 {
		t.Fatalf("stream state dropped=%v msgs=%d bytes=%d, want true,1,5", st.dropped, st.droppedMsgs, st.droppedBytes)
	}
	page, err := tr.StreamMessagePageByDirection(id, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || page.MessageTotal != 1 {
		t.Fatalf("page totals total=%d messages=%d, want 2,1", page.Total, page.MessageTotal)
	}
	last := page.Items[len(page.Items)-1]
	if last.Direction != "meta" || last.Type != "meta" || last.Payload != `{"dropped_bytes":5,"dropped_messages":1}` {
		t.Fatalf("meta row=%+v", last)
	}
	// A c2s-filtered page keeps the meta marker so dropped messages are never
	// silently hidden from a reader filtering one direction.
	c2s, err := tr.StreamMessagePageByDirection(id, "c2s", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if c2s.Total != 1 || c2s.MessageTotal != 0 || len(c2s.Items) != 1 || c2s.Items[0].Type != "meta" {
		t.Fatalf("filtered page=%+v, want only the meta marker", c2s)
	}
	// The transcript ignores the meta row.
	_, s2c, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok || string(s2c) != "#1 bytes=5\nfirst\n" {
		t.Fatalf("transcript=%q ok=%v err=%v", s2c, ok, err)
	}
}

func TestStreamPayloadTruncationKeepsOriginalSize(t *testing.T) {
	tr, _ := openTraffic(t)
	s := &sink{t: tr}
	f := newSSETestFlow("sse.example.test", "/truncated")
	s.SSEStart(f)
	f.SSE.Events = append(f.SSE.Events, &mproxy.SSEEvent{Event: "message", Data: "ok", Raw: "data: ok\n\n", Time: time.Unix(1700000040, 0)})
	s.SSEMessage(f)
	s.SSEEnd(f)
	id := onlyExchangeID(t, tr)

	huge := strings.Repeat("x", maxStreamPayload+16)
	st := &streamState{id: id, kind: "sse", seq: 1}
	tr.persistStream(st, []streamRow{{ts: time.Unix(1700000041, 0).Unix(), direction: "s2c", kind: 0, event: "message", size: len(huge), payload: []byte(huge), ctype: "text/event-stream"}})

	var storedSize int
	var truncated int
	if err := tr.DB().QueryRow(`SELECT size,truncated FROM stream_messages WHERE exchange_id=? AND seq=2`, id).Scan(&storedSize, &truncated); err != nil {
		t.Fatal(err)
	}
	if storedSize != len(huge) {
		t.Fatalf("stored size=%d, want original %d", storedSize, len(huge))
	}
	if truncated != 1 {
		t.Fatal("payload truncated at maxStreamPayload but truncated flag is not set")
	}
	_, s2c, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("StreamTranscript ok=%v err=%v", ok, err)
	}
	wantSecond := fmt.Sprintf("#2 bytes=%d\n%s\n", maxStreamPayload, huge[:maxStreamPayload])
	if !strings.HasSuffix(string(s2c), wantSecond) {
		t.Fatalf("truncated transcript does not end with the kept %d-byte payload (got %d bytes)", maxStreamPayload, len(s2c))
	}
}

// TestWebSocketThroughProxyIsRecorded exercises the real pinned library hooks:
// a gorilla client dials ws:// through the recording proxy with a signed task
// credential on the CONNECT, exchanges a message each way, and the exchange +
// messages + transcript are recorded under the task.
func TestWebSocketThroughProxyIsRecorded(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			mt, data, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(mt, append([]byte("echo:"), data...)); err != nil {
				return
			}
		}
	}))
	defer target.Close()
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}

	tr, _, addr := startProxy(t)
	proxyURL, err := url.Parse(tr.TaskProxyURL(addr, 77, false))
	if err != nil {
		t.Fatal(err)
	}
	dialer := websocket.Dialer{
		Proxy:            http.ProxyURL(proxyURL),
		HandshakeTimeout: 5 * time.Second,
	}
	conn, resp, err := dialer.Dial("ws://"+targetURL.Host+"/socket", nil)
	if err != nil {
		t.Fatalf("dial ws through proxy: %v", err)
	}
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	msg := []byte(`{"op":"subscribe","id":7}`)
	if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
		t.Fatalf("write ws message: %v", err)
	}
	mt, reply, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read ws reply: %v", err)
	}
	if mt != websocket.TextMessage || string(reply) != "echo:"+string(msg) {
		t.Fatalf("ws reply type=%d payload=%q", mt, reply)
	}
	conn.Close()

	// A plain ws:// dial reaches the library through its CONNECT tunnel, where
	// only the target authority is known: the recorded URL is ws://host:port/.
	var id string
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE content_type='websocket' ORDER BY rowid DESC LIMIT 1`).Scan(&id)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			rows, _ := tr.DB().Query(`SELECT id,method,url,status,content_type,task_id FROM exchanges`)
			for rows != nil && rows.Next() {
				var rid, m, u, c string
				var st int
				var tid int64
				_ = rows.Scan(&rid, &m, &u, &st, &c, &tid)
				t.Logf("recorded exchange: id=%s %s %s status=%d ct=%s task=%d", rid, m, u, st, c, tid)
			}
			if rows != nil {
				rows.Close()
			}
			t.Fatalf("no websocket exchange recorded: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitStreamCount(t, tr, id, 2)

	var ct, rawURL string
	var status int
	var taskID int64
	if err := tr.DB().QueryRow(`SELECT status,content_type,task_id,url FROM exchanges WHERE id=?`, id).Scan(&status, &ct, &taskID, &rawURL); err != nil {
		t.Fatal(err)
	}
	if status != 101 || ct != "websocket" || taskID != 77 {
		t.Fatalf("ws exchange status=%d content_type=%q task_id=%d, want 101 websocket 77", status, ct, taskID)
	}
	if !strings.HasPrefix(rawURL, "ws://"+targetURL.Host) {
		t.Fatalf("ws exchange url=%q, want ws://%s...", rawURL, targetURL.Host)
	}
	c2s, s2c, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("StreamTranscript ok=%v err=%v", ok, err)
	}
	if !strings.Contains(string(c2s), string(msg)) {
		t.Fatalf("c2s transcript missing client message: %q", c2s)
	}
	if !strings.Contains(string(s2c), "echo:"+string(msg)) {
		t.Fatalf("s2c transcript missing server reply: %q", s2c)
	}
}

// TestSSEThroughProxyIsRecorded exercises the real pinned library SSE hooks: a
// flushed text/event-stream response through the recording proxy becomes one
// exchange plus ordered events and a transcript.
func TestSSEThroughProxyIsRecorded(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: first\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "event: tick\nid: 9\ndata: {\"n\":2}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer target.Close()

	tr, _, addr := startProxy(t)
	proxyURL, err := url.Parse(tr.TaskProxyURL(addr, 88, true))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	resp, err := client.Get(target.URL + "/events")
	if err != nil {
		t.Fatalf("GET events through proxy: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read events body: %v", err)
	}
	if !strings.Contains(string(body), "data: first") || !strings.Contains(string(body), "event: tick") {
		t.Fatalf("client did not receive the SSE events: %q", body)
	}

	id := waitExchangeByPath(t, tr, "/events")
	waitStreamCount(t, tr, id, 2)

	var ct string
	var status int
	var taskID int64
	if err := tr.DB().QueryRow(`SELECT status,content_type,task_id FROM exchanges WHERE id=?`, id).Scan(&status, &ct, &taskID); err != nil {
		t.Fatal(err)
	}
	if status != 200 || !strings.Contains(ct, "text/event-stream") || taskID != 88 {
		t.Fatalf("sse exchange status=%d content_type=%q task_id=%d, want 200 text/event-stream 88", status, ct, taskID)
	}
	msgs, _, err := tr.StreamMessages(id, 0, 50)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("StreamMessages len=%d err=%v", len(msgs), err)
	}
	if msgs[0].Event != "message" || msgs[0].Payload != "first" {
		t.Fatalf("event[0]=%+v", msgs[0])
	}
	if msgs[1].Event != "tick" || msgs[1].EventID != "9" || msgs[1].Payload != `{"n":2}` {
		t.Fatalf("event[1]=%+v", msgs[1])
	}
	_, s2c, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("StreamTranscript ok=%v err=%v", ok, err)
	}
	want := "#1 bytes=5\nfirst\n#2 bytes=7 tick\n{\"n\":2}\n"
	if string(s2c) != want {
		t.Fatalf("s2c transcript=%q, want %q", s2c, want)
	}
}

func TestStreamTranscriptTextHelpers(t *testing.T) {
	// Incomplete UTF-8 cut at the end is trimmed only when the remaining prefix
	// is valid text; binary data is never trimmed.
	full := []byte("ab€") // 3-byte rune
	if got := trimIncompleteUTF8Tail(full[:len(full)-1]); string(got) != "ab" {
		t.Fatalf("trim incomplete rune=%q, want ab", got)
	}
	if got := trimIncompleteUTF8Tail(full); string(got) != string(full) {
		t.Fatalf("complete rune was trimmed: %q", got)
	}
	if got := transcriptText([]byte("a\x00b")); string(got) != "hex:610062" {
		t.Fatalf("transcriptText NUL=%q", got)
	}
	if got := transcriptText([]byte("plain")); string(got) != "plain" {
		t.Fatalf("transcriptText plain=%q", got)
	}
	if got := transcriptHeaderText([]byte("bad\r\nname")); !strings.HasPrefix(string(got), "hex:") {
		t.Fatalf("transcriptHeaderText newline=%q", got)
	}
}

// TestWSSThroughProxyIsRecorded exercises the library's handleWSS path: the
// CONNECT carries the signed task credential, the TLS tunnel is MITM'd, and the
// inner WebSocket upgrade becomes one wss:// exchange with messages.
func TestWSSThroughProxyIsRecorded(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			mt, data, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(mt, append([]byte("wss-echo:"), data...)); err != nil {
				return
			}
		}
	}))
	defer target.Close()
	targetURL, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}

	tr, _, addr := startProxy(t)
	proxyURL, err := url.Parse(tr.TaskProxyURL(addr, 66, false))
	if err != nil {
		t.Fatal(err)
	}
	dialer := websocket.Dialer{
		Proxy:             http.ProxyURL(proxyURL),
		HandshakeTimeout:  5 * time.Second,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // proxy MITM CA; test target is self-signed anyway
		EnableCompression: false,
	}
	conn, resp, err := dialer.Dial("wss://"+targetURL.Host+"/secure-socket", nil)
	if err != nil {
		t.Fatalf("dial wss through proxy: %v", err)
	}
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
	msg := []byte(`{"hello":"wss"}`)
	if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
		t.Fatalf("write wss message: %v", err)
	}
	_, reply, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read wss reply: %v", err)
	}
	if string(reply) != "wss-echo:"+string(msg) {
		t.Fatalf("wss reply=%q", reply)
	}
	conn.Close()

	id := waitExchangeByPath(t, tr, "/secure-socket")
	waitStreamCount(t, tr, id, 2)
	var ct, rawURL string
	var status int
	var taskID int64
	if err := tr.DB().QueryRow(`SELECT status,content_type,task_id,url FROM exchanges WHERE id=?`, id).Scan(&status, &ct, &taskID, &rawURL); err != nil {
		t.Fatal(err)
	}
	if status != 101 || ct != "websocket" || taskID != 66 || rawURL != "wss://"+targetURL.Host+"/secure-socket" {
		t.Fatalf("wss exchange status=%d ct=%q task=%d url=%q", status, ct, taskID, rawURL)
	}
	_, s2c, ok, err := tr.StreamTranscript(context.Background(), id)
	if err != nil || !ok || !strings.Contains(string(s2c), "wss-echo:"+string(msg)) {
		t.Fatalf("wss s2c transcript=%q ok=%v err=%v", s2c, ok, err)
	}
}

// TestDeleteHostRemovesStreamMessagesAndBlobs checks that host deletion sweeps
// stream_messages and releases spilled message blobs through blob_refs GC.
func TestDeleteHostRemovesStreamMessagesAndBlobs(t *testing.T) {
	tr, _ := openTraffic(t)
	s := &sink{t: tr}
	f := newSSETestFlow("sse.example.test", "/delete")
	s.SSEStart(f)
	big := strings.Repeat("z", 16*1024)
	f.SSE.Events = append(f.SSE.Events, &mproxy.SSEEvent{Event: "message", Data: big, Raw: "data: " + big + "\n\n", Time: time.Now()})
	s.SSEMessage(f)
	s.SSEEnd(f)
	id := onlyExchangeID(t, tr)

	var blob string
	if err := tr.DB().QueryRow(`SELECT COALESCE(payload_blob,'') FROM stream_messages WHERE exchange_id=? AND seq=1`, id).Scan(&blob); err != nil {
		t.Fatal(err)
	}
	if blob == "" {
		t.Fatal("large SSE event did not spill to the blob store")
	}
	blobPath, err := tr.blobPath(blob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(blobPath); err != nil {
		t.Fatalf("stream blob missing before delete: %v", err)
	}
	n, err := tr.DeleteHost("sse.example.test")
	if err != nil || n != 1 {
		t.Fatalf("DeleteHost=(%d,%v), want 1,nil", n, err)
	}
	var left int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM stream_messages WHERE exchange_id=?`, id).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 0 {
		t.Fatalf("stream_messages left=%d after DeleteHost, want 0", left)
	}
	if _, err := os.Stat(blobPath); !os.IsNotExist(err) {
		t.Fatalf("stream blob still exists after DeleteHost (stat err=%v)", err)
	}
}
