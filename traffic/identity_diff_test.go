package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"testing"

	"obsidra/runctx"
)

// diffSeedExchange inserts one complete exchange into the traffic index. The
// tests in this file never touch the network: they compare stored rows only.
type diffSeedExchange struct {
	ID          string
	Method      string
	URL         string
	Status      int
	ReqHeaders  []AccessHeader
	ReqBody     string
	RespHeaders []AccessHeader
	RespBody    string
	ContentType string
}

func diffSeed(t *testing.T, tr *Traffic, e diffSeedExchange) string {
	t.Helper()
	if e.ID == "" {
		t.Fatalf("seed exchange needs an ID")
	}
	if e.Method == "" {
		e.Method = "GET"
	}
	if e.URL == "" {
		e.URL = "https://app.example/api/records/7"
	}
	if e.Status == 0 {
		e.Status = 200
	}
	u, err := url.Parse(e.URL)
	if err != nil {
		t.Fatalf("seed URL: %v", err)
	}
	reqHead := e.Method + " " + u.RequestURI() + " HTTP/1.1\nHost: " + u.Host + "\n"
	for _, h := range e.ReqHeaders {
		reqHead += h.Name + ": " + h.Value + "\n"
	}
	respHead := fmt.Sprintf("HTTP %d\n", e.Status)
	for _, h := range e.RespHeaders {
		respHead += h.Name + ": " + h.Value + "\n"
	}
	ct := e.ContentType
	if ct == "" {
		for _, h := range e.RespHeaders {
			if strings.EqualFold(h.Name, "Content-Type") {
				ct = h.Value
				break
			}
		}
	}
	if ct == "" {
		ct = "application/json"
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,'')`,
		e.ID, 1, u.Hostname(), e.Method, u.Path, e.URL, e.Status, ct, len(e.ReqBody), len(e.RespBody)); err != nil {
		t.Fatalf("seed exchange %s: %v", e.ID, err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
		e.ID, reqHead, []byte(e.ReqBody), respHead, []byte(e.RespBody)); err != nil {
		t.Fatalf("seed bodies %s: %v", e.ID, err)
	}
	return e.ID
}

func diffDeflateBody(t *testing.T, body []byte, wrapped bool) []byte {
	t.Helper()
	var compressed bytes.Buffer
	var w io.WriteCloser
	if wrapped {
		w = zlib.NewWriter(&compressed)
	} else {
		fw, err := flate.NewWriter(&compressed, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		w = fw
	}
	if _, err := w.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func diffGzipBody(t *testing.T, body []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	if _, err := zw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func TestDiffIdentityResponseBodyDeflate(t *testing.T) {
	want := []byte(`{"owner":7}`)
	raw := diffDeflateBody(t, want, false)
	wrapped := diffDeflateBody(t, want, true)
	for _, tc := range []struct {
		name    string
		body    []byte
		wantErr bool
	}{
		{"raw", raw, false},
		{"truncated raw", raw[:len(raw)-1], true},
		{"zlib wrapped", wrapped, false},
		{"empty", nil, true},
		{"one byte", []byte{0x00}, true},
		{"corrupt raw", []byte{0x00, 0x00, 0xff}, true},
		{"corrupt zlib header", []byte{0x78, 0x9c, 0x00}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := identityResponseBody(bytes.NewReader(tc.body), "deflate")
			if (err != nil) != tc.wantErr {
				t.Fatalf("identityResponseBody() error = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && !bytes.Equal(got, want) {
				t.Fatalf("identityResponseBody() = %q, want %q", got, want)
			}
		})
	}
}

func TestDiffIdentityRawDeflateAndGzip(t *testing.T) {
	tr, _ := openTraffic(t)
	raw := diffDeflateBody(t, []byte(`{"owner":7}`), false)
	a := diffSeed(t, tr, diffSeedExchange{ID: "def-a", RespHeaders: []AccessHeader{{Name: "Content-Encoding", Value: "deflate"}}, RespBody: string(raw)})
	b := diffSeed(t, tr, diffSeedExchange{ID: "def-b", RespHeaders: []AccessHeader{{Name: "Content-Encoding", Value: "deflate"}}, RespBody: string(raw)})
	got, err := tr.DiffIdentity(context.Background(), a, b)
	if err != nil {
		t.Fatal(err)
	}
	if got.BodyEqual == nil || !*got.BodyEqual || len(got.Limitations) != 0 {
		t.Fatalf("identical raw-deflate responses should compare equal: %+v", got)
	}

	gz := diffGzipBody(t, []byte(`{"owner":7}`))
	c := diffSeed(t, tr, diffSeedExchange{ID: "gz-a", RespHeaders: []AccessHeader{{Name: "Content-Encoding", Value: "gzip"}}, RespBody: string(gz)})
	d := diffSeed(t, tr, diffSeedExchange{ID: "gz-b", RespHeaders: []AccessHeader{{Name: "Content-Encoding", Value: "gzip"}}, RespBody: string(gz)})
	got, err = tr.DiffIdentity(context.Background(), c, d)
	if err != nil || got.BodyEqual == nil || !*got.BodyEqual {
		t.Fatalf("identical gzip responses should compare equal: %+v err=%v", got, err)
	}
}

func TestDiffIdentityEvidence(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, tc := range []struct {
		name, left, right string
		status            int
		equal             bool
		fields            []string
	}{
		{"same JSON with different formatting", `{"owner":7,"name":"test"}`, "{\n\"name\":\"test\",\"owner\":7}", 200, true, nil},
		{"different owner", `{"owner":7}`, `{"owner":8}`, 200, false, []string{"owner"}},
		{"large object IDs", `{"id":9007199254740992}`, `{"id":9007199254740993}`, 200, false, []string{"id"}},
		{"missing versus null", `{"field":null}`, `{}`, 200, false, []string{"field"}},
		{"access rejected", `{"owner":7}`, `{"error":"forbidden"}`, 403, false, []string{"error", "owner"}},
		{"expired session", `{"owner":7}`, `{"error":"expired"}`, 401, false, []string{"error", "owner"}},
		{"nested object diff", `{"user":{"id":1,"role":"member"},"ok":true}`, `{"user":{"id":1,"role":"admin"},"ok":true}`, 200, false, []string{"user.role"}},
		{"array length and element diff", `{"items":[{"id":1,"email":"a@test"}]}`, `{"items":[{"id":1,"email":"b@test"},{"id":2,"email":"c@test"}]}`, 200, false, []string{"items.length", "items[0].email"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := diffSeed(t, tr, diffSeedExchange{ID: "ev-a-" + tc.name, ReqHeaders: []AccessHeader{{Name: "Authorization", Value: "Bearer baseline-secret"}}, RespBody: tc.left})
			b := diffSeed(t, tr, diffSeedExchange{ID: "ev-b-" + tc.name, ReqHeaders: []AccessHeader{{Name: "Authorization", Value: "Bearer comparison-secret"}}, RespBody: tc.right, Status: tc.status})
			got, err := tr.DiffIdentity(context.Background(), a, b)
			if err != nil {
				t.Fatal(err)
			}
			if !got.RequestMatches || got.Credentials != "different" || got.BodyEqual == nil || *got.BodyEqual != tc.equal || !slices.Equal(got.ChangedJSONFields, tc.fields) || got.ComparisonStatus != tc.status {
				t.Fatalf("unexpected comparison: %+v", got)
			}
			if tc.status == 401 && len(got.Limitations) == 0 {
				t.Fatal("expired sessions need an explicit limitation")
			}
			raw, _ := json.Marshal(got)
			if strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "verdict") {
				t.Fatalf("result leaks credentials or fabricates an authorization verdict: %s", raw)
			}
		})
	}
}

func TestDiffIdentityComparisonLimits(t *testing.T) {
	tr, _ := openTraffic(t)
	a := diffSeed(t, tr, diffSeedExchange{ID: "lim-a", RespBody: `{"owner":7}`})
	gz := diffGzipBody(t, []byte(`{"owner":7}`))
	oversized := diffGzipBody(t, bytes.Repeat([]byte("x"), identityBodyLimit+1))
	for _, tc := range []struct {
		name       string
		body       string
		headers    []AccessHeader
		status     int
		contentTyp string
		incomplete bool
	}{
		{"gzip", string(gz), []AccessHeader{{Name: "Content-Encoding", Value: "gzip"}}, 200, "", false},
		{"corrupt gzip", string(gz[:len(gz)-4]), []AccessHeader{{Name: "Content-Encoding", Value: "gzip"}}, 200, "", true},
		{"decoded body limit", string(oversized), []AccessHeader{{Name: "Content-Encoding", Value: "gzip"}}, 200, "application/octet-stream", true},
		{"unsupported encoding", "data", []AccessHeader{{Name: "Content-Encoding", Value: "unknown"}}, 200, "", true},
		{"oversized body", strings.Repeat("x", identityBodyLimit+1), nil, 200, "application/octet-stream", true},
		{"stream handshake", "", nil, 101, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := diffSeed(t, tr, diffSeedExchange{ID: "lim-b-" + tc.name, RespBody: tc.body, RespHeaders: tc.headers, Status: tc.status, ContentType: tc.contentTyp})
			got, err := tr.DiffIdentity(context.Background(), a, b)
			if err != nil {
				t.Fatal(err)
			}
			if (got.BodyEqual == nil) != tc.incomplete || (len(got.Limitations) > 0) != tc.incomplete {
				t.Fatalf("incomplete evidence must not become a body comparison: %+v", got)
			}
			if !tc.incomplete && !*got.BodyEqual {
				t.Fatalf("decoded response should match: %+v", got)
			}
		})
	}

	fields := make(map[string]int)
	for i := range identityFieldLimit + 5 {
		fields[fmt.Sprintf("field%02d", i)] = i
	}
	raw, _ := json.Marshal(fields)
	many := diffSeed(t, tr, diffSeedExchange{ID: "lim-many", RespBody: string(raw)})
	empty := diffSeed(t, tr, diffSeedExchange{ID: "lim-empty", RespBody: `{}`})
	bounded, err := tr.DiffIdentity(context.Background(), many, empty)
	if err != nil || !bounded.FieldsTruncated || len(bounded.ChangedJSONFields) != identityFieldLimit {
		t.Fatalf("changed-field output is not bounded: %+v err=%v", bounded, err)
	}
}

func TestDiffIdentityRequestAndToolContract(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, tc := range []struct {
		name, header, left, right, relation string
	}{
		{"anonymous", "", "", "", "not_observed"},
		{"same session", "Cookie", "session=one", "session=one", "same"},
		{"different session", "Cookie", "session=one", "session=two", "different"},
		{"API key", "X-API-Key", "one", "two", "different"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var leftHeaders, rightHeaders []AccessHeader
			if tc.header != "" {
				leftHeaders = []AccessHeader{{Name: tc.header, Value: tc.left}}
				rightHeaders = []AccessHeader{{Name: tc.header, Value: tc.right}}
			}
			a := diffSeed(t, tr, diffSeedExchange{ID: "cred-a-" + tc.name, ReqHeaders: leftHeaders})
			b := diffSeed(t, tr, diffSeedExchange{ID: "cred-b-" + tc.name, ReqHeaders: rightHeaders})
			got, err := tr.DiffIdentity(context.Background(), a, b)
			if err != nil || got.Credentials != tc.relation {
				t.Fatalf("credential observation: %+v err=%v", got, err)
			}
		})
	}
	a := diffSeed(t, tr, diffSeedExchange{ID: "req-a", RespBody: `{"owner":7}`})
	for i, other := range []diffSeedExchange{
		{ID: "req-b-url", URL: "https://app.example/api/records/8", RespBody: `{"owner":7}`},
		{ID: "req-b-method", Method: "POST", RespBody: `{"owner":7}`},
		{ID: "req-b-header", ReqHeaders: []AccessHeader{{Name: "X-Tenant-ID", Value: "other-tenant"}}, RespBody: `{"owner":7}`},
		{ID: "req-b-body", ReqBody: "different input", RespBody: `{"owner":7}`},
	} {
		id := diffSeed(t, tr, other)
		got, err := tr.DiffIdentity(context.Background(), a, id)
		if err != nil || got.RequestMatches || len(got.Limitations) == 0 {
			t.Fatalf("case %d: different requests must be explicit: %+v err=%v", i, got, err)
		}
	}
	if _, err := tr.DiffIdentity(context.Background(), "same", "same"); err == nil {
		t.Fatal("comparing an exchange with itself must be refused")
	}
	if _, err := tr.DiffIdentity(context.Background(), a, "missing"); err == nil {
		t.Fatal("a missing exchange must be refused")
	}

	var toolNames []string
	for _, tool := range tr.DiffTools() {
		toolNames = append(toolNames, tool.Name())
		if !tool.IsReadOnly(nil) {
			t.Fatalf("%s must be read-only", tool.Name())
		}
	}
	if !slices.Equal(toolNames, []string{"diff_identity", "traffic_blind_diff"}) {
		t.Fatalf("DiffTools() = %v", toolNames)
	}
	before, _ := tr.Count()
	for _, candidate := range tr.DiffTools() {
		if candidate.Name() != "diff_identity" {
			continue
		}
		for _, tc := range []struct {
			input     string
			wantError bool
		}{
			{fmt.Sprintf(`{"baseline_id":%q,"comparison_id":%q}`, a, "req-b-url"), false},
			{`{}`, true},
			{`{"baseline_id":"missing","comparison_id":"other"}`, true},
			{`{"baseline_id":"same","comparison_id":"same"}`, true},
			{`invalid`, true},
		} {
			result, err := candidate.Call(context.Background(), json.RawMessage(tc.input), nil)
			if err != nil {
				t.Fatal(err)
			}
			if result.IsError != tc.wantError {
				t.Fatalf("unexpected tool result for %s: %s", tc.input, result.Flatten())
			}
		}
	}
	after, _ := tr.Count()
	if before != after {
		t.Fatal("comparison created traffic")
	}
}

func TestDiffIdentityTaskBoundTools(t *testing.T) {
	tr, _ := openTraffic(t)
	mineA := diffSeed(t, tr, diffSeedExchange{ID: "task-mine-a", URL: "https://app.test/x?id=1", RespBody: `{"owner":7}`})
	mineB := diffSeed(t, tr, diffSeedExchange{ID: "task-mine-b", URL: "https://app.test/x?id=1", RespBody: `{"owner":7}`})
	other := diffSeed(t, tr, diffSeedExchange{ID: "task-other", URL: "https://app.test/x?id=1", RespBody: `{"owner":8}`})
	if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id=42 WHERE id IN (?,?)`, mineA, mineB); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`UPDATE exchanges SET task_id=43 WHERE id=?`, other); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Same task: comparison works.
	if got, err := tr.DiffIdentityForTask(ctx, 42, mineA, mineB); err != nil || got.BodyEqual == nil || !*got.BodyEqual {
		t.Fatalf("same-task diff: %+v err=%v", got, err)
	}
	// Another task's exchange is refused for a task-bound read.
	if _, err := tr.DiffIdentityForTask(ctx, 42, mineA, other); err == nil || !strings.Contains(err.Error(), "not a complete exchange of this task") {
		t.Fatalf("foreign exchange: %v", err)
	}
	// taskID 0 keeps the host-global offline comparison.
	if got, err := tr.DiffIdentityForTask(ctx, 0, mineA, other); err != nil || got.BodyEqual == nil || *got.BodyEqual {
		t.Fatalf("host-global diff: %+v err=%v", got, err)
	}
	if _, err := tr.DiffBlindForTask(ctx, 42, BlindDiffRequest{BaselineIDs: []string{mineA, mineB}, ProbeIDs: []string{other}}); err == nil || !strings.Contains(err.Error(), "not a complete exchange of this task") {
		t.Fatalf("foreign blind ids: %v", err)
	}
	if got, err := tr.DiffBlindForTask(ctx, 42, BlindDiffRequest{BaselineIDs: []string{mineA, mineB}, ProbeIDs: []string{mineA}}); err != nil || got.Boolean == nil {
		t.Fatalf("same-task blind: %+v err=%v", got, err)
	}

	// The tools read the task from the run context: a worker cannot compare
	// another task's exchanges, while a task-less call keeps the offline read.
	taskCtx := runctx.With(context.Background(), runctx.Info{TaskID: 42})
	for _, tool := range tr.DiffTools() {
		switch tool.Name() {
		case "diff_identity":
			foreign, _ := json.Marshal(map[string]string{"baseline_id": mineA, "comparison_id": other})
			if res, err := tool.Call(taskCtx, foreign, nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not a complete exchange of this task") {
				t.Errorf("diff_identity with foreign id: %v %s", err, res.Flatten())
			}
			own, _ := json.Marshal(map[string]string{"baseline_id": mineA, "comparison_id": mineB})
			if res, err := tool.Call(taskCtx, own, nil); err != nil || res.IsError {
				t.Errorf("diff_identity with own ids: %v %s", err, res.Flatten())
			}
			if res, err := tool.Call(ctx, foreign, nil); err != nil || res.IsError {
				t.Errorf("diff_identity without task context: %v %s", err, res.Flatten())
			}
		case "traffic_blind_diff":
			foreign, _ := json.Marshal(map[string]any{"baseline_ids": []string{mineA, mineB}, "probe_ids": []string{other}})
			if res, err := tool.Call(taskCtx, foreign, nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "not a complete exchange of this task") {
				t.Errorf("traffic_blind_diff with foreign id: %v %s", err, res.Flatten())
			}
			own, _ := json.Marshal(map[string]any{"baseline_ids": []string{mineA, mineB}, "probe_ids": []string{mineA}})
			if res, err := tool.Call(taskCtx, own, nil); err != nil || res.IsError {
				t.Errorf("traffic_blind_diff with own ids: %v %s", err, res.Flatten())
			}
		}
	}
}
