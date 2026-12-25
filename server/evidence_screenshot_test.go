package server

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"

	"obsidra/db"
)

func TestParseScreenshotOptionsGETAndPOST(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/traffic/exchange/screenshot?id=ex1&layout=stacked&width_mode=a4&redact=true&redact_mode=opaque&highlight=victim@acme.com,admin", nil)
	opts := parseScreenshotOptions(r)
	if opts.Layout != "stacked" || opts.WidthMode != "a4" || opts.Width != 595 || opts.Redact != true || opts.RedactMode != "opaque" {
		t.Fatalf("unexpected GET opts: %+v", opts)
	}
	if len(opts.HighlightRules) != 2 || opts.HighlightRules[0].Pattern != "victim@acme.com" || opts.HighlightRules[1].Pattern != "admin" {
		t.Fatalf("unexpected highlight rules: %+v", opts.HighlightRules)
	}

	postBody := `{"layout":"side_by_side","width_mode":"full","headers_to_hide":["Accept","CF-RAY"],"redact":true,"redact_mode":"blur","highlight_rules":[{"pattern":"InvalidArgument","target":"response","mode":"rectangle","color":"#ef4444"}],"redaction_rules":[{"pattern":"secret_\\d+","target":"request","mode":"replace","match_mode":"regex","replacement":"[MASKED]"}]}`
	pr := httptest.NewRequest(http.MethodPost, "/api/traffic/exchange/screenshot?id=ex1", bytes.NewBufferString(postBody))
	popts := parseScreenshotOptions(pr)
	if popts.Layout != "horizontal" || popts.Width != 1280 || len(popts.HideHeaders) != 2 {
		t.Fatalf("unexpected POST opts: %+v", popts)
	}
	if len(popts.HighlightRules) != 1 || popts.HighlightRules[0].Mode != "rectangle" || popts.HighlightRules[0].Color != "#ef4444" {
		t.Fatalf("unexpected POST highlight rules: %+v", popts.HighlightRules)
	}
	if len(popts.RedactionRules) != 1 || popts.RedactionRules[0].Mode != "replace" || popts.RedactionRules[0].Replacement != "[MASKED]" {
		t.Fatalf("unexpected POST redaction rules: %+v", popts.RedactionRules)
	}

	// Screenshot Mode dialog shape: toggle off sends redact:false with the
	// default blur style. The explicit off must win over the style.
	offBody := `{"redact":false,"redact_mode":"blur"}`
	or_ := httptest.NewRequest(http.MethodPost, "/api/traffic/exchange/screenshot?id=ex1", bytes.NewBufferString(offBody))
	if oopts := parseScreenshotOptions(or_); oopts.Redact == true || oopts.RedactMode != "blur" {
		t.Fatalf("POST redact=false+blur must stay off, got %+v", oopts)
	}
	// Explicit GET opt-out without a style encodes as mode off.
	gr := httptest.NewRequest(http.MethodGet, "/api/traffic/exchange/screenshot?id=ex1&redact=false", nil)
	if gopts := parseScreenshotOptions(gr); gopts.Redact == true || gopts.RedactMode != "off" {
		t.Fatalf("GET redact=false must encode off, got %+v", gopts)
	}
	// Omitted redact (both paths) keeps the GD-16 secure default: on.
	dr := httptest.NewRequest(http.MethodGet, "/api/traffic/exchange/screenshot?id=ex1", nil)
	if dopts := parseScreenshotOptions(dr); dopts.Redact != true || dopts.RedactMode != "blur" {
		t.Fatalf("omitted redact must default on, got %+v", dopts)
	}
	// POST with redact omitted also keeps the secure default.
	postOmitted := httptest.NewRequest(http.MethodPost, "/api/traffic/exchange/screenshot?id=ex1", bytes.NewBufferString(`{"layout":"side_by_side"}`))
	if popts := parseScreenshotOptions(postOmitted); popts.Redact != true || popts.RedactMode != "blur" {
		t.Fatalf("omitted POST redact must default on, got %+v", popts)
	}

	head, body := splitRawHTTPMessage("GET /v1/me HTTP/1.1\r\nHost: api.test\r\n\r\n{\"id\":1}")
	if head != "GET /v1/me HTTP/1.1\r\nHost: api.test" || body != `{"id":1}` {
		t.Fatalf("splitRawHTTPMessage = (%q, %q)", head, body)
	}
}

// Evidence blobs store wire bytes, Content-Encoding included. A gzipped
// JSON body must render as decoded text in screenshots (Caido parity):
// live evidence 2026-12-09 showed "[binary body, 503 bytes]" for a keys
// response whose blob is gzip magic 1f8b.
func TestSafeScreenshotBodyTextDecodesContentEncodings(t *testing.T) {
	const jsonBody = `{"keys": [{"kid": "fm-partner-d", "pem": "-----BEGIN PUBLIC KEY-----"}]}`

	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write([]byte(jsonBody))
	_ = gw.Close()

	var zl bytes.Buffer
	zw := zlib.NewWriter(&zl)
	_, _ = zw.Write([]byte(jsonBody))
	_ = zw.Close()

	var br bytes.Buffer
	bw := brotli.NewWriter(&br)
	_, _ = bw.Write([]byte(jsonBody))
	_ = bw.Close()

	cases := []struct {
		name string
		raw  []byte
		head string
		want string
	}{
		{"gzip", gz.Bytes(), "HTTP/1.1 200 OK\r\nContent-Encoding: gzip", jsonBody},
		{"deflate", zl.Bytes(), "HTTP/1.1 200 OK\r\nContent-Encoding: deflate", jsonBody},
		{"br", br.Bytes(), "HTTP/1.1 200 OK\r\nContent-Encoding: br", jsonBody},
		{"plain", []byte(jsonBody), "HTTP/1.1 200 OK\r\nContent-Type: application/json", jsonBody},
		{"corrupt gzip falls back to binary placeholder", []byte("not-gzip-at-all"), "HTTP/1.1 200 OK\r\nContent-Encoding: gzip", "[binary body, 15 bytes]"},
		{"binary plain stays binary", []byte{0x1, 0x0, 0x2}, "HTTP/1.1 200 OK", "[binary body, 3 bytes]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := safeScreenshotBodyText(tc.raw, int64(len(tc.raw)), tc.head)
			if got != tc.want {
				t.Fatalf("safeScreenshotBodyText = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestReadEvidencePreviewDecodesGzipBody: the traffic panel preview reads
// the same wire blob and must serve decoded text (paged over decoded
// bytes), not the binary placeholder.
func TestReadEvidencePreviewDecodesGzipBody(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	const jsonBody = `{"partner":"PA-4H62KCRX","signing":"fm-partner-d"}`
	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write([]byte(jsonBody))
	_ = gw.Close()
	wire := gz.Bytes()

	_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		"gzkeys", 1, "evidence.local", "GET", "/api/partner/v1/keys", "http://evidence.local/api/partner/v1/keys", 200, "application/json", 0, len(wire), "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`,
		"gzkeys", "GET /api/partner/v1/keys HTTP/1.1", "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Encoding: gzip", []byte{}, wire)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	list, err := s.evidenceStore().Bind(ctx, f.FindingID, []db.TrafficRef{{TrafficID: "gzkeys"}})
	if err != nil {
		t.Fatal(err)
	}
	var preview evidencePreview
	err = s.evidenceStore().WithBinding(ctx, f.FindingID, list.Bindings[0].ID, func(b db.FindingTrafficBinding) error {
		var e error
		preview, e = readEvidencePreview(s.evidenceStore(), b.Snapshot, "response", 0, 8192)
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	if preview.Binary {
		t.Fatalf("gzipped JSON preview classified binary (content=%q)", preview.Content)
	}
	if preview.Content != jsonBody {
		t.Fatalf("preview content = %q, want decoded %q", preview.Content, jsonBody)
	}
	if preview.Total != int64(len(jsonBody)) {
		t.Fatalf("preview total = %d, want decoded length %d", preview.Total, len(jsonBody))
	}
	if !strings.Contains(jsonBody, "fm-partner-d") {
		t.Fatal("fixture sanity")
	}
}
