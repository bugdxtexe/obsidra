package evidence

import (
	"bytes"
	"context"
	"image/png"
	"strings"
	"testing"
)

func TestFilterHTTPHeadersHidesNoiseAndHonorsForceShowBang(t *testing.T) {
	raw := "GET /flag.txt HTTP/1.1\r\n" +
		"Host: target.example\r\n" +
		"Accept: */*\r\n" +
		"CF-RAY: 8f1234-SIN\r\n" +
		"Authorization: Bearer secret123\r\n" +
		"User-Agent: Mozilla/5.0"

	filtered := FilterHTTPHeaders(raw, append(append([]string{}, DefaultHeadersToHide...), "!CF-RAY"))
	if strings.Contains(filtered, "Accept:") {
		t.Fatalf("expected Accept hidden, got:\n%s", filtered)
	}
	if !strings.Contains(filtered, "CF-RAY:") {
		t.Fatalf("expected !CF-RAY force-shown, got:\n%s", filtered)
	}
	if !strings.Contains(filtered, "Authorization: Bearer secret123") {
		t.Fatalf("expected Authorization kept, got:\n%s", filtered)
	}
}

func TestRenderEvidenceHTMLMatchesCaidoDecorationsAndEscapesXSS(t *testing.T) {
	in := ScreenshotInput{
		Method:     "GET",
		URL:        "https://caido-workshop-hackfest.s3.us-east-1.amazonaws.com/flag.txt",
		Status:     400,
		CapturedAt: 1733300000,
		DurationMs: 42,
		ReqHead: "GET /flag.txt HTTP/1.1\r\n" +
			"Host: caido-workshop-hackfest.s3.us-east-1.amazonaws.com\r\n" +
			"Accept: */*\r\n" +
			"Authorization: Bearer topsecret_token_9911",
		RespHead: "HTTP/1.1 400 Bad Request\r\nContent-Type: application/xml\r\nServer: AmazonS3",
		RespBody: `<?xml version="1.0" encoding="UTF-8"?><Error><Code>InvalidArgument</Code><Message>bad &lt;script&gt;<script>alert(1)</script></Message></Error>`,
	}

	doc, _ := RenderEvidenceHTML(in, ScreenshotOptions{
		Layout:           "stacked",
		WidthMode:        "a4",
		UseDefaultHidden: true,
		Redact:           true,
		RedactMode:       "blur",
		HighlightRules: []HighlightRule{
			{Pattern: "InvalidArgument", Target: "response", Mode: "highlight", Color: "#eab308"},
			{Pattern: "AmazonS3", Target: "response", Mode: "rectangle", Color: "#ef4444"},
		},
		ShowTimestamp:    true,
		ShowResponseInfo: true,
	})

	if !strings.Contains(doc, `default-src 'none'`) {
		t.Fatalf("missing strict CSP")
	}
	if strings.Contains(doc, "<script>alert(1)</script>") {
		t.Fatalf("unescaped XSS leaked into HTML")
	}
	if strings.Contains(doc, "Accept: */*") {
		t.Fatalf("default hidden header Accept should be stripped")
	}
	if !strings.Contains(doc, `class="cm-gutter">1</div>`) {
		t.Fatalf("expected CodeMirror line-number gutter")
	}
	// GD-16: blur spans must not embed the plaintext token in the HTML.
	if strings.Contains(doc, "topsecret_token_9911") {
		t.Fatalf("blur redaction leaked token plaintext into HTML, got:\n%s", doc)
	}
	if !strings.Contains(doc, `class="sm-red-blur">`) {
		t.Fatalf("expected blur redaction span around Bearer token, got:\n%s", doc)
	}
	if !strings.Contains(doc, `class="sm-hl"`) || !strings.Contains(doc, `class="sm-hl-rect"`) {
		t.Fatalf("expected both highlight and rectangle Caido decorations")
	}
	if !strings.Contains(doc, "https://caido-workshop-hackfest.s3.us-east-1.amazonaws.com:443/flag.txt") {
		t.Fatalf("expected Caido-style URL header with explicit :443 port")
	}
}

func TestRenderEvidencePNGProducesTightCroppedCaidoPNG(t *testing.T) {
	if _, err := findChromiumBinary(); err != nil {
		t.Skipf("no Chromium installed on host (%v)", err)
	}
	pngBytes, err := RenderEvidencePNG(context.Background(), ScreenshotInput{
		Method:     "GET",
		URL:        "https://caido-workshop-hackfest.s3.us-east-1.amazonaws.com/flag.txt",
		Status:     400,
		DurationMs: 38,
		ReqHead:    "GET /flag.txt HTTP/1.1\r\nHost: caido-workshop-hackfest.s3.us-east-1.amazonaws.com\r\nAuthorization: Bearer secret_token_12345",
		RespHead:   "HTTP/1.1 400 Bad Request\r\nContent-Type: application/xml\r\nServer: AmazonS3",
		RespBody:   `<?xml version="1.0" encoding="UTF-8"?><Error><Code>InvalidArgument</Code><Message>Authorization header is invalid</Message></Error>`,
		RespBytes:  132,
	}, ScreenshotOptions{
		Layout:           "stacked",
		WidthMode:        "a4",
		UseDefaultHidden: true,
		Redact:           true,
		RedactMode:       "blur",
		ShowResponseInfo: true,
		HighlightRules:   []HighlightRule{{Pattern: "InvalidArgument", Target: "response", Mode: "highlight", Color: "#eab308"}},
	})
	if err != nil {
		t.Fatalf("RenderEvidencePNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("decode PNG: %v", err)
	}
	// Cropped tightly: must be much shorter than the 6400px (2x 3200px) capture viewport!
	if img.Bounds().Dy() > 2000 {
		t.Fatalf("expected tight vertical crop (<2000px @2x), got %dx%d", img.Bounds().Dx(), img.Bounds().Dy())
	}
	// Bottom pixel must NOT be sentinel magenta (#ff00ff).
	r, g, b, _ := img.At(img.Bounds().Min.X+10, img.Bounds().Max.Y-1).RGBA()
	if (r>>8) > 235 && (g>>8) < 20 && (b>>8) > 235 {
		t.Fatalf("sentinel magenta leaked at bottom row of cropped PNG")
	}
}
