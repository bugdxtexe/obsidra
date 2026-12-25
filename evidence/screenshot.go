package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"image"
	"image/png"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultHeadersToHide matches Caido Screenshot Mode's exact DEFAULT_HEADERS_TO_HIDE
// so noisy browser/CDN/proxy headers are cleanly stripped unless force-shown with "!Header".
var DefaultHeadersToHide = []string{
	"Accept",
	"Accept-Encoding",
	"Accept-Language",
	"Accept-Ranges",
	"Age",
	"Alt-Svc",
	"Cache-Control",
	"CF-Cache-Status",
	"CF-RAY",
	"Connection",
	"Content-Length",
	"Date",
	"ETag",
	"Expect-CT",
	"Expires",
	"Keep-Alive",
	"Last-Modified",
	"NEL",
	"Permissions-Policy",
	"Pragma",
	"Priority",
	"Report-To",
	"Sec-CH-UA",
	"Sec-CH-UA-Arch",
	"Sec-CH-UA-Bitness",
	"Sec-CH-UA-Full-Version",
	"Sec-CH-UA-Full-Version-List",
	"Sec-CH-UA-Mobile",
	"Sec-CH-UA-Model",
	"Sec-CH-UA-Platform",
	"Sec-CH-UA-Platform-Version",
	"Sec-Fetch-Dest",
	"Sec-Fetch-Mode",
	"Sec-Fetch-Site",
	"Sec-Fetch-User",
	"Server-Timing",
	"Strict-Transport-Security",
	"Transfer-Encoding",
	"Upgrade-Insecure-Requests",
	"Vary",
	"Via",
	"X-Amz-Cf-Id",
	"X-Amz-Cf-Pop",
	"X-Amz-Id-2",
	"X-Amz-Request-Id",
	"X-Cache",
	"X-Content-Type-Options",
	"X-Frame-Options",
	"X-Powered-By",
	"X-Request-Id",
	"X-Served-By",
	"X-Timer",
	"X-XSS-Protection",
}

// HighlightRule mirrors Caido Screenshot Mode's HighlightRule.
type HighlightRule struct {
	Pattern   string `json:"pattern"`
	Target    string `json:"target,omitempty"`     // "request" | "response" | "both" (default "both")
	Mode      string `json:"mode,omitempty"`       // "highlight" (default) | "rectangle"
	MatchMode string `json:"match_mode,omitempty"` // "string" (default) | "regex"
	Color     string `json:"color,omitempty"`      // hex color, default "#eab308"
}

// RedactionRule mirrors Caido Screenshot Mode's RedactionRule.
type RedactionRule struct {
	Pattern     string `json:"pattern"`
	Target      string `json:"target,omitempty"`      // "request" | "response" | "both" (default "both")
	Mode        string `json:"mode,omitempty"`        // "blur" (default) | "opaque" | "replace"
	MatchMode   string `json:"match_mode,omitempty"`  // "string" (default) | "regex"
	Color       string `json:"color,omitempty"`       // opaque bar color (default "#000000")
	Replacement string `json:"replacement,omitempty"` // replace text (default "[REDACTED]")
}

// ScreenshotInput is the raw HTTP request/response pair captured by Obsidra.
type ScreenshotInput struct {
	Method        string
	URL           string
	SNI           string
	Status        int
	CapturedAt    int64
	DurationMs    int64
	ReqHead       string
	ReqBody       string
	RespHead      string
	RespBody      string
	ReqTruncated  bool
	RespTruncated bool
	ReqBytes      int64
	RespBytes     int64
}

// ScreenshotOptions mirrors Caido Screenshot Mode's exact configuration model.
type ScreenshotOptions struct {
	Layout           string   `json:"layout,omitempty"`             // "side_by_side" / "split" / "horizontal" (default) | "stacked" / "vertical"
	WidthMode        string   `json:"width_mode,omitempty"`         // "full" (1280px, default) | "a4" (595px) | "letter" (612px) | "pixel"
	Width            int      `json:"width,omitempty"`              // custom CSS width when width_mode=="pixel" (480..1920)
	HideHeaders      []string `json:"headers_to_hide,omitempty"`    // custom header names (or "!Header" to force-show); nil uses DefaultHeadersToHide when UseDefaultHiddenHeaders is true
	UseDefaultHidden bool     `json:"use_default_hidden,omitempty"` // apply DefaultHeadersToHide when HideHeaders is empty
	// Redact is tri-state so "omitted" and "explicitly false" stay distinct:
	// nil/absent keeps the secure default (redact on when RedactMode is
	// omitted), a bool is an explicit on/off, and *bool is accepted for callers
	// that model presence. A plain bool could not distinguish omitted from
	// false, so ScreenshotOptions{Redact:false} was forced back on by the
	// omitted-mode secure default.
	Redact           any             `json:"redact,omitempty"`          // quick-blur sensitive auth/cookie/API-key header values
	RedactMode       string          `json:"redact_mode,omitempty"`     // "blur" (default) | "opaque" | "replace" for quick Redact
	Highlights       []string        `json:"highlights,omitempty"`      // shorthand string highlights (applied to both panes in yellow)
	HighlightRules   []HighlightRule `json:"highlight_rules,omitempty"` // full Caido highlight rules
	RedactionRules   []RedactionRule `json:"redaction_rules,omitempty"` // full Caido redaction rules
	ShowTimestamp    bool            `json:"show_timestamp,omitempty"`
	ShowResponseInfo bool            `json:"show_response_info,omitempty"`
	PrettyJSON       bool            `json:"pretty_json,omitempty"` // default false (raw HTTP like Caido), true indents JSON body
}

const (
	maxScreenshotSideChars  = 20000
	maxScreenshotSideLines  = 160
	defaultFullWidth        = 1280
	a4PresetWidth           = 595
	letterPresetWidth       = 612
	minScreenshotWidth      = 480
	maxScreenshotWidth      = 1920
	captureViewportHeight   = 3200
	chromeScreenshotTimeout = 15 * time.Second
)

// sensitiveHeaderValueRegex matches values of auth/cookie/API-key headers for quick Redact.
var sensitiveHeaderValueRegex = `(?i)^(?:Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key|API-Key|ApiKey|X-Auth-Token|X-Access-Token|X-Session-Token|X-CSRF-Token|X-XSRF-Token|Ocp-Apim-Subscription-Key|X-Functions-Key|X-Client-Secret|Client-Secret):\s*(.+)$`

var reHexColor = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// redactSetting resolves the tri-state Redact field. specified is false only
// when the field was left absent (nil), which is what lets Normalize keep the
// secure default for an omitted switch without overriding an explicit false.
func (opts ScreenshotOptions) redactSetting() (enabled bool, specified bool) {
	switch v := opts.Redact.(type) {
	case bool:
		return v, true
	case *bool:
		if v != nil {
			return *v, true
		}
	}
	return false, false
}

// NormalizeScreenshotOptions resolves defaults matching Caido Screenshot Mode.
func NormalizeScreenshotOptions(opts ScreenshotOptions) ScreenshotOptions {
	switch strings.ToLower(strings.TrimSpace(opts.Layout)) {
	case "stacked", "vertical":
		opts.Layout = "stacked"
	default:
		opts.Layout = "horizontal"
	}

	switch strings.ToLower(strings.TrimSpace(opts.WidthMode)) {
	case "a4":
		opts.WidthMode = "a4"
		opts.Width = a4PresetWidth
	case "letter":
		opts.WidthMode = "letter"
		opts.Width = letterPresetWidth
	case "pixel":
		opts.WidthMode = "pixel"
		if opts.Width <= 0 {
			opts.Width = defaultFullWidth
		}
	default:
		if opts.Width > 0 && opts.Width != defaultFullWidth {
			opts.WidthMode = "pixel"
		} else {
			opts.WidthMode = "full"
			opts.Width = defaultFullWidth
		}
	}
	if opts.Width < minScreenshotWidth {
		opts.Width = minScreenshotWidth
	}
	if opts.Width > maxScreenshotWidth {
		opts.Width = maxScreenshotWidth
	}

	redact, redactSpecified := opts.redactSetting()
	switch strings.ToLower(strings.TrimSpace(opts.RedactMode)) {
	case "opaque":
		opts.RedactMode = "opaque"
		opts.Redact = redact
	case "off", "none":
		// Explicit opt-out: the only way to render unredacted. Export paths
		// (RenderEvidencePNG and the HTML it renders from) must never emit a
		// shareable image carrying live tokens by default (GD-16).
		opts.RedactMode = "off"
		opts.Redact = false
	case "replace":
		opts.RedactMode = "replace"
		opts.Redact = redact
	case "blur":
		// Style only: respect the caller's Redact switch. The Screenshot
		// Mode dialog always sends a style (default "blur") even with its
		// Auto-redact toggle off; forcing Redact=true here made that toggle
		// a no-op (finding 194: Authorization blurred with the toggle off).
		opts.RedactMode = "blur"
		opts.Redact = redact
	case "":
		// No style specified: GD-16 secure default — redact on when the
		// caller did not explicitly turn the switch off.
		opts.RedactMode = "blur"
		if redactSpecified {
			opts.Redact = redact
			if !redact {
				opts.RedactMode = "off"
			}
		} else {
			opts.Redact = true
		}
	default:
		// Unknown style: fall back to blur without forcing the switch.
		opts.RedactMode = "blur"
		opts.Redact = redact
	}

	// Merge shorthand string highlights into HighlightRules.
	for _, h := range opts.Highlights {
		h = strings.TrimSpace(h)
		if h == "" || len(h) > 200 {
			continue
		}
		opts.HighlightRules = append(opts.HighlightRules, HighlightRule{
			Pattern:   h,
			Target:    "both",
			Mode:      "highlight",
			MatchMode: "string",
			Color:     "#eab308",
		})
	}
	opts.Highlights = nil

	// Normalize highlight rules.
	cleanHL := make([]HighlightRule, 0, len(opts.HighlightRules))
	for _, r := range opts.HighlightRules {
		r.Pattern = strings.TrimSpace(r.Pattern)
		if r.Pattern == "" || len(r.Pattern) > 300 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Target)) {
		case "request":
			r.Target = "request"
		case "response":
			r.Target = "response"
		default:
			r.Target = "both"
		}
		if strings.EqualFold(strings.TrimSpace(r.Mode), "rectangle") {
			r.Mode = "rectangle"
		} else {
			r.Mode = "highlight"
		}
		if strings.EqualFold(strings.TrimSpace(r.MatchMode), "regex") {
			r.MatchMode = "regex"
		} else {
			r.MatchMode = "string"
		}
		if !reHexColor.MatchString(strings.TrimSpace(r.Color)) {
			r.Color = "#eab308"
		}
		cleanHL = append(cleanHL, r)
		if len(cleanHL) >= 16 {
			break
		}
	}
	opts.HighlightRules = cleanHL

	// Normalize redaction rules.
	cleanRed := make([]RedactionRule, 0, len(opts.RedactionRules))
	for _, r := range opts.RedactionRules {
		r.Pattern = strings.TrimSpace(r.Pattern)
		if r.Pattern == "" || len(r.Pattern) > 300 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(r.Target)) {
		case "request":
			r.Target = "request"
		case "response":
			r.Target = "response"
		default:
			r.Target = "both"
		}
		switch strings.ToLower(strings.TrimSpace(r.Mode)) {
		case "opaque":
			r.Mode = "opaque"
		case "replace":
			r.Mode = "replace"
		default:
			r.Mode = "blur"
		}
		if strings.EqualFold(strings.TrimSpace(r.MatchMode), "regex") {
			r.MatchMode = "regex"
		} else {
			r.MatchMode = "string"
		}
		if !reHexColor.MatchString(strings.TrimSpace(r.Color)) {
			r.Color = "#000000"
		}
		if strings.TrimSpace(r.Replacement) == "" {
			r.Replacement = "[REDACTED]"
		}
		cleanRed = append(cleanRed, r)
		if len(cleanRed) >= 16 {
			break
		}
	}
	opts.RedactionRules = cleanRed

	return opts
}

// FilterHTTPHeaders mirrors Caido Screenshot Mode's utils/headers.ts:
// removes any header in headerRules unless explicitly force-shown via "!HeaderName".
func FilterHTTPHeaders(rawHead string, headerRules []string) string {
	if len(headerRules) == 0 || strings.TrimSpace(rawHead) == "" {
		return rawHead
	}
	hideSet := map[string]bool{}
	showSet := map[string]bool{}
	for _, rule := range headerRules {
		r := strings.TrimSpace(rule)
		if r == "" {
			continue
		}
		if strings.HasPrefix(r, "!") {
			showSet[strings.ToLower(strings.TrimSpace(r[1:]))] = true
		} else {
			hideSet[strings.ToLower(r)] = true
		}
	}
	normalized := strings.ReplaceAll(rawHead, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		colon := strings.IndexByte(line, ':')
		if colon > 0 && !strings.HasPrefix(line, "HTTP/") {
			name := strings.ToLower(strings.TrimSpace(line[:colon]))
			if showSet[name] {
				kept = append(kept, line)
				continue
			}
			if hideSet[name] {
				continue
			}
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// RenderEvidenceHTML produces a pixel-faithful Caido Screenshot Mode HTML document
// (UrlHeader + CodeMirror-style Request/Response panes with line numbers, exact
// Caido HTTP syntax colors, blur/opaque/replace redactions, highlight/rectangle
// marks, and optional timestamp/bytes footer), locked with CSP default-src 'none'.
func RenderEvidenceHTML(in ScreenshotInput, opts ScreenshotOptions) (string, int) {
	opts = NormalizeScreenshotOptions(opts)
	redactOn, _ := opts.redactSetting()

	hideRules := opts.HideHeaders
	if len(hideRules) == 0 && opts.UseDefaultHidden {
		hideRules = DefaultHeadersToHide
	}
	reqHead := FilterHTTPHeaders(strings.TrimSpace(in.ReqHead), hideRules)
	respHead := FilterHTTPHeaders(strings.TrimSpace(in.RespHead), hideRules)

	reqHighlights := filterHighlightsFor(opts.HighlightRules, "request")
	respHighlights := filterHighlightsFor(opts.HighlightRules, "response")
	reqRedactions := filterRedactionsFor(opts.RedactionRules, "request")
	respRedactions := filterRedactionsFor(opts.RedactionRules, "response")

	reqEditorHTML, reqLines := renderCaidoEditorHTML(reqHead, in.ReqBody, in.ReqTruncated, in.ReqBytes, true, redactOn, opts.RedactMode, opts.PrettyJSON, reqHighlights, reqRedactions)
	respEditorHTML, respLines := renderCaidoEditorHTML(respHead, in.RespBody, in.RespTruncated, in.RespBytes, false, redactOn, opts.RedactMode, opts.PrettyJSON, respHighlights, respRedactions)

	displayURL := formatCaidoDisplayURL(in.URL)
	if redactOn {
		displayURL = formatCaidoDisplayURL(redactURLForDisplay(in.URL))
	}
	sni := strings.TrimSpace(in.SNI)
	if sni == "" {
		if u, err := url.Parse(strings.TrimSpace(in.URL)); err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != "" {
			sni = u.Hostname()
		}
	}

	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
	b.WriteString(`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">`)
	b.WriteString("\n<style>\n")
	b.WriteString(caidoScreenshotCSS)
	b.WriteString("\n</style></head><body>\n")
	b.WriteString(fmt.Sprintf(`<div id="capture-root" class="caido-root" style="width:%dpx;">`, opts.Width))

	// Exact Caido UrlHeader.vue (URL pill + amber SNI pill on the same row)
	b.WriteString(`<div class="url-header">`)
	b.WriteString(`<div class="url-group"><span class="url-label">URL</span><code class="url-code">`)
	b.WriteString(html.EscapeString(displayURL))
	b.WriteString(`</code></div>`)
	if sni != "" {
		b.WriteString(`<div class="sni-group"><span class="url-label">SNI</span><code class="sni-code">`)
		b.WriteString(html.EscapeString(sni))
		b.WriteString(`</code></div>`)
	}
	b.WriteString(`</div>`)

	// Exact Caido DataDisplay.vue panes (horizontal side-by-side or vertical stacked)
	splitCls := "panes horizontal"
	if opts.Layout == "stacked" {
		splitCls = "panes vertical"
	}
	b.WriteString(`<div class="` + splitCls + `">`)

	// Request panel
	b.WriteString(`<section class="pane pane-req"><div class="pane-title">Request</div><div class="cm-editor">`)
	b.WriteString(reqEditorHTML)
	b.WriteString(`</div></section>`)

	// Response panel
	b.WriteString(`<section class="pane pane-resp"><div class="pane-title">Response</div><div class="cm-editor">`)
	b.WriteString(respEditorHTML)
	b.WriteString(`</div></section>`)

	b.WriteString(`</div>`)

	// Exact Caido footer bar (timestamp | bytes | roundtripTime)
	showTS := opts.ShowTimestamp && in.CapturedAt > 0
	respTotalLen := int64(len(in.RespHead)) + in.RespBytes
	if respTotalLen == 0 {
		respTotalLen = int64(len(in.RespBody))
	}
	showInfo := opts.ShowResponseInfo && (respTotalLen > 0 || in.DurationMs > 0 || in.Status > 0)
	if showTS || showInfo {
		b.WriteString(`<div class="footer">`)
		if showTS {
			b.WriteString(`<span>` + html.EscapeString(time.Unix(in.CapturedAt, 0).UTC().Format("2006-01-02 15:04:05 UTC")) + `</span>`)
		} else {
			b.WriteString(`<span></span>`)
		}
		if showInfo {
			var parts []string
			if respTotalLen > 0 {
				parts = append(parts, formatCommaInt(respTotalLen)+" bytes")
			}
			if in.DurationMs > 0 {
				parts = append(parts, fmt.Sprintf("%dms", in.DurationMs))
			}
			if len(parts) > 0 {
				b.WriteString(`<span>` + html.EscapeString(strings.Join(parts, " | ")) + `</span>`)
			}
		}
		b.WriteString(`</div>`)
	}

	b.WriteString(`</div></body></html>`)

	maxLines := reqLines
	if opts.Layout == "stacked" {
		maxLines = reqLines + respLines + 4
	} else if respLines > maxLines {
		maxLines = respLines
	}
	estHeight := 160 + maxLines*22
	if estHeight < 300 {
		estHeight = 300
	}
	if estHeight > captureViewportHeight {
		estHeight = captureViewportHeight
	}
	return b.String(), estHeight
}

// RenderEvidencePNG renders a pixel-tight 2x retina PNG matching Caido Screenshot Mode
// using headless Chromium (no JS, no network) and crops away the outer canvas sentinel
// background so the PNG matches #capture-root's exact bounding box with zero dead void.
func RenderEvidencePNG(ctx context.Context, in ScreenshotInput, opts ScreenshotOptions) ([]byte, error) {
	chromeBin, err := findChromiumBinary()
	if err != nil {
		return nil, err
	}
	opts = NormalizeScreenshotOptions(opts)
	doc, _ := RenderEvidenceHTML(in, opts)

	tmpDir, err := os.MkdirTemp("", "obsidra-shot-*")
	if err != nil {
		return nil, fmt.Errorf("create screenshot temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	htmlPath := filepath.Join(tmpDir, "evidence.html")
	if err := os.WriteFile(htmlPath, []byte(doc), 0o600); err != nil {
		return nil, fmt.Errorf("write screenshot html: %w", err)
	}

	// A headless --screenshot occasionally captures the blank sentinel canvas
	// before layout under heavy CPU contention (observed once in a full parallel
	// go test run: 1190x6400 = the whole 2x viewport, with no content rendered).
	// Retry a blank/un-croppable capture once instead of returning the magenta
	// placeholder as if it were a valid evidence image.
	const attempts = 2
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		pngPath := filepath.Join(tmpDir, fmt.Sprintf("evidence-%d.png", attempt))
		profileDir := filepath.Join(tmpDir, fmt.Sprintf("profile-%d", attempt))
		runCtx, cancel := context.WithTimeout(ctx, chromeScreenshotTimeout)
		cmd := exec.CommandContext(runCtx, chromeBin,
			"--headless=new",
			"--user-data-dir="+profileDir,
			"--no-first-run",
			"--disable-crash-reporter",
			"--disable-breakpad",
			"--disable-gpu",
			"--no-sandbox",
			"--disable-dev-shm-usage",
			"--disable-javascript",
			"--disable-extensions",
			"--disable-background-networking",
			"--hide-scrollbars",
			"--force-device-scale-factor=2",
			fmt.Sprintf("--window-size=%d,%d", opts.Width, captureViewportHeight),
			"--screenshot="+pngPath,
			"file://"+htmlPath,
		)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		runErr := cmd.Run()
		cancel()
		rawPNG, readErr := os.ReadFile(pngPath)
		if readErr != nil || len(rawPNG) < 64 || string(rawPNG[:8]) != "\x89PNG\r\n\x1a\n" {
			if runErr != nil {
				lastErr = fmt.Errorf("chromium screenshot failed: %w (%s)", runErr, strings.TrimSpace(stderr.String()))
			} else if readErr != nil {
				lastErr = fmt.Errorf("read rendered png: %w", readErr)
			} else {
				lastErr = errors.New("chromium did not produce a valid PNG image")
			}
			continue
		}
		// Tightly crop the magenta sentinel background (#ff00ff) below #capture-root so
		// the output PNG has zero empty bottom void — identical to Caido's domToPng(root).
		cropped, err := cropSentinelBottomPNG(rawPNG)
		if err != nil {
			lastErr = err
			continue
		}
		return cropped, nil
	}
	if lastErr == nil {
		lastErr = errors.New("chromium screenshot did not produce a usable PNG")
	}
	return nil, lastErr
}

// cropSentinelBottomPNG trims trailing rows of the sentinel canvas color (#ff00ff)
// from a rendered PNG so the final image matches the exact DOM height of #capture-root.
func cropSentinelBottomPNG(rawPNG []byte) ([]byte, error) {
	img, err := png.Decode(bytes.NewReader(rawPNG))
	if err != nil {
		return nil, err
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return rawPNG, nil
	}

	isSentinel := func(x, y int) bool {
		r, g, bl, _ := img.At(x, y).RGBA()
		r8, g8, b8 := r>>8, g>>8, bl>>8
		// Sentinel is #ff00ff (255, 0, 255); allow slight color-profile drift.
		return r8 > 235 && g8 < 20 && b8 > 235
	}

	// Scan bottom-up sampling multiple X positions across the row.
	lastContentY := h - 1
	sawContent := false
	for y := h - 1; y >= 0; y-- {
		allSentinel := true
		for _, frac := range []int{0, 1, 2, 4, 7, 9} {
			x := b.Min.X + (w-1)*frac/10
			if !isSentinel(x, b.Min.Y+y) {
				allSentinel = false
				break
			}
		}
		if !allSentinel {
			lastContentY = y
			sawContent = true
			break
		}
	}
	if !sawContent {
		// Every sampled row was sentinel: the page content did not render. Do not
		// return the raw magenta viewport as evidence (the old behavior silently
		// returned it and produced a 6400px placeholder).
		return nil, errors.New("screenshot contains only the sentinel background; page content did not render")
	}
	if lastContentY >= h-1 {
		return rawPNG, nil
	}

	type subImager interface {
		SubImage(r image.Rectangle) image.Image
	}
	si, ok := img.(subImager)
	if !ok {
		return rawPNG, nil
	}
	croppedImg := si.SubImage(image.Rect(b.Min.X, b.Min.Y, b.Max.X, b.Min.Y+lastContentY+1))
	var out bytes.Buffer
	if err := png.Encode(&out, croppedImg); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func findChromiumBinary() (string, error) {
	candidates := []string{
		os.Getenv("OBSIDRA_CHROME_BIN"),
		"/opt/google/chrome/chrome",
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/usr/bin/google-chrome",
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
	}
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p, nil
		}
	}
	return "", errors.New("headless Chromium binary not found (expected /opt/google/chrome/chrome)")
}

// --- CodeMirror-faithful HTTP rendering + Caido decorations -----------------

type textSpan struct {
	from int
	to   int
	kind string // "redact" | "highlight"
	hl   HighlightRule
	red  RedactionRule
}

var (
	reXMLTag      = regexp.MustCompile(`(</?)([A-Za-z_][A-Za-z0-9_.:-]*)([^>]*?)(/?>)`)
	reSensitiveKV = regexp.MustCompile(sensitiveHeaderValueRegex)
	// GD-16: quick-redact also covers secret VALUES in bodies — JSON string
	// fields and form-encoded pairs named password/token/secret/etc. Only
	// the value span is redacted; keys stay visible for triage.
	reJSONSecretKV = regexp.MustCompile(`(?i)"(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization|otp|verification[_-]?code|session[_-]?id|cookie)"\s*:\s*"([^"]*)"`)
	reFormSecretKV = regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|token|secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|client[_-]?secret|otp|code)=([^&\s"'<]+)`)
)

func renderCaidoEditorHTML(
	rawHead string,
	rawBody string,
	truncated bool,
	totalBytes int64,
	isReq bool,
	quickRedact bool,
	quickRedactMode string,
	prettyJSON bool,
	highlights []HighlightRule,
	redactions []RedactionRule,
) (string, int) {
	headNorm := strings.ReplaceAll(strings.TrimRight(rawHead, "\r\n"), "\r\n", "\n")
	bodyNorm := strings.ReplaceAll(rawBody, "\r\n", "\n")

	if prettyJSON {
		tb := strings.TrimSpace(bodyNorm)
		if (strings.HasPrefix(tb, "{") && strings.HasSuffix(tb, "}")) ||
			(strings.HasPrefix(tb, "[") && strings.HasSuffix(tb, "]")) {
			var pretty bytes.Buffer
			if json.Indent(&pretty, []byte(tb), "", "  ") == nil {
				bodyNorm = pretty.String()
			}
		}
	}

	var rawLines []string
	var lineIsBody []bool

	if headNorm != "" {
		for _, l := range strings.Split(headNorm, "\n") {
			rawLines = append(rawLines, l)
			lineIsBody = append(lineIsBody, false)
		}
	}
	if bodyNorm != "" {
		if len(rawLines) > 0 {
			rawLines = append(rawLines, "")
			lineIsBody = append(lineIsBody, false)
		}
		clipped := truncated
		if len(bodyNorm) > maxScreenshotSideChars {
			bodyNorm = bodyNorm[:maxScreenshotSideChars]
			clipped = true
		}
		bLines := strings.Split(bodyNorm, "\n")
		if len(rawLines)+len(bLines) > maxScreenshotSideLines {
			keep := maxScreenshotSideLines - len(rawLines)
			if keep < 1 {
				keep = 1
			}
			bLines = bLines[:keep]
			clipped = true
		}
		for _, l := range bLines {
			rawLines = append(rawLines, l)
			lineIsBody = append(lineIsBody, true)
		}
		if clipped {
			note := "... [truncated]"
			if totalBytes > 0 {
				note = fmt.Sprintf("... [truncated; %s bytes total]", formatCommaInt(totalBytes))
			}
			rawLines = append(rawLines, note)
			lineIsBody = append(lineIsBody, true)
		}
	}
	if len(rawLines) == 0 {
		rawLines = []string{""}
		lineIsBody = []bool{false}
	}

	isJSONBody := false
	tb := strings.TrimSpace(bodyNorm)
	if (strings.HasPrefix(tb, "{") && strings.HasSuffix(tb, "}")) ||
		(strings.HasPrefix(tb, "[") && strings.HasSuffix(tb, "]")) {
		isJSONBody = json.Valid([]byte(tb))
	}
	isXMLBody := strings.HasPrefix(tb, "<")

	var b strings.Builder
	b.WriteString(`<div class="cm-lines">`)
	for idx, line := range rawLines {
		lineNo := idx + 1
		rendered := renderSingleCaidoLine(
			line,
			idx == 0 && !lineIsBody[idx],
			lineIsBody[idx],
			isReq,
			isJSONBody,
			isXMLBody,
			quickRedact,
			quickRedactMode,
			highlights,
			redactions,
		)
		if rendered == "" {
			rendered = "&nbsp;"
		}
		b.WriteString(fmt.Sprintf(`<div class="cm-row"><div class="cm-gutter">%d</div><div class="cm-line">%s</div></div>`, lineNo, rendered))
	}
	b.WriteString(`</div>`)
	return b.String(), len(rawLines)
}

func renderSingleCaidoLine(
	line string,
	isFirstLine bool,
	isBody bool,
	isReq bool,
	isJSONBody bool,
	isXMLBody bool,
	quickRedact bool,
	quickRedactMode string,
	highlights []HighlightRule,
	redactions []RedactionRule,
) string {
	if line == "" {
		return ""
	}
	spans := collectLineDecorations(line, isBody, quickRedact, quickRedactMode, highlights, redactions)
	if len(spans) == 0 {
		return syntaxHighlightLine(line, isFirstLine, isBody, isReq, isJSONBody, isXMLBody)
	}
	// Render line with non-overlapping redaction/highlight spans while preserving
	// syntax coloring on undecorated segments.
	var out strings.Builder
	cursor := 0
	for _, sp := range spans {
		if sp.from < cursor {
			continue
		}
		if sp.from > cursor {
			out.WriteString(syntaxHighlightSlice(line, cursor, sp.from, isFirstLine, isBody, isReq, isJSONBody, isXMLBody))
		}
		segText := line[sp.from:sp.to]
		if sp.kind == "redact" {
			out.WriteString(renderRedactedSpan(segText, sp.red))
		} else {
			inner := syntaxHighlightSlice(line, sp.from, sp.to, isFirstLine, isBody, isReq, isJSONBody, isXMLBody)
			out.WriteString(renderHighlightSpan(inner, sp.hl))
		}
		cursor = sp.to
	}
	if cursor < len(line) {
		out.WriteString(syntaxHighlightSlice(line, cursor, len(line), isFirstLine, isBody, isReq, isJSONBody, isXMLBody))
	}
	return out.String()
}

func collectLineDecorations(
	line string,
	isBody bool,
	quickRedact bool,
	quickRedactMode string,
	highlights []HighlightRule,
	redactions []RedactionRule,
) []textSpan {
	var redSpans []textSpan

	// Quick-redact sensitive HTTP header values (using Caido's Blur/Opaque/Replace style).
	if quickRedact && !isBody {
		if loc := reSensitiveKV.FindStringSubmatchIndex(line); len(loc) == 4 && loc[2] >= 0 && loc[3] > loc[2] {
			valStart, valEnd := loc[2], loc[3]
			// Preserve auth scheme word (e.g. "Bearer ") so triage sees Bearer auth was used while blurring the token.
			valStr := line[valStart:valEnd]
			if sp := strings.IndexByte(valStr, ' '); sp > 0 {
				scheme := strings.ToLower(valStr[:sp])
				if scheme == "bearer" || scheme == "basic" || scheme == "token" || scheme == "apikey" {
					valStart += sp + 1
				}
			}
			if valEnd > valStart {
				redSpans = append(redSpans, textSpan{
					from: valStart,
					to:   valEnd,
					kind: "redact",
					red: RedactionRule{
						Mode:        quickRedactMode,
						Color:       "#000000",
						Replacement: "[REDACTED]",
					},
				})
			}
		}
	}

	// Quick-redact secret values in bodies (JSON KV + form pairs), GD-16.
	if quickRedact && isBody {
		for _, re := range []*regexp.Regexp{reJSONSecretKV, reFormSecretKV} {
			for _, loc := range re.FindAllStringSubmatchIndex(line, -1) {
				if len(loc) == 4 && loc[2] >= 0 && loc[3] > loc[2] {
					redSpans = append(redSpans, textSpan{
						from: loc[2], to: loc[3], kind: "redact",
						red: RedactionRule{Mode: quickRedactMode, Color: "#000000", Replacement: "[REDACTED]"},
					})
				}
			}
		}
	}

	// Custom redaction rules (priority over highlights, matching Caido decorations.ts).
	for _, r := range redactions {
		re := compileRuleRegex(r.Pattern, r.MatchMode)
		if re == nil {
			continue
		}
		for _, m := range re.FindAllStringIndex(line, -1) {
			if m[1] > m[0] {
				redSpans = append(redSpans, textSpan{from: m[0], to: m[1], kind: "redact", red: r})
			}
		}
	}

	var all []textSpan
	all = append(all, redSpans...)

	for _, h := range highlights {
		re := compileRuleRegex(h.Pattern, h.MatchMode)
		if re == nil {
			continue
		}
		for _, m := range re.FindAllStringIndex(line, -1) {
			if m[1] <= m[0] {
				continue
			}
			overlapsRedact := false
			for _, rs := range redSpans {
				if m[0] < rs.to && rs.from < m[1] {
					overlapsRedact = true
					break
				}
			}
			if !overlapsRedact {
				all = append(all, textSpan{from: m[0], to: m[1], kind: "highlight", hl: h})
			}
		}
	}

	// Sort by start offset, preferring redactions on tie.
	for i := 0; i < len(all); i++ {
		for j := i + 1; j < len(all); j++ {
			if all[j].from < all[i].from || (all[j].from == all[i].from && all[j].kind == "redact" && all[i].kind != "redact") {
				all[i], all[j] = all[j], all[i]
			}
		}
	}
	return all
}

func compileRuleRegex(pattern, matchMode string) *regexp.Regexp {
	if pattern == "" {
		return nil
	}
	expr := pattern
	if matchMode != "regex" {
		expr = "(?i)" + regexp.QuoteMeta(pattern)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil
	}
	return re
}

func renderRedactedSpan(text string, rule RedactionRule) string {
	switch rule.Mode {
	case "opaque":
		c := rule.Color
		if !reHexColor.MatchString(c) {
			c = "#000000"
		}
		return fmt.Sprintf(`<span class="sm-red-opaque" style="background-color:%s;color:%s;">%s</span>`, c, c, html.EscapeString(text))
	case "replace":
		rep := rule.Replacement
		if rep == "" {
			rep = "[REDACTED]"
		}
		return `<span class="sm-red-replace">` + html.EscapeString(rep) + `</span>`
	default: // "blur"
		// GD-16: blur must not embed the plaintext under CSS — the HTML is a
		// shareable artifact. Emit same-rune-count blocks instead of the
		// secret text (the visual is a solid bar, close to Caido's blur).
		blocks := strings.Repeat("█", len([]rune(text)))
		return `<span class="sm-red-blur">` + html.EscapeString(blocks) + `</span>`
	}
}

func renderHighlightSpan(innerHTML string, rule HighlightRule) string {
	c := rule.Color
	if !reHexColor.MatchString(c) {
		c = "#eab308"
	}
	if rule.Mode == "rectangle" {
		return fmt.Sprintf(`<span class="sm-hl-rect" style="outline:2px solid %s;outline-offset:1px;">%s</span>`, c, innerHTML)
	}
	return fmt.Sprintf(`<span class="sm-hl" style="background-color:%s40;border-bottom:2px solid %s;">%s</span>`, c, c, innerHTML)
}

// syntaxHighlightSlice highlights line[start:end] while respecting whole-line
// HTTP first-line / header-name context so header keys stay gold even when their
// value is redacted/highlighted.
func syntaxHighlightSlice(line string, start, end int, isFirstLine, isBody, isReq, isJSONBody, isXMLBody bool) string {
	seg := line[start:end]
	if seg == "" {
		return ""
	}
	if !isBody && !isFirstLine {
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			keyEnd := colon + 1 // include ':' in warm gold just like Caido
			if end <= keyEnd {
				return `<span class="tok-hkey">` + html.EscapeString(seg) + `</span>`
			}
			if start < keyEnd && end > keyEnd {
				return `<span class="tok-hkey">` + html.EscapeString(line[start:keyEnd]) + `</span>` + html.EscapeString(line[keyEnd:end])
			}
			return html.EscapeString(seg)
		}
	}
	if isFirstLine && start == 0 && end == len(line) {
		return syntaxHighlightFirstLine(line, isReq)
	}
	if isBody && isXMLBody {
		return syntaxHighlightXML(seg)
	}
	if isBody && isJSONBody {
		return syntaxHighlightJSONInline(seg)
	}
	return html.EscapeString(seg)
}

func syntaxHighlightLine(line string, isFirstLine, isBody, isReq, isJSONBody, isXMLBody bool) string {
	if isFirstLine {
		return syntaxHighlightFirstLine(line, isReq)
	}
	if !isBody {
		if colon := strings.IndexByte(line, ':'); colon > 0 {
			return `<span class="tok-hkey">` + html.EscapeString(line[:colon+1]) + `</span>` + html.EscapeString(line[colon+1:])
		}
		return html.EscapeString(line)
	}
	if isXMLBody {
		return syntaxHighlightXML(line)
	}
	if isJSONBody {
		return syntaxHighlightJSONInline(line)
	}
	return html.EscapeString(line)
}

func syntaxHighlightFirstLine(line string, isReq bool) string {
	if isReq {
		// e.g. POST /v1/rwsca/challenge HTTP/1.1 -> lavender method, white path, teal HTTP/1.1
		sp1 := strings.IndexByte(line, ' ')
		if sp1 <= 0 {
			return `<span class="tok-method">` + html.EscapeString(line) + `</span>`
		}
		method := line[:sp1]
		rest := line[sp1+1:]
		sp2 := strings.LastIndexByte(rest, ' ')
		if sp2 > 0 && strings.HasPrefix(strings.ToUpper(rest[sp2+1:]), "HTTP/") {
			path := rest[:sp2]
			proto := rest[sp2+1:]
			return `<span class="tok-method">` + html.EscapeString(method) + `</span> ` +
				html.EscapeString(path) + ` <span class="tok-proto">` + html.EscapeString(proto) + `</span>`
		}
		return `<span class="tok-method">` + html.EscapeString(method) + `</span> ` + html.EscapeString(rest)
	}
	// Response status line: HTTP/1.1 200 OK (or HTTP 302) -> teal proto, white status code, lavender reason
	parts := strings.SplitN(line, " ", 3)
	if len(parts) >= 2 && (strings.HasPrefix(strings.ToUpper(parts[0]), "HTTP/") || strings.EqualFold(parts[0], "HTTP")) {
		out := `<span class="tok-proto">` + html.EscapeString(parts[0]) + `</span> ` + html.EscapeString(parts[1])
		if len(parts) == 3 {
			out += ` <span class="tok-method">` + html.EscapeString(parts[2]) + `</span>`
		}
		return out
	}
	return html.EscapeString(line)
}

func syntaxHighlightXML(s string) string {
	var out strings.Builder
	last := 0
	for _, m := range reXMLTag.FindAllStringSubmatchIndex(s, -1) {
		if m[0] > last {
			out.WriteString(html.EscapeString(s[last:m[0]]))
		}
		openBr := html.EscapeString(s[m[2]:m[3]])
		tagName := html.EscapeString(s[m[4]:m[5]])
		attrs := html.EscapeString(s[m[6]:m[7]])
		closeBr := html.EscapeString(s[m[8]:m[9]])
		out.WriteString(`<span class="tok-punct">` + openBr + `</span><span class="tok-tag">` + tagName + `</span>` + attrs + `<span class="tok-punct">` + closeBr + `</span>`)
		last = m[1]
	}
	if last < len(s) {
		out.WriteString(html.EscapeString(s[last:]))
	}
	return out.String()
}

var reJSONKeyColon = regexp.MustCompile(`("(?:\\.|[^"\\])*")(\s*:)`)

// syntaxHighlightJSONInline highlights JSON keys in Caido's warm gold even on
// compact single-line JSON payloads (e.g. {"rwsca_auth_challenge":"eyJ..."}).
func syntaxHighlightJSONInline(s string) string {
	var out strings.Builder
	last := 0
	for _, m := range reJSONKeyColon.FindAllStringSubmatchIndex(s, -1) {
		if m[0] > last {
			out.WriteString(html.EscapeString(s[last:m[0]]))
		}
		keyTok := html.EscapeString(s[m[2]:m[3]])
		colonTok := html.EscapeString(s[m[4]:m[5]])
		out.WriteString(`<span class="tok-hkey">` + keyTok + `</span>` + colonTok)
		last = m[1]
	}
	if last < len(s) {
		out.WriteString(html.EscapeString(s[last:]))
	}
	return out.String()
}

func filterHighlightsFor(rules []HighlightRule, target string) []HighlightRule {
	var out []HighlightRule
	for _, r := range rules {
		if r.Target == "both" || r.Target == target {
			out = append(out, r)
		}
	}
	return out
}

func filterRedactionsFor(rules []RedactionRule, target string) []RedactionRule {
	var out []RedactionRule
	for _, r := range rules {
		if r.Target == "both" || r.Target == target {
			out = append(out, r)
		}
	}
	return out
}

// sensitiveQueryKeys are pill query parameters whose values are never shown
// in an exported screenshot (GD-16).
var sensitiveQueryKeys = map[string]bool{
	"token": true, "password": true, "passwd": true, "pwd": true, "secret": true,
	"key": true, "apikey": true, "api_key": true, "auth": true, "authorization": true,
	"access_token": true, "refresh_token": true, "session": true, "sessionid": true,
	"otp": true, "code": true, "sig": true, "signature": true, "credential": true,
}

// redactURLForDisplay strips userinfo and sensitive query values (and the
// fragment) from a URL shown in the export pill.
func redactURLForDisplay(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	u.User = nil
	u.Fragment = ""
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for key := range q {
			if sensitiveQueryKeys[strings.ToLower(key)] {
				q[key] = []string{"[REDACTED]"}
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	return u.String()
}

func formatCaidoDisplayURL(raw string) string {
	s := strings.TrimSpace(raw)
	if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
		if u.Port() == "" {
			if u.Scheme == "https" {
				u.Host += ":443"
			} else if u.Scheme == "http" {
				u.Host += ":80"
			}
		}
		return u.String()
	}
	return s
}

func formatCommaInt(n int64) string {
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		return s
	}
	var out []byte
	rem := len(s) % 3
	if rem > 0 {
		out = append(out, s[:rem]...)
		if len(s) > rem {
			out = append(out, ',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			out = append(out, ',')
		}
		out = append(out, s[i:i+3]...)
	}
	return string(out)
}

// caidoScreenshotCSS matches Caido's exact sampled RGB palette:
// #30333b URL bar, #474c56 URL/SNI pills, #2f323a header+editor+gutter surface,
// #5f6161 outer/URL borders, #23262e inner header groove, and Caido HTTP tokens.
const caidoScreenshotCSS = `
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: #ff00ff; /* sentinel cropped after capture */
  color: #ebedf2;
  font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  -webkit-font-smoothing: antialiased;
}
.caido-root {
  display: flex;
  flex-direction: column;
  background: #2f323a;
  border: 1px solid #5f6161;
  overflow: hidden;
}
.url-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 14px;
  padding: 8px 14px;
  background: #30333b;
  border-bottom: 1px solid #5d6261;
}
.url-group, .sni-group {
  display: flex;
  min-width: 0;
  align-items: center;
  gap: 8px;
}
.url-group { flex: 0 1 auto; max-width: 100%; }
.sni-group { flex: 0 1 auto; }
.url-label {
  flex-shrink: 0;
  font-size: 11px;
  font-weight: 500;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: #9ca1ad;
}
.url-code, .sni-code {
  display: inline-block;
  padding: 4px 10px;
  border-radius: 4px;
  background: #474c56;
  font-family: "Liberation Mono", "DejaVu Sans Mono", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12.5px;
  font-weight: 500;
  line-height: 1.4;
  overflow-wrap: anywhere;
}
.url-code { color: #f1f3f7; }
.sni-code { color: #f5b041; }
.panes.horizontal {
  display: grid;
  grid-template-columns: 1fr 1fr;
}
.panes.vertical {
  display: flex;
  flex-direction: column;
}
.pane {
  display: flex;
  flex-direction: column;
  min-width: 0;
  background: #2f323a;
}
.panes.horizontal .pane-req .cm-editor {
  border-right: 1px solid #23262e;
}
.panes.vertical .pane-req {
  border-bottom: 2px solid #23262e;
}
.pane-title {
  padding: 12px 14px 10px;
  font-size: 13px;
  font-weight: 500;
  color: #e6e8ee;
  background: #2f323a;
  border-bottom: 2px solid #23262e;
}
.cm-editor {
  flex: 1;
  padding: 10px 0 18px;
  background: #2f323a;
  font-family: "Liberation Mono", "DejaVu Sans Mono", "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 12.5px;
  line-height: 1.54;
}
.cm-lines {
  display: flex;
  flex-direction: column;
}
.cm-row {
  display: flex;
  align-items: flex-start;
  min-height: 19px;
}
.cm-gutter {
  flex: 0 0 36px;
  padding: 0 10px 0 6px;
  text-align: right;
  color: #828794;
  user-select: none;
  font-size: 12px;
  line-height: 19px;
}
.cm-line {
  flex: 1;
  min-width: 0;
  padding: 0 14px 0 6px;
  color: #e0e3ea;
  white-space: pre-wrap;
  word-break: break-all;
}
/* Exact Caido CodeMirror HTTP syntax palette */
.tok-method { color: #cc86ec; white-space: nowrap; word-break: keep-all; }
.tok-proto  { color: #56c289; white-space: nowrap; word-break: keep-all; }
.tok-hkey   { color: #e5b546; }
.tok-tag    { color: #67a8f9; }
.tok-punct  { color: #9ca3af; }
.tok-str    { color: #e0e3ea; }
.tok-num    { color: #e5b546; }
/* Exact Caido decorations.ts styles */
.sm-red-blur {
  display: inline-block;
  filter: blur(4px);
  user-select: none;
  clip-path: inset(0);
}
.sm-red-opaque {
  border-radius: 2px;
  user-select: none;
}
.sm-red-replace {
  background-color: #000000;
  color: #ffffff;
  padding: 0 4px;
  font-family: monospace;
  line-height: inherit;
}
.sm-hl {
  border-radius: 1px;
}
.sm-hl-rect {
  border-radius: 1px;
}
.footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 12px;
  background: #30333b;
  border-top: 1px solid #23262e;
  font-size: 11.5px;
  color: #9ca1ad;
  font-family: "Liberation Mono", "DejaVu Sans Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
`
