package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/evidence"
	"obsidra/mcpserver"
)

const (
	renderEvidenceScreenshotToolName = "render_evidence_screenshot"
	maxScreenshotReadBodyBytes       = 32 << 10
)

func parseScreenshotOptions(r *http.Request) evidence.ScreenshotOptions {
	// Support POST JSON body for rich Caido rule arrays (highlight_rules, redaction_rules, headers_to_hide).
	if r.Method == http.MethodPost && r.Body != nil {
		var body mcpserver.EvidenceScreenshotRequest
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 256<<10))
		if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &body) == nil {
			// Preserve presence for the tri-state Redact field: omitted keeps
			// the secure default, explicit false without a style encodes as
			// mode off, matching the MCP tool's presence handling.
			var rawArgs map[string]json.RawMessage
			if json.Unmarshal(raw, &rawArgs) == nil {
				if _, present := rawArgs["redact"]; !present {
					body.Redact = true
				} else if !body.Redact && strings.TrimSpace(body.RedactMode) == "" {
					body.RedactMode = "off"
				}
			} else {
				body.Redact = true
			}
			return screenshotOptionsFromRequest(body)
		}
	}
	q := r.URL.Query()
	width, _ := strconv.Atoi(strings.TrimSpace(q.Get("width")))
	var redact any
	if q.Has("redact") {
		redact = strings.EqualFold(strings.TrimSpace(q.Get("redact")), "true") || strings.TrimSpace(q.Get("redact")) == "1"
	}
	showTS := strings.EqualFold(strings.TrimSpace(q.Get("show_timestamp")), "true") || strings.TrimSpace(q.Get("show_timestamp")) == "1"
	showInfo := true
	if raw := strings.TrimSpace(q.Get("show_response_info")); raw != "" {
		showInfo = strings.EqualFold(raw, "true") || raw == "1"
	}
	useDefHide := true
	if raw := strings.TrimSpace(q.Get("use_default_hidden")); raw != "" {
		useDefHide = strings.EqualFold(raw, "true") || raw == "1"
	}
	prettyJSON := strings.EqualFold(strings.TrimSpace(q.Get("pretty_json")), "true") || strings.TrimSpace(q.Get("pretty_json")) == "1"
	redactMode := q.Get("redact_mode")
	if q.Has("redact") && redact == false && strings.TrimSpace(redactMode) == "" {
		// Explicit ?redact=false with no style: encode the opt-out as "off"
		// so Normalize's omitted-mode secure default cannot override it.
		redactMode = "off"
	}

	var highlights []string
	for _, raw := range q["highlight"] {
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				highlights = append(highlights, s)
			}
		}
	}
	var hideHeaders []string
	for _, raw := range q["hide_header"] {
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				hideHeaders = append(hideHeaders, s)
			}
		}
	}
	return evidence.NormalizeScreenshotOptions(evidence.ScreenshotOptions{
		Layout:           q.Get("layout"),
		WidthMode:        q.Get("width_mode"),
		Width:            width,
		HideHeaders:      hideHeaders,
		UseDefaultHidden: useDefHide,
		Redact:           redact,
		RedactMode:       redactMode,
		Highlights:       highlights,
		ShowTimestamp:    showTS,
		ShowResponseInfo: showInfo,
		PrettyJSON:       prettyJSON,
	})
}

func screenshotOptionsFromRequest(req mcpserver.EvidenceScreenshotRequest) evidence.ScreenshotOptions {
	useDefHide := true
	if req.UseDefaultHidden != nil {
		useDefHide = *req.UseDefaultHidden
	}
	showInfo := true
	if req.ShowResponseInfo != nil {
		showInfo = *req.ShowResponseInfo
	}
	var hlRules []evidence.HighlightRule
	for _, m := range req.HighlightRules {
		b, err := json.Marshal(m)
		if err != nil {
			continue
		}
		var r evidence.HighlightRule
		if json.Unmarshal(b, &r) == nil && strings.TrimSpace(r.Pattern) != "" {
			hlRules = append(hlRules, r)
		}
	}
	var redRules []evidence.RedactionRule
	for _, m := range req.RedactionRules {
		b, err := json.Marshal(m)
		if err != nil {
			continue
		}
		var r evidence.RedactionRule
		if json.Unmarshal(b, &r) == nil && strings.TrimSpace(r.Pattern) != "" {
			redRules = append(redRules, r)
		}
	}
	return evidence.NormalizeScreenshotOptions(evidence.ScreenshotOptions{
		Layout:           req.Layout,
		WidthMode:        req.WidthMode,
		Width:            req.Width,
		HideHeaders:      req.HeadersToHide,
		UseDefaultHidden: useDefHide,
		Redact:           req.Redact,
		RedactMode:       req.RedactMode,
		Highlights:       req.Highlights,
		HighlightRules:   hlRules,
		RedactionRules:   redRules,
		ShowTimestamp:    req.ShowTimestamp,
		ShowResponseInfo: showInfo,
		PrettyJSON:       req.PrettyJSON,
	})
}

// maxDecodedEvidenceBodyBytes caps decompression of evidence bodies for
// text display (screenshot/preview). Evidence blobs store wire bytes
// including Content-Encoding; a compression bomb must not expand without
// limit. Mirrors report/raw.go's replay cap.
const maxDecodedEvidenceBodyBytes = 1 << 20

// contentEncodingOf extracts the Content-Encoding header value (lower-cased)
// from a stored head, or "" when absent.
func contentEncodingOf(head string) string {
	for _, line := range strings.Split(head, "\n") {
		name, val, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "Content-Encoding") {
			return strings.ToLower(strings.TrimSpace(val))
		}
	}
	return ""
}

// safeScreenshotBodyText renders a body for screenshot evidence: wire
// bytes are decompressed per the head's Content-Encoding first (evidence
// blobs store wire bytes, gzip included), then the usual binary check
// decides between text and the placeholder. Decode failures and
// over-cap decodes fall back to checking the raw bytes, which for
// compressed data correctly yields the placeholder.
func safeScreenshotBodyText(raw []byte, total int64, head string) string {
	body := raw
	if enc := contentEncodingOf(head); enc != "" && enc != "identity" {
		decoded, truncated, err := decodeEvidenceBody(head, raw, maxDecodedEvidenceBodyBytes)
		if err != nil || truncated {
			return fmt.Sprintf("[binary body, %d bytes]", total)
		}
		body = decoded
	}
	if len(body) == 0 {
		return ""
	}
	if bytes.IndexByte(body, 0) >= 0 || !utf8.Valid(body) {
		return fmt.Sprintf("[binary body, %d bytes]", total)
	}
	return string(body)
}

func (s *Server) buildFindingBindingScreenshotInput(ctx context.Context, findingID, bindingID int64) (evidence.ScreenshotInput, int64, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return evidence.ScreenshotInput{}, 0, fmt.Errorf("database unavailable")
	}
	finding, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return evidence.ScreenshotInput{}, 0, err
	}
	if finding == nil {
		return evidence.ScreenshotInput{}, 0, db.ErrFindingNotFound
	}
	if bindingID <= 0 {
		ft, err := s.m.pg.GetFindingTraffic(ctx, findingID)
		if err != nil {
			return evidence.ScreenshotInput{}, 0, err
		}
		if ft == nil || len(ft.Bindings) == 0 {
			return evidence.ScreenshotInput{}, 0, db.ErrEvidenceNotFound
		}
		bindingID = ft.Bindings[0].ID
		for _, b := range ft.Bindings {
			if b.Role == "proof" || b.Role == "verification" {
				bindingID = b.ID
				break
			}
		}
	}

	store := s.evidenceStore()
	var input evidence.ScreenshotInput
	err = store.WithBinding(ctx, findingID, bindingID, func(b db.FindingTrafficBinding) error {
		reqRaw, reqCut := readEvidenceBody(store, b.Snapshot, "request", maxScreenshotReadBodyBytes)
		respRaw, respCut := readEvidenceBody(store, b.Snapshot, "response", maxScreenshotReadBodyBytes)
		input = evidence.ScreenshotInput{
			Method:        b.Snapshot.Method,
			URL:           b.Snapshot.URL,
			Status:        b.Snapshot.Status,
			CapturedAt:    b.Snapshot.CapturedAt,
			ReqHead:       b.Snapshot.ReqHead,
			ReqBody:       safeScreenshotBodyText(reqRaw, b.Snapshot.ReqLen, b.Snapshot.ReqHead),
			RespHead:      b.Snapshot.RespHead,
			RespBody:      safeScreenshotBodyText(respRaw, b.Snapshot.RespLen, b.Snapshot.RespHead),
			ReqTruncated:  reqCut,
			RespTruncated: respCut,
			ReqBytes:      b.Snapshot.ReqLen,
			RespBytes:     b.Snapshot.RespLen,
		}
		return nil
	})
	return input, bindingID, err
}

func splitRawHTTPMessage(raw string) (head, body string) {
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		return raw[:i], raw[i+4:]
	}
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return raw[:i], raw[i+2:]
	}
	return raw, ""
}

func (s *Server) buildTrafficExchangeScreenshotInput(trafficID string) (evidence.ScreenshotInput, error) {
	if s == nil || s.m == nil {
		return evidence.ScreenshotInput{}, fmt.Errorf("server unavailable")
	}
	tr := s.m.Traffic()
	if tr == nil {
		return evidence.ScreenshotInput{}, fmt.Errorf("traffic capture store is unavailable")
	}
	trafficID = strings.TrimSpace(trafficID)
	if trafficID == "" {
		return evidence.ScreenshotInput{}, fmt.Errorf("traffic id is required")
	}
	reqRaw, respRaw, err := tr.Get(trafficID)
	if err != nil {
		return evidence.ScreenshotInput{}, err
	}
	reqHead, reqBody := splitRawHTTPMessage(reqRaw)
	respHead, respBody := splitRawHTTPMessage(respRaw)

	var method, rawURL string
	var status int
	var ts, durationMs int64
	if trDB := tr.DB(); trDB != nil {
		if err := trDB.QueryRow(`SELECT COALESCE(method,''), COALESCE(url,''), COALESCE(status,0), COALESCE(ts,0), COALESCE(duration_ms,0) FROM exchanges WHERE id = ?`, trafficID).
			Scan(&method, &rawURL, &status, &ts, &durationMs); err != nil {
			log.Printf("[evidence-screenshot] exchange %s metadata lookup failed: %v", trafficID, err)
		}
	}
	if method == "" {
		if firstLine, _, _ := strings.Cut(reqHead, "\n"); firstLine != "" {
			if parts := strings.Fields(firstLine); len(parts) >= 2 {
				method = parts[0]
				if rawURL == "" {
					rawURL = parts[1]
				}
			}
		}
	}
	if status == 0 {
		if firstLine, _, _ := strings.Cut(respHead, "\n"); firstLine != "" {
			if parts := strings.Fields(firstLine); len(parts) >= 2 {
				status, _ = strconv.Atoi(parts[1])
			}
		}
	}
	return evidence.ScreenshotInput{
		Method:     method,
		URL:        rawURL,
		Status:     status,
		CapturedAt: ts,
		DurationMs: durationMs,
		ReqHead:    reqHead,
		ReqBody:    reqBody,
		RespHead:   respHead,
		RespBody:   respBody,
		ReqBytes:   int64(len(reqBody)),
		RespBytes:  int64(len(respBody)),
	}, nil
}

// GET/POST /api/exploration/findings/{id}/traffic/{binding_id}/screenshot
func (s *Server) getFindingTrafficScreenshot(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	bid, err := strconv.ParseInt(r.PathValue("binding_id"), 10, 64)
	if err != nil || bid <= 0 {
		writeErr(w, 400, "invalid binding id")
		return
	}
	input, _, err := s.buildFindingBindingScreenshotInput(r.Context(), id, bid)
	if err != nil {
		evidenceError(w, err)
		return
	}
	opts := parseScreenshotOptions(r)
	pngBytes, err := evidence.RenderEvidencePNG(r.Context(), input, opts)
	if err != nil {
		writeErr(w, 500, "screenshot render failed: "+err.Error())
		return
	}
	filename := fmt.Sprintf("finding-%d-evidence-%d.png", id, bid)
	writeScreenshotPNGResponse(w, r, pngBytes, filename)
}

// GET/POST /api/traffic/exchange/screenshot?id=<exchange_id>
func (s *Server) getTrafficExchangeScreenshot(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	input, err := s.buildTrafficExchangeScreenshotInput(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	opts := parseScreenshotOptions(r)
	pngBytes, err := evidence.RenderEvidencePNG(r.Context(), input, opts)
	if err != nil {
		writeErr(w, 500, "screenshot render failed: "+err.Error())
		return
	}
	safeID := sanitizeScreenshotFileToken(id)
	filename := fmt.Sprintf("traffic-%s.png", safeID)
	writeScreenshotPNGResponse(w, r, pngBytes, filename)
}

func writeScreenshotPNGResponse(w http.ResponseWriter, r *http.Request, pngBytes []byte, filename string) {
	disp := "inline"
	if r.URL.Query().Get("download") == "1" || strings.EqualFold(r.URL.Query().Get("download"), "true") {
		disp = "attachment"
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Length", strconv.Itoa(len(pngBytes)))
	w.Header().Set("Content-Disposition", fmt.Sprintf("%s; filename=%q", disp, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pngBytes)
}

func sanitizeScreenshotFileToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "exchange"
	}
	return b.String()
}

func (s *Server) renderAndPersistEvidenceScreenshot(ctx context.Context, req mcpserver.EvidenceScreenshotRequest) ([]byte, map[string]any, error) {
	opts := screenshotOptionsFromRequest(req)
	var (
		input    evidence.ScreenshotInput
		err      error
		fileBase string
		apiURL   string
	)
	if req.FindingID > 0 {
		var resolvedBinding int64
		input, resolvedBinding, err = s.buildFindingBindingScreenshotInput(ctx, req.FindingID, req.BindingID)
		if err != nil {
			return nil, nil, err
		}
		fileBase = fmt.Sprintf("finding-%d-evidence-%d", req.FindingID, resolvedBinding)
		apiURL = fmt.Sprintf("/api/exploration/findings/%d/traffic/%d/screenshot", req.FindingID, resolvedBinding)
	} else {
		tid := strings.TrimSpace(req.TrafficID)
		if tid == "" {
			return nil, nil, fmt.Errorf("either finding_id or traffic_id is required")
		}
		input, err = s.buildTrafficExchangeScreenshotInput(tid)
		if err != nil {
			return nil, nil, err
		}
		fileBase = "traffic-" + sanitizeScreenshotFileToken(tid)
		apiURL = "/api/traffic/exchange/screenshot?id=" + tid
	}

	pngBytes, err := evidence.RenderEvidencePNG(ctx, input, opts)
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(pngBytes)
	shaHex := hex.EncodeToString(sum[:])

	savedPath := ""
	if s.m != nil && s.m.dir != "" {
		dir := filepath.Join(s.m.dir, "evidence", "screenshots")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			dest := filepath.Join(dir, fmt.Sprintf("%s-%s.png", fileBase, shaHex[:12]))
			if err := os.WriteFile(dest, pngBytes, 0o600); err == nil {
				savedPath = dest
			}
		}
	}

	meta := map[string]any{
		"sha256":     shaHex,
		"bytes":      len(pngBytes),
		"layout":     opts.Layout,
		"width_mode": opts.WidthMode,
		"width":      opts.Width,
		"redact":     opts.Redact,
		"api_url":    apiURL,
		"path":       savedPath,
		"method":     input.Method,
		"url":        input.URL,
		"status":     input.Status,
	}
	return pngBytes, meta, nil
}

func (s *Server) toolRenderEvidenceScreenshot() actool.CoreTool {
	return roTool(renderEvidenceScreenshotToolName,
		"Render a pixel-faithful Caido Screenshot Mode 2x retina PNG of a finding's bound HTTP traffic (finding_id + optional binding_id) or a raw captured exchange (traffic_id). Saves the PNG under evidence/screenshots/ and returns its path, SHA-256, and download URL.",
		objSchema(map[string]any{
			"finding_id":      map[string]any{"type": "integer", "description": "Standalone finding ID (defaults to first proof binding)"},
			"binding_id":      map[string]any{"type": "integer", "description": "Optional traffic binding ID on the finding"},
			"traffic_id":      strParam("Raw captured traffic exchange ID (alternative to finding_id)"),
			"layout":          map[string]any{"type": "string", "enum": []string{"side_by_side", "stacked"}, "description": "Side by Side (default) or Stacked"},
			"width_mode":      map[string]any{"type": "string", "enum": []string{"full", "a4", "letter", "pixel"}, "description": "Content width preset (default full=1280px)"},
			"width":           map[string]any{"type": "integer", "minimum": 480, "maximum": 1920, "description": "Viewport width in px when width_mode=pixel"},
			"headers_to_hide": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Header names to hide (prefix with ! to force-show)"},
			"redact":          map[string]any{"type": "boolean", "description": "Blur/redact Authorization, Cookie, Set-Cookie, and API-key header values"},
			"redact_mode":     map[string]any{"type": "string", "enum": []string{"blur", "opaque", "replace", "off"}, "description": "Redaction mode (default blur); off disables redaction"},
			"highlight":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Proof markers to highlight inside headers and bodies"},
			"show_timestamp":  map[string]any{"type": "boolean", "description": "Show capture timestamp in footer"},
			"pretty_json":     map[string]any{"type": "boolean", "description": "Pretty-print JSON body (default false, raw HTTP)"},
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var req mcpserver.EvidenceScreenshotRequest
			if err := json.Unmarshal(input, &req); err != nil {
				return actool.Errorf("invalid render_evidence_screenshot input"), nil
			}
			// Explicit redact:false with no style must survive Normalize's
			// omitted-mode secure default (GD-16): encode it as mode "off".
			var rawArgs map[string]json.RawMessage
			if err := json.Unmarshal(input, &rawArgs); err == nil {
				if _, present := rawArgs["redact"]; present && !req.Redact && strings.TrimSpace(req.RedactMode) == "" {
					req.RedactMode = "off"
				}
			}
			if req.FindingID <= 0 && strings.TrimSpace(req.TrafficID) == "" {
				return actool.Errorf("either finding_id or traffic_id is required"), nil
			}
			_, meta, err := s.renderAndPersistEvidenceScreenshot(ctx, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(meta)
		})
}

func (b *mcpBackend) RenderEvidenceScreenshot(ctx context.Context, req mcpserver.EvidenceScreenshotRequest) ([]byte, map[string]any, error) {
	return b.s.renderAndPersistEvidenceScreenshot(ctx, req)
}
