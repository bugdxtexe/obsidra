package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/runctx"
)

const uploadProbeToolName = "upload_probe"

const uploadProbeDescription = "Bounded file-upload probe over the task-scoped HTTP workbench. Builds a multipart/form-data POST for one upload endpoint " +
	"(url, field, optional session jar, extra_fields) and sends a small set of filename/content-type variants of a harmless marker file: " +
	"probe.txt (text/plain) baseline, probe.svg (image/svg+xml with a script marker), probe.html (text/html), and probe.txt declared as text/html " +
	"(content-type confusion). Reports status, body size and whether the response echoes the filename or a URL. " +
	"POSTs are mutations: requires allow_mutations=true (max 6 requests). Accepted uploads are a lead only — find where the file is served " +
	"and whether it renders/executes before report_finding."

type uploadVariant struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Content     string `json:"content,omitempty"`
}

type uploadProbeArgs struct {
	URL            string            `json:"url"`
	Field          string            `json:"field"`
	Session        string            `json:"session"`
	ExtraFields    map[string]string `json:"extra_fields"`
	Variants       []uploadVariant   `json:"variants"`
	AllowMutations bool              `json:"allow_mutations"`
}

const uploadProbeMarker = "obsidra-upload-probe"

// defaultUploadVariants are the filename/content-type pairs a filter that only
// checks one of extension or declared type would let through.
func defaultUploadVariants() []uploadVariant {
	return []uploadVariant{
		{Filename: "probe.txt", ContentType: "text/plain", Content: uploadProbeMarker + "\n"},
		{Filename: "probe.svg", ContentType: "image/svg+xml", Content: `<svg xmlns="http://www.w3.org/2000/svg"><script>alert("` + uploadProbeMarker + `")</script></svg>`},
		{Filename: "probe.html", ContentType: "text/html", Content: `<html><body><script>alert("` + uploadProbeMarker + `")</script></body></html>`},
		{Filename: "probe.txt", ContentType: "text/html", Content: `<html><body><script>alert("` + uploadProbeMarker + `")</script></body></html>`},
	}
}

// buildUploadMultipart renders one multipart/form-data body: extra form fields
// first, then the file part with the declared filename and content type.
func buildUploadMultipart(field, filename, contentType, content string, extra map[string]string) (body []byte, contentTypeHeader string, err error) {
	if strings.TrimSpace(field) == "" {
		return nil, "", fmt.Errorf("field is required")
	}
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for k, v := range extra {
		if strings.TrimSpace(k) == "" {
			continue
		}
		if werr := w.WriteField(k, v); werr != nil {
			return nil, "", werr
		}
	}
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, field, filename))
	if strings.TrimSpace(contentType) != "" {
		h.Set("Content-Type", contentType)
	}
	part, perr := w.CreatePart(h)
	if perr != nil {
		return nil, "", perr
	}
	if _, werr := part.Write([]byte(content)); werr != nil {
		return nil, "", werr
	}
	if cerr := w.Close(); cerr != nil {
		return nil, "", cerr
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}

type uploadProbeResult struct {
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Status      int    `json:"status"`
	ReqID       string `json:"req_id,omitempty"`
	BodyBytes   int    `json:"body_bytes,omitempty"`
	EchoesName  bool   `json:"echoes_filename,omitempty"`
	Verdict     string `json:"verdict"`
	Error       string `json:"error,omitempty"`
}

// uploadVerdict classifies one variant from the response status: accepted for
// 2xx, rejected otherwise (4xx/5xx are the usual filter refusals).
func uploadVerdict(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "accepted"
	case status >= 300 && status < 400:
		return "redirect"
	case status > 0:
		return "rejected"
	default:
		return "error"
	}
}

// uploadProbeVerdict is the overall verdict: any accepted variant is a lead to
// chase (where is the file served, does it render/execute?).
func uploadProbeVerdict(results []uploadProbeResult) string {
	accepted := 0
	for _, r := range results {
		if r.Verdict == "accepted" {
			accepted++
		}
	}
	if accepted == 0 {
		return "upload_rejected"
	}
	if accepted == len(results) {
		return "upload_accepted_all_variants"
	}
	return "upload_accepted_some_variants"
}

func (s *Server) toolUploadProbe() actool.CoreTool {
	return wrTool(uploadProbeToolName, uploadProbeDescription,
		objSchema(map[string]any{
			"url":             strParam("upload endpoint URL (http/https)"),
			"field":           strParam("multipart form field name for the file (e.g. file, upload, avatar)"),
			"session":         strParam("optional named http_session role jar (e.g. account_a)"),
			"extra_fields":    map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "optional extra multipart form fields sent before the file part"},
			"variants":        map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "optional custom variants [{filename, content_type, content}] (max 6); default: probe.txt, probe.svg, probe.html, probe.txt-as-text/html"},
			"allow_mutations": map[string]any{"type": "boolean", "description": "required: uploads are POST mutations (max 6 requests)"},
		}, "url", "field"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a uploadProbeArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("upload_probe: invalid input"), nil
			}
			taskID := runctx.From(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("upload_probe: requires a task context"), nil
			}
			rawURL := strings.TrimSpace(a.URL)
			u, err := url.Parse(rawURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return actool.Errorf("upload_probe: url must be a valid http(s) URL"), nil
			}
			if strings.TrimSpace(a.Field) == "" {
				return actool.Errorf("upload_probe: field is required (the multipart form field name for the file)"), nil
			}
			if s == nil || s.m == nil {
				return actool.Errorf("upload_probe: task storage is unavailable"), nil
			}
			if !a.AllowMutations {
				return actool.Errorf("upload_probe: uploads are POST mutations and require allow_mutations=true"), nil
			}
			variants := a.Variants
			if len(variants) == 0 {
				variants = defaultUploadVariants()
			}
			if len(variants) > 6 {
				variants = variants[:6]
			}
			type probeReq struct {
				Method          string            `json:"method"`
				URL             string            `json:"url"`
				Headers         map[string]string `json:"headers"`
				Body            string            `json:"body"`
				JSONBody        json.RawMessage   `json:"json_body"`
				Session         string            `json:"session"`
				FollowRedirects bool              `json:"follow_redirects"`
				TimeoutSec      int               `json:"timeout_sec"`
				MaxBodyBytes    int               `json:"max_body_bytes"`
			}
			results := make([]uploadProbeResult, 0, len(variants))
			for _, v := range variants {
				fn := v.Filename
				if strings.TrimSpace(fn) == "" {
					fn = "probe.txt"
				}
				ct := v.ContentType
				if strings.TrimSpace(ct) == "" {
					ct = "text/plain"
				}
				content := v.Content
				if content == "" {
					content = uploadProbeMarker + "\n"
				}
				body, ctype, berr := buildUploadMultipart(a.Field, fn, ct, content, a.ExtraFields)
				if berr != nil {
					return actool.Errorf("upload_probe: could not build the multipart body"), nil
				}
				resp, rerr := s.executeWorkbenchHTTP(ctx, taskID, probeReq{Method: "POST", URL: rawURL, Headers: map[string]string{"Content-Type": ctype}, Body: string(body), Session: strings.TrimSpace(a.Session), FollowRedirects: false, TimeoutSec: 30, MaxBodyBytes: 64 << 10})
				r := uploadProbeResult{Filename: fn, ContentType: ct}
				if rerr != nil {
					r.Verdict = "error"
					r.Error = "request failed"
					results = append(results, r)
					continue
				}
				if st, ok := resp["status"].(int); ok {
					r.Status = st
				}
				r.ReqID, _ = resp["req_id"].(string)
				if bb, ok := resp["body_bytes"].(int); ok {
					r.BodyBytes = bb
				}
				raw := rawWorkbenchBody(resp)
				r.EchoesName = strings.Contains(strings.ToLower(raw), strings.ToLower(fn))
				r.Verdict = uploadVerdict(r.Status)
				results = append(results, r)
			}
			out := map[string]any{
				"action": "probe", "url": rawURL, "field": a.Field,
				"results": results, "verdict": uploadProbeVerdict(results),
				"note": "Lead, not a finding: accepted means the upload endpoint answered 2xx for that filename/content-type variant. Find where the uploaded file is served and whether it renders or executes (SVG/HTML XSS, stored content-type confusion) and bind the traffic before report_finding.",
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}
