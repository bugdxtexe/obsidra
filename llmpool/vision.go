package llmpool

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
	"obsidra/llmpolicy"
)

// The vision lane is a boundary, not a general image API: every cap here exists
// to keep one screenshot from turning into a huge, slow, expensive request, or
// from being refused by a provider after we already paid for the upload. The
// numbers are the documented lane limits and are enforced before any call.
const (
	// VisionMaxInputBytes caps the compressed file read off disk.
	VisionMaxInputBytes = 5 << 20
	// VisionMaxPixels caps the decoded image, checked before allocating pixels.
	VisionMaxPixels = 24_000_000
	// VisionMaxEdge is the longest output edge in pixels.
	VisionMaxEdge = 2048
	// VisionMaxEncodedBytes caps the base64 string embedded in the request body.
	VisionMaxEncodedBytes = 512 << 10
	// VisionMaxPromptBytes caps the question; a bigger prompt means the caller
	// is pasting page content instead of asking about the image.
	VisionMaxPromptBytes = 8000

	visionJPEGQuality = 82
	// visionDefaultOutputTokens bounds a one-shot summary. The point of the lane
	// is a cheap text answer, not a second full agent turn.
	visionDefaultOutputTokens = 2048
	// visionMaxSummaryRunes bounds what reaches the main model history even when
	// the provider ignores the output cap.
	visionMaxSummaryRunes = 6000
	// visionClientTimeout bounds one analysis; a vision model that has not
	// answered in 90 seconds is not going to help the current step.
	visionClientTimeout = 90 * time.Second
)

// PreparedImage is the bounded payload the lane sends: always a JPEG, with the
// alpha channel already flattened so a transparent screenshot still shows its
// dark text.
type PreparedImage struct {
	Data   []byte
	MIME   string
	Width  int
	Height int
}

var adbScreencapCRLFHeader = []byte{0x89, 'P', 'N', 'G', '\r', '\r', '\n', 0x1a, '\r', '\n'}

// PrepareImage validates and normalizes raw image bytes at the vision boundary.
// It rejects more than 5 MiB of input, anything that is not PNG or JPEG, and
// more than 24 million pixels; it then downscales the longest edge to 2048 px,
// flattens alpha onto white, re-encodes as JPEG, and shrinks further until the
// base64 payload fits under 512 KiB.
func PrepareImage(raw []byte) (PreparedImage, error) {
	if len(raw) == 0 {
		return PreparedImage{}, errors.New("vision: image is empty")
	}
	if len(raw) > VisionMaxInputBytes {
		return PreparedImage{}, fmt.Errorf("vision: image exceeds 5 MiB (%d bytes)", len(raw))
	}
	// Repair PNGs captured via `adb shell screencap -p` (without `exec-out`), where
	// Android's PTY translates LF (0x0a) -> CRLF (0x0d 0x0a), turning PNG magic
	// 89 50 4e 47 0d 0a 1a 0a into 89 50 4e 47 0d 0d 0a 1a 0d 0a.
	if bytes.HasPrefix(raw, adbScreencapCRLFHeader) {
		raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return PreparedImage{}, fmt.Errorf("vision: image must be PNG or JPEG: %w", err)
	}
	if format != "png" && format != "jpeg" {
		return PreparedImage{}, fmt.Errorf("vision: image must be PNG or JPEG, got %s", format)
	}
	// Checked before Decode allocates the pixel buffer: a decompression bomb
	// declared in the header must never be materialized.
	if cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > VisionMaxPixels {
		return PreparedImage{}, fmt.Errorf("vision: image exceeds %d million pixels", VisionMaxPixels/1_000_000)
	}
	src, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return PreparedImage{}, fmt.Errorf("vision: decode image: %w", err)
	}

	bounds := src.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	if w > VisionMaxEdge || h > VisionMaxEdge {
		if w >= h {
			h = h * VisionMaxEdge / w
			w = VisionMaxEdge
		} else {
			w = w * VisionMaxEdge / h
			h = VisionMaxEdge
		}
	}
	w, h = max(w, 1), max(h, 1)

	for {
		var out bytes.Buffer
		if err := jpeg.Encode(&out, flattenOnWhite(src, w, h), &jpeg.Options{Quality: visionJPEGQuality}); err != nil {
			return PreparedImage{}, fmt.Errorf("vision: encode jpeg: %w", err)
		}
		if base64.StdEncoding.EncodedLen(out.Len()) <= VisionMaxEncodedBytes {
			return PreparedImage{Data: out.Bytes(), MIME: "image/jpeg", Width: w, Height: h}, nil
		}
		if w == 1 && h == 1 {
			return PreparedImage{}, errors.New("vision: could not reduce the image under the encoded size cap")
		}
		w, h = max(w*3/4, 1), max(h*3/4, 1)
	}
}

// flattenOnWhite scales src to w by h and composites every pixel onto white.
// JPEG has no alpha channel, and a transparent capture would otherwise render
// black, hiding the page text the model is asked to read.
func flattenOnWhite(src image.Image, w, h int) *image.RGBA {
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	b := src.Bounds()
	for y := 0; y < h; y++ {
		sy := b.Min.Y + y*b.Dy()/h
		for x := 0; x < w; x++ {
			sx := b.Min.X + x*b.Dx()/w
			r, g, bl, a := src.At(sx, sy).RGBA() // premultiplied alpha
			dst.SetRGBA(x, y, color.RGBA{
				R: uint8((r + 65535 - a) >> 8),
				G: uint8((g + 65535 - a) >> 8),
				B: uint8((bl + 65535 - a) >> 8),
				A: 255,
			})
		}
	}
	return dst
}

// VisionConfig describes ONE vision profile on the wire. It exists because the
// harness llm.Provider interface only carries text and tool blocks, so image
// content cannot ride the normal provider path; this is the narrow, one-call
// configuration the lane needs. APIKey is supplied by the caller from the stored
// profile; this package never reads keys or environment variables.
type VisionConfig struct {
	Format           llm.Format
	BaseURL          string
	APIKey           string
	Model            string
	Proxy            string
	MaxTokens        int // 0 = visionDefaultOutputTokens
	MaxTokensField   string
	SessionHeaderKey string
	// Options is the profile's session-affinity intent (ARTEX llmpolicy port).
	// An explicit SessionHeaderKey (Custom) wins; otherwise the endpoint table
	// resolves the header by host+format. Recovery is not applied on this
	// single-shot lane.
	Options llmpolicy.Options
	// HTTPClient is optional and exists for tests/private transports. When nil
	// the lane builds its own client with the 90 second timeout and the proxy.
	HTTPClient *http.Client
}

// VisionRequest is one image plus one question. The image is already prepared
// (bounded, JPEG); providers must never receive raw unvalidated uploads.
type VisionRequest struct {
	Prompt string
	Image  PreparedImage
}

// VisionResult is the text summary plus the token accounting of the one call,
// so the server can meter the lane without recording request or image bytes.
type VisionResult struct {
	Text         string
	InputTokens  int
	OutputTokens int
}

// VisionProvider is the one-shot, image-aware provider surface of this lane.
// It is deliberately not llm.Provider: that interface cannot express image
// content, and a vision call must not go through the text pool's failover
// either. One call, one profile, one clear error.
type VisionProvider interface {
	Analyze(ctx context.Context, req VisionRequest) (VisionResult, error)
}

// AnalyzeImage is the one-shot lane entry point: it validates the request at the
// boundary, then makes exactly one provider call. It never falls back to another
// profile and never retries, so a failure tells the caller which profile and
// which error failed the step.
func AnalyzeImage(ctx context.Context, prov VisionProvider, img PreparedImage, prompt string) (VisionResult, error) {
	if prov == nil {
		return VisionResult{}, errors.New("vision: no vision provider configured")
	}
	if strings.TrimSpace(prompt) == "" {
		return VisionResult{}, errors.New("vision: a question is required")
	}
	if len(prompt) > VisionMaxPromptBytes {
		return VisionResult{}, fmt.Errorf("vision: question exceeds %d bytes", VisionMaxPromptBytes)
	}
	if len(img.Data) == 0 {
		return VisionResult{}, errors.New("vision: prepared image is empty")
	}
	if img.MIME == "" {
		img.MIME = "image/jpeg"
	}
	result, err := prov.Analyze(ctx, VisionRequest{Prompt: prompt, Image: img})
	if err != nil {
		return VisionResult{}, err
	}
	result.Text = strings.TrimSpace(result.Text)
	if result.Text == "" {
		return VisionResult{}, errors.New("vision: provider returned no text")
	}
	if runes := []rune(result.Text); len(runes) > visionMaxSummaryRunes {
		result.Text = string(runes[:visionMaxSummaryRunes])
	}
	return result, nil
}

// NewVisionProvider builds the built-in HTTP implementation for one profile.
// It follows the same endpoint and credential conventions as the text
// providers, so a vision profile is described exactly like any other profile.
func NewVisionProvider(cfg VisionConfig) (VisionProvider, error) {
	switch cfg.Format {
	case llm.FormatAnthropic, llm.FormatOpenAI, llm.FormatOpenAIResponses:
	default:
		return nil, fmt.Errorf("vision: unsupported format %q (use anthropic, openai or openai-responses)", cfg.Format)
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		if cfg.Format == llm.FormatAnthropic {
			base = "https://api.anthropic.com"
		} else {
			base = "https://api.openai.com/v1"
		}
	}
	client := cfg.HTTPClient
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		// A profile's proxy is part of its configuration; never fall back to
		// the host's environment variables, which would silently reroute it.
		transport.Proxy = nil
		if proxy := strings.TrimSpace(cfg.Proxy); proxy != "" {
			u, err := url.Parse(proxy)
			if err != nil {
				return nil, fmt.Errorf("vision: invalid proxy %q: %w", proxy, err)
			}
			switch u.Scheme {
			case "http", "https", "socks5":
			default:
				return nil, fmt.Errorf("vision: unsupported proxy scheme %q (use http, https or socks5)", u.Scheme)
			}
			transport.Proxy = http.ProxyURL(u)
		}
		client = &http.Client{
			Transport: transport,
			Timeout:   visionClientTimeout,
			// Provider errors (402, 401, 429) are information the caller needs;
			// following a redirect would hide which endpoint answered.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &httpVisionProvider{cfg: cfg, base: base, client: client}, nil
}

type httpVisionProvider struct {
	cfg    VisionConfig
	base   string
	client *http.Client
}

func (p *httpVisionProvider) Analyze(ctx context.Context, req VisionRequest) (VisionResult, error) {
	if strings.TrimSpace(p.cfg.Model) == "" {
		return VisionResult{}, errors.New("vision: profile has no model")
	}
	if len(req.Image.Data) == 0 {
		return VisionResult{}, errors.New("vision: prepared image is empty")
	}
	mediaType := req.Image.MIME
	if mediaType == "" {
		mediaType = "image/jpeg"
	}
	endpoint, body, err := p.request(req.Prompt, mediaType, req.Image.Data)
	if err != nil {
		return VisionResult{}, err
	}
	// Session affinity (ARTEX llmpolicy port): resolve once for this endpoint.
	// On a resolution error (invalid stored modes) fail open to the legacy
	// custom header only, mirroring agent.quotaAwareTransport.
	policy, perr := llmpolicy.Resolve(endpoint, string(p.cfg.Format), p.cfg.SessionHeaderKey, p.cfg.Options)
	sid := transcript.SessionIDFrom(ctx)
	if perr == nil && sid != "" && policy.PromptCacheKey {
		sum := sha256.Sum256([]byte(sid))
		body["prompt_cache_key"] = hex.EncodeToString(sum[:])
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return VisionResult{}, fmt.Errorf("vision: encode request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return VisionResult{}, fmt.Errorf("vision: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if p.cfg.Format == llm.FormatAnthropic {
		httpReq.Header.Set("x-api-key", p.cfg.APIKey)
		httpReq.Header.Set("anthropic-version", "2023-06-01")
	} else {
		httpReq.Header.Set("Authorization", "Bearer "+p.cfg.APIKey)
	}
	if sid != "" {
		if perr == nil {
			if policy.SessionHeader != "" {
				httpReq.Header.Set(policy.SessionHeader, sid)
			}
		} else if p.cfg.SessionHeaderKey != "" {
			httpReq.Header.Set(p.cfg.SessionHeaderKey, sid)
		}
	}
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return VisionResult{}, fmt.Errorf("vision: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Drain a bounded amount so the connection can be reused; never echo the
		// body, which may contain gateway diagnostics or echoed request data.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return VisionResult{}, fmt.Errorf("vision: provider HTTP %d", resp.StatusCode)
	}
	return parseVisionReply(io.LimitReader(resp.Body, 1<<20))
}

// request builds the endpoint and body for the configured wire format. The
// image always goes in an image content part, never as text: a base64 blob in a
// text block is billed as text and not decoded by the model at all.
func (p *httpVisionProvider) request(prompt, mediaType string, imageData []byte) (string, map[string]any, error) {
	b64 := base64.StdEncoding.EncodeToString(imageData)
	dataURL := "data:" + mediaType + ";base64," + b64
	maxTokens := p.cfg.MaxTokens
	if maxTokens <= 0 {
		maxTokens = visionDefaultOutputTokens
	}
	switch p.cfg.Format {
	case llm.FormatAnthropic:
		base := strings.TrimSuffix(p.base, "/v1/messages")
		if !strings.HasSuffix(base, "/v1") {
			base += "/v1"
		}
		return base + "/messages", map[string]any{
			"model": p.cfg.Model, "max_tokens": maxTokens,
			"messages": []any{map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "image", "source": map[string]any{
						"type": "base64", "media_type": mediaType, "data": b64,
					}},
					map[string]any{"type": "text", "text": prompt},
				},
			}},
		}, nil
	case llm.FormatOpenAIResponses:
		base := strings.TrimSuffix(p.base, "/responses")
		return base + "/responses", map[string]any{
			"model":             p.cfg.Model,
			"max_output_tokens": maxTokens,
			"input": []any{map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "input_text", "text": prompt},
					map[string]any{"type": "input_image", "image_url": dataURL},
				},
			}},
		}, nil
	case llm.FormatOpenAI:
		base := strings.TrimSuffix(p.base, "/chat/completions")
		field := "max_tokens"
		if p.cfg.MaxTokensField == llm.MaxTokensFieldCompletion {
			field = llm.MaxTokensFieldCompletion
		}
		return base + "/chat/completions", map[string]any{
			"model": p.cfg.Model, field: maxTokens,
			"messages": []any{map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "text", "text": prompt},
					map[string]any{"type": "image_url", "image_url": map[string]any{"url": dataURL}},
				},
			}},
		}, nil
	}
	return "", nil, fmt.Errorf("vision: unsupported format %q", p.cfg.Format)
}

// parseVisionReply folds the three provider response shapes (chat completions,
// Responses API, Anthropic messages) into one text result. Anything else is a
// protocol error rather than a silent empty summary.
func parseVisionReply(r io.Reader) (VisionResult, error) {
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		Output []struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Usage struct {
			Input      int `json:"input_tokens"`
			Output     int `json:"output_tokens"`
			Prompt     int `json:"prompt_tokens"`
			Completion int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		return VisionResult{}, fmt.Errorf("vision: decode reply: %w", err)
	}
	var result VisionResult
	for _, c := range out.Choices {
		result.Text += c.Message.Content
	}
	for _, c := range out.Content {
		result.Text += c.Text
	}
	for _, o := range out.Output {
		for _, c := range o.Content {
			result.Text += c.Text
		}
	}
	result.InputTokens = out.Usage.Input + out.Usage.Prompt
	result.OutputTokens = out.Usage.Output + out.Usage.Completion
	return result, nil
}
