package llmpool

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"obsidra-sdk/llm"
	"obsidra-sdk/transcript"
	"obsidra/llmpolicy"
)

// pngBytes encodes img as PNG so every PrepareImage case starts from a real
// compressed input, the same shape the server reads off disk.
func pngBytes(t *testing.T, img image.Image) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png fixture: %v", err)
	}
	return buf.Bytes()
}

// noisyImage fills every pixel with deterministic random bytes: a photo-like
// payload big enough that the JPEG re-encode has to take the shrink branch to
// get under the encoded-size cap.
func noisyImage(seed int64, w, h int) *image.NRGBA {
	src := image.NewNRGBA(image.Rect(0, 0, w, h))
	rand.New(rand.NewSource(seed)).Read(src.Pix) //nolint:gosec // fixture only, determinism matters
	return src
}

func TestPrepareImage(t *testing.T) {
	wide := image.NewRGBA(image.Rect(0, 0, 3000, 10))
	for x := 0; x < 3000; x++ {
		wide.Set(x, 0, color.RGBA{R: 255, A: 255})
	}
	alpha := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 64; x++ {
			if x < 32 {
				alpha.SetNRGBA(x, y, color.NRGBA{}) // fully transparent
			} else {
				alpha.SetNRGBA(x, y, color.NRGBA{R: 255, A: 255})
			}
		}
	}
	var gifFixture bytes.Buffer
	if err := gif.Encode(&gifFixture, image.NewPaletted(image.Rect(0, 0, 8, 8), color.Palette{color.Black, color.White}), nil); err != nil {
		t.Fatalf("encode gif fixture: %v", err)
	}
	hugePixels := image.NewGray(image.Rect(0, 0, 6001, 4000)) // 24,004,000 pixels, over the 24 MP cap
	normal := image.NewRGBA(image.Rect(0, 0, 640, 480))
	for y := 0; y < 480; y++ {
		for x := 0; x < 640; x++ {
			normal.Set(x, y, color.RGBA{R: uint8(x), G: uint8(y), B: 80, A: 255})
		}
	}
	noisy := noisyImage(7, 1000, 1000)

	cases := []struct {
		name        string
		raw         []byte
		wantErr     string // substring of the expected error, "" = success
		wantWidth   int
		wantHeight  int
		wantLongest int // longest edge, checked when set
		// wantAtMost caps the longest edge for the shrink case, where the exact
		// final size depends on how well the encoder compresses the fixture.
		wantAtMost int
	}{
		{
			name: "downscales an image whose long edge exceeds the cap",
			raw:  pngBytes(t, wide), wantWidth: 2048, wantHeight: 6, wantLongest: 2048,
		},
		{
			name: "flattens a PNG with an alpha channel",
			raw:  pngBytes(t, alpha), wantWidth: 64, wantHeight: 64,
		},
		{
			name: "rejects an unsupported format",
			raw:  gifFixture.Bytes(), wantErr: "PNG or JPEG",
		},
		{
			name: "rejects bytes that are not an image",
			raw:  []byte("definitely not an image"), wantErr: "PNG or JPEG",
		},
		{
			name: "rejects input over the compressed cap",
			raw:  make([]byte, (5<<20)+1), wantErr: "5 MiB",
		},
		{
			name: "rejects an image over the pixel cap",
			raw:  pngBytes(t, hugePixels), wantErr: "million pixels",
		},
		{
			name: "accepts a normal image under the caps",
			raw:  pngBytes(t, normal), wantWidth: 640, wantHeight: 480,
		},
		{
			name: "shrinks a noisy image until the encoded payload fits",
			raw:  pngBytes(t, noisy), wantAtMost: 1000,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := PrepareImage(tc.raw)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("PrepareImage accepted the input, want error containing %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %q does not mention %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("PrepareImage: %v", err)
			}
			if out.MIME != "image/jpeg" {
				t.Fatalf("mime = %q, want image/jpeg", out.MIME)
			}
			if len(out.Data) == 0 {
				t.Fatal("prepared image is empty")
			}
			cfg, format, err := image.DecodeConfig(bytes.NewReader(out.Data))
			if err != nil || format != "jpeg" {
				t.Fatalf("output is not decodable JPEG: format=%q err=%v", format, err)
			}
			if cfg.Width != out.Width || cfg.Height != out.Height {
				t.Fatalf("reported size %dx%d does not match encoded size %dx%d", out.Width, out.Height, cfg.Width, cfg.Height)
			}
			if tc.wantWidth > 0 && (out.Width != tc.wantWidth || out.Height != tc.wantHeight) {
				t.Fatalf("size = %dx%d, want %dx%d", out.Width, out.Height, tc.wantWidth, tc.wantHeight)
			}
			if tc.wantLongest > 0 && max(out.Width, out.Height) != tc.wantLongest {
				t.Fatalf("longest edge = %d, want %d", max(out.Width, out.Height), tc.wantLongest)
			}
			if tc.wantAtMost > 0 && max(out.Width, out.Height) > tc.wantAtMost {
				t.Fatalf("longest edge = %d, want at most %d", max(out.Width, out.Height), tc.wantAtMost)
			}
			encoded := base64.StdEncoding.EncodedLen(len(out.Data))
			if encoded > VisionMaxEncodedBytes {
				t.Fatalf("base64 payload = %d bytes, cap is %d", encoded, VisionMaxEncodedBytes)
			}
		})
	}
}

// TestPrepareImageFlattensAlphaOntoWhite pins the visible result, not just that
// the PNG decoded: a transparent background that turns black would make the
// screenshot text unreadable for the vision model.
func TestPrepareImageFlattensAlphaOntoWhite(t *testing.T) {
	alpha := image.NewNRGBA(image.Rect(0, 0, 32, 32))
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			if x < 16 {
				alpha.SetNRGBA(x, y, color.NRGBA{})
			} else {
				alpha.SetNRGBA(x, y, color.NRGBA{R: 255, A: 255})
			}
		}
	}
	out, err := PrepareImage(pngBytes(t, alpha))
	if err != nil {
		t.Fatalf("PrepareImage: %v", err)
	}
	decoded, err := jpeg.Decode(bytes.NewReader(out.Data))
	if err != nil {
		t.Fatalf("decode prepared jpeg: %v", err)
	}
	transparent := color.RGBAModel.Convert(decoded.At(4, 16)).(color.RGBA)
	if transparent.R < 230 || transparent.G < 230 || transparent.B < 230 {
		t.Fatalf("transparent pixel became %v, want near-white", transparent)
	}
	opaque := color.RGBAModel.Convert(decoded.At(28, 16)).(color.RGBA)
	if opaque.R < 200 || opaque.G > 80 || opaque.B > 80 {
		t.Fatalf("opaque red pixel became %v, want red", opaque)
	}
}

// fakeVisionProvider records the one-shot request and answers with a canned
// result, so the lane's own contract can be tested with no HTTP at all.
type fakeVisionProvider struct {
	req    VisionRequest
	calls  int
	result VisionResult
	err    error
}

func (f *fakeVisionProvider) Analyze(_ context.Context, req VisionRequest) (VisionResult, error) {
	f.calls++
	f.req = req
	return f.result, f.err
}

func TestAnalyzeImageSendsPreparedImageAndPrompt(t *testing.T) {
	img := PreparedImage{Data: []byte("prepared-jpeg-bytes"), MIME: "image/jpeg", Width: 12, Height: 7}
	fake := &fakeVisionProvider{result: VisionResult{Text: "an admin panel with a save button", InputTokens: 11, OutputTokens: 4}}

	got, err := AnalyzeImage(t.Context(), fake, img, "what is on screen?")
	if err != nil {
		t.Fatalf("AnalyzeImage: %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("provider called %d times, want exactly one shot", fake.calls)
	}
	if !bytes.Equal(fake.req.Image.Data, img.Data) || fake.req.Image.MIME != "image/jpeg" {
		t.Fatalf("provider got image %d bytes / %q, want the prepared bytes", len(fake.req.Image.Data), fake.req.Image.MIME)
	}
	if fake.req.Prompt != "what is on screen?" {
		t.Fatalf("prompt = %q, want it passed through unchanged", fake.req.Prompt)
	}
	if got != fake.result {
		t.Fatalf("result = %+v, want %+v", got, fake.result)
	}
}

func TestPrepareImageRepairsADBShellCRLFCorruptedPNG(t *testing.T) {
	// Encode a real tiny PNG, then simulate `adb shell screencap -p` PTY corruption (\n -> \r\n).
	valid := pngBytes(t, noisyImage(7, 16, 12))
	corrupted := bytes.ReplaceAll(valid, []byte("\n"), []byte("\r\n"))
	if !bytes.HasPrefix(corrupted, adbScreencapCRLFHeader) {
		t.Fatalf("test fixture did not produce ADB CRLF PNG magic: %x", corrupted[:10])
	}
	prep, err := PrepareImage(corrupted)
	if err != nil {
		t.Fatalf("PrepareImage failed on ADB CRLF PNG: %v", err)
	}
	if prep.Width != 16 || prep.Height != 12 || prep.MIME != "image/jpeg" {
		t.Fatalf("unexpected prepared image: %+v", prep)
	}
}

func TestAnalyzeImageSurfacesProviderErrorUnchanged(t *testing.T) {
	sentinel := errors.New("upstream said no")
	fake := &fakeVisionProvider{err: sentinel}
	if _, err := AnalyzeImage(t.Context(), fake, PreparedImage{Data: []byte("x"), MIME: "image/jpeg"}, "q"); !errors.Is(err, sentinel) {
		t.Fatalf("err = %v, want the provider error unchanged", err)
	}
}

func TestAnalyzeImageRejectsUnusableRequests(t *testing.T) {
	fake := &fakeVisionProvider{result: VisionResult{Text: "unused"}}
	cases := []struct {
		name   string
		prov   VisionProvider
		img    PreparedImage
		prompt string
	}{
		{"no provider", nil, PreparedImage{Data: []byte("x"), MIME: "image/jpeg"}, "q"},
		{"empty image", fake, PreparedImage{MIME: "image/jpeg"}, "q"},
		{"empty prompt", fake, PreparedImage{Data: []byte("x"), MIME: "image/jpeg"}, "   "},
		{"prompt too long", fake, PreparedImage{Data: []byte("x"), MIME: "image/jpeg"}, strings.Repeat("a", VisionMaxPromptBytes+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := fake.calls
			if _, err := AnalyzeImage(t.Context(), tc.prov, tc.img, tc.prompt); err == nil {
				t.Fatal("AnalyzeImage accepted an unusable request")
			}
			if fake.calls != before {
				t.Fatal("provider was called for a request rejected at the boundary")
			}
		})
	}
}

// httpVisionFixture records the raw request one fake provider endpoint saw, so
// the test can prove the image travelled as image content (not smuggled in as
// text) and that the prompt travelled with it.
type httpVisionFixture struct {
	path, auth, body string
}

func newHTTPVisionFixture(reply string) (*httpVisionFixture, *httptest.Server) {
	f := &httpVisionFixture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		f.path, f.body = r.URL.Path, string(raw)
		f.auth = r.Header.Get("Authorization")
		if f.auth == "" {
			f.auth = r.Header.Get("x-api-key")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, reply)
	}))
	return f, srv
}

func TestHTTPVisionProviderSendsImageContent(t *testing.T) {
	img := PreparedImage{Data: []byte("jpeg-image-fixture"), MIME: "image/jpeg", Width: 3, Height: 2}
	b64 := base64.StdEncoding.EncodeToString(img.Data)
	const prompt = "read the dashboard numbers"

	cases := []struct {
		name     string
		format   llm.Format
		wantPath string
		wantBody []string // substrings expected in the request body
		reply    string
	}{
		{
			name:     "openai chat completions",
			format:   llm.FormatOpenAI,
			wantPath: "/chat/completions",
			wantBody: []string{
				`"type":"image_url"`, "data:image/jpeg;base64," + b64, `"max_completion_tokens":2048`,
			},
			reply: `{"choices":[{"message":{"content":"dashboard: 42"}}],"usage":{"prompt_tokens":9,"completion_tokens":2}}`,
		},
		{
			name:     "openai responses",
			format:   llm.FormatOpenAIResponses,
			wantPath: "/responses",
			wantBody: []string{
				`"type":"input_image"`, "data:image/jpeg;base64," + b64,
			},
			reply: `{"output":[{"content":[{"type":"output_text","text":"dashboard: 42"}]}],"usage":{"input_tokens":9,"output_tokens":2}}`,
		},
		{
			name:     "anthropic messages",
			format:   llm.FormatAnthropic,
			wantPath: "/v1/messages",
			wantBody: []string{
				`"type":"image"`, `"media_type":"image/jpeg"`, b64,
			},
			reply: `{"content":[{"type":"text","text":"dashboard: 42"}],"usage":{"input_tokens":9,"output_tokens":2}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture, srv := newHTTPVisionFixture(tc.reply)
			defer srv.Close()
			prov, err := NewVisionProvider(VisionConfig{
				Format: tc.format, BaseURL: srv.URL, APIKey: "fixture-key", Model: "vision-fixture",
				MaxTokensField: llm.MaxTokensFieldCompletion, SessionHeaderKey: "X-Vision-Session",
			})
			if err != nil {
				t.Fatalf("NewVisionProvider: %v", err)
			}
			ctx := transcript.WithSessionID(t.Context(), "session-fixture")
			got, err := AnalyzeImage(ctx, prov, img, prompt)
			if err != nil {
				t.Fatalf("AnalyzeImage: %v", err)
			}
			if fixture.path != tc.wantPath {
				t.Fatalf("request path = %q, want %q", fixture.path, tc.wantPath)
			}
			if fixture.auth != "fixture-key" && fixture.auth != "Bearer fixture-key" {
				t.Fatalf("credential header = %q", fixture.auth)
			}
			for _, want := range tc.wantBody {
				if !strings.Contains(fixture.body, want) {
					t.Fatalf("request body missing %q:\n%s", want, fixture.body)
				}
			}
			if !strings.Contains(fixture.body, prompt) {
				t.Fatalf("prompt %q not found in request body:\n%s", prompt, fixture.body)
			}
			if got.Text != "dashboard: 42" || got.InputTokens != 9 || got.OutputTokens != 2 {
				t.Fatalf("result = %+v", got)
			}
		})
	}
}

func TestHTTPVisionProviderSurfacesStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no credit", http.StatusPaymentRequired)
	}))
	defer srv.Close()
	prov, err := NewVisionProvider(VisionConfig{Format: llm.FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m"})
	if err != nil {
		t.Fatalf("NewVisionProvider: %v", err)
	}
	_, err = AnalyzeImage(t.Context(), prov, PreparedImage{Data: []byte("jpg"), MIME: "image/jpeg"}, "q")
	if err == nil || !strings.Contains(err.Error(), "402") {
		t.Fatalf("err = %v, want the provider HTTP status surfaced", err)
	}
}

func TestNewVisionProviderRejectsUnknownFormat(t *testing.T) {
	if _, err := NewVisionProvider(VisionConfig{Format: llm.Format("gemini"), Model: "m"}); err == nil {
		t.Fatal("NewVisionProvider accepted an unsupported wire format")
	}
}

// TestHTTPVisionProviderParsesEmptyReply pins the honest failure: a provider
// that returns no text must not look like a successful empty analysis.
func TestHTTPVisionProviderParsesEmptyReply(t *testing.T) {
	_, srv := newHTTPVisionFixture(`{"choices":[]}`)
	defer srv.Close()
	prov, err := NewVisionProvider(VisionConfig{Format: llm.FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m"})
	if err != nil {
		t.Fatalf("NewVisionProvider: %v", err)
	}
	if _, err := AnalyzeImage(t.Context(), prov, PreparedImage{Data: []byte("jpg"), MIME: "image/jpeg"}, "q"); err == nil {
		t.Fatal("an empty provider reply was treated as a successful analysis")
	}
}

type captureVisionRT struct{ header http.Header }

func (c *captureVisionRT) RoundTrip(req *http.Request) (*http.Response, error) {
	c.header = req.Header.Clone()
	body := `{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
}

// Session-affinity (ARTEX llmpolicy port): with no custom key, Auto resolves
// the OpenRouter header from the endpoint table; a custom key still wins.
func TestVisionAffinityAutoHeaderAndCustomWins(t *testing.T) {
	for _, tc := range []struct {
		name, custom, want string
		options            llmpolicy.Options
	}{
		{"auto table", "", "x-session-id", llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto}},
		{"custom wins", "X-Vision-Custom", "X-Vision-Custom", llmpolicy.Options{SessionHeaderMode: llmpolicy.Custom}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &captureVisionRT{}
			prov, err := NewVisionProvider(VisionConfig{
				Format: llm.FormatAnthropic, BaseURL: "https://openrouter.ai/api", APIKey: "k", Model: "m",
				SessionHeaderKey: tc.custom, Options: tc.options,
				HTTPClient: &http.Client{Transport: rt},
			})
			if err != nil {
				t.Fatalf("NewVisionProvider: %v", err)
			}
			ctx := transcript.WithSessionID(t.Context(), "vision-session-1")
			if _, err := AnalyzeImage(ctx, prov, PreparedImage{Data: []byte("jpg"), MIME: "image/jpeg"}, "q"); err != nil {
				t.Fatalf("AnalyzeImage: %v", err)
			}
			if got := rt.header.Get(tc.want); got != "vision-session-1" {
				t.Fatalf("%s=%q, want vision-session-1 (headers=%v)", tc.want, got, rt.header)
			}
		})
	}
}
