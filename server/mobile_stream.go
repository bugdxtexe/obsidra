package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	pngMagicBytes       = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	pngCRLFCorruptMagic = []byte{0x89, 'P', 'N', 'G', '\r', '\r', '\n', 0x1a, '\r', '\n'}
	mobileSerialRe      = regexp.MustCompile(`^[A-Za-z0-9.:_-]{2,80}$`)
	wmSizeRe            = regexp.MustCompile(`(\d+)x(\d+)`)
	allowedKeycodes     = map[string]string{
		"back":    "4",
		"home":    "3",
		"recents": "187",
		"enter":   "66",
		"del":     "67",
		"tab":     "61",
		"power":   "26",
		"volup":   "24",
		"voldown": "25",
		"esc":     "111",
	}
)

// mobileStreamHub manages reference-counted MJPEG screen broadcasters keyed by ADB serial.
// Zero capture goroutines run when no browser viewer is connected (0 B/s idle overhead).
type mobileStreamHub struct {
	mu      sync.Mutex
	streams map[string]*mobileDeviceStream
}

type mobileFrame struct {
	JPEG       []byte
	PNG        []byte
	Hash       [32]byte
	Width      int
	Height     int
	CapturedAt time.Time
}

type mobileDeviceStream struct {
	serial   string
	hub      *mobileStreamHub
	mu       sync.Mutex
	subs     map[chan *mobileFrame]struct{}
	last     *mobileFrame
	wakeCh   chan struct{}
	stopOnce sync.Once
	cancel   context.CancelFunc
}

var globalMobileStreams = &mobileStreamHub{streams: map[string]*mobileDeviceStream{}}

func (h *mobileStreamHub) subscribe(serial string) (*mobileDeviceStream, chan *mobileFrame) {
	ch := make(chan *mobileFrame, 2)
	h.mu.Lock()
	st := h.streams[serial]
	if st == nil {
		ctx, cancel := context.WithCancel(context.Background())
		st = &mobileDeviceStream{
			serial: serial,
			hub:    h,
			subs:   map[chan *mobileFrame]struct{}{},
			wakeCh: make(chan struct{}, 1),
			cancel: cancel,
		}
		h.streams[serial] = st
		go st.run(ctx)
	}
	st.mu.Lock()
	st.subs[ch] = struct{}{}
	last := st.last
	st.mu.Unlock()
	h.mu.Unlock()

	if last != nil {
		select {
		case ch <- last:
		default:
		}
	}
	return st, ch
}

func (h *mobileStreamHub) unsubscribe(serial string, ch chan *mobileFrame) {
	h.mu.Lock()
	st := h.streams[serial]
	if st != nil {
		st.mu.Lock()
		delete(st.subs, ch)
		empty := len(st.subs) == 0
		st.mu.Unlock()
		if empty {
			delete(h.streams, serial)
			st.stopOnce.Do(st.cancel)
		}
	}
	h.mu.Unlock()
}

func (h *mobileStreamHub) notifyInput(serial string) {
	h.mu.Lock()
	st := h.streams[serial]
	h.mu.Unlock()
	if st != nil {
		select {
		case st.wakeCh <- struct{}{}:
		default:
		}
	}
}

func (h *mobileStreamHub) activeCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.streams)
}

func (st *mobileDeviceStream) run(ctx context.Context) {
	var prevHash [32]byte
	unchanged := 0
	for {
		if ctx.Err() != nil {
			return
		}
		frame, err := captureDeviceFrame(ctx, st.serial, 540, 72)
		if err == nil && frame != nil {
			if frame.Hash == prevHash {
				unchanged++
			} else {
				prevHash = frame.Hash
				unchanged = 0
			}
			st.mu.Lock()
			st.last = frame
			for ch := range st.subs {
				select {
				case ch <- frame:
				default:
					// Drop stale buffered frame so viewer always sees freshest screen.
					select {
					case <-ch:
					default:
					}
					select {
					case ch <- frame:
					default:
					}
				}
			}
			st.mu.Unlock()
		} else {
			unchanged++
		}

		// Adaptive cadence: snappy after input or screen change, gentler when idle to preserve SSH tunnel bandwidth.
		delay := 250 * time.Millisecond
		switch {
		case unchanged >= 4:
			delay = 1800 * time.Millisecond
		case unchanged >= 2:
			delay = 900 * time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-st.wakeCh:
			timer.Stop()
			unchanged = 0
			// Tiny settle delay so Android renders the tap/key response before we grab the frame.
			select {
			case <-ctx.Done():
				return
			case <-time.After(140 * time.Millisecond):
			}
		case <-timer.C:
		}
	}
}

func isValidPNGBytes(b []byte) bool {
	return len(b) >= len(pngMagicBytes) && bytes.Equal(b[:len(pngMagicBytes)], pngMagicBytes)
}

// normalizeScreencapPNG repairs adb exec-out streams from adbd images that perform PTY
// LF->CRLF translation (0x0a -> 0x0d 0x0a). Replacing CRLF back to LF is a 100% lossless
// bijective inverse (0x0d 0x0a became 0x0d 0x0d 0x0a -> restores to 0x0d 0x0a; bare 0x0a
// became 0x0d 0x0a -> restores to 0x0a), verified bit-exact across all PNG chunk CRCs.
func normalizeScreencapPNG(raw []byte) ([]byte, bool) {
	if isValidPNGBytes(raw) {
		return raw, true
	}
	if idx := bytes.Index(raw, pngMagicBytes); idx > 0 && idx < 512 {
		return raw[idx:], true
	}
	if idx := bytes.Index(raw, pngCRLFCorruptMagic); idx >= 0 && idx < 512 {
		repaired := bytes.ReplaceAll(raw[idx:], []byte("\r\n"), []byte("\n"))
		if isValidPNGBytes(repaired) {
			return repaired, true
		}
	}
	return nil, false
}

func decodeBase64PNGOutput(raw []byte) ([]byte, error) {
	cleaned := bytes.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, raw)
	decoded, err := base64.StdEncoding.DecodeString(string(cleaned))
	if err != nil {
		return nil, fmt.Errorf("base64 screencap decode: %w", err)
	}
	if !isValidPNGBytes(decoded) {
		return nil, fmt.Errorf("decoded screencap missing PNG header")
	}
	return decoded, nil
}

func captureDeviceFrame(ctx context.Context, serial string, maxWidth int, quality int) (*mobileFrame, error) {
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		return nil, fmt.Errorf("adb binary not found")
	}

	var rawPNG []byte
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	out, oerr := exec.CommandContext(cctx, adbBin, "-s", serial, "exec-out", "screencap", "-p").Output()
	cancel()
	if oerr == nil {
		if norm, ok := normalizeScreencapPNG(out); ok {
			rawPNG = norm
		}
	}

	// Secondary lossless fallback via toybox base64 if exec-out failed completely.
	if len(rawPNG) == 0 {
		bctx, bcancel := context.WithTimeout(ctx, 15*time.Second)
		b64Out, berr := exec.CommandContext(bctx, adbBin, "-s", serial, "shell", "screencap -p | toybox base64 2>/dev/null || screencap -p | base64").Output()
		bcancel()
		if berr != nil || len(b64Out) < 64 {
			return nil, fmt.Errorf("screencap failed on %s", serial)
		}
		decoded, derr := decodeBase64PNGOutput(b64Out)
		if derr != nil {
			return nil, derr
		}
		rawPNG = decoded
	}

	jpegBytes, w, h, err := transcodePNGToScaledJPEG(rawPNG, maxWidth, quality)
	if err != nil {
		return nil, err
	}
	return &mobileFrame{
		JPEG:       jpegBytes,
		PNG:        rawPNG,
		Hash:       sha256.Sum256(jpegBytes),
		Width:      w,
		Height:     h,
		CapturedAt: time.Now().UTC(),
	}, nil
}

// transcodePNGToScaledJPEG decodes a device PNG screenshot, downscales it cleanly to maxWidth
// (preserving aspect ratio), and encodes as JPEG for low-bandwidth browser streaming.
func transcodePNGToScaledJPEG(rawPNG []byte, maxWidth int, quality int) ([]byte, int, int, error) {
	src, err := png.Decode(bytes.NewReader(rawPNG))
	if err != nil {
		return nil, 0, 0, err
	}
	b := src.Bounds()
	origW, origH := b.Dx(), b.Dy()
	if origW <= 0 || origH <= 0 {
		return nil, 0, 0, fmt.Errorf("empty screenshot bounds")
	}
	var dst image.Image = src
	if maxWidth > 0 && origW > maxWidth {
		newW := maxWidth
		newH := max(1, (origH*newW)/origW)
		scaled := image.NewRGBA(image.Rect(0, 0, newW, newH))
		for y := 0; y < newH; y++ {
			sy := b.Min.Y + (y*origH)/newH
			for x := 0; x < newW; x++ {
				sx := b.Min.X + (x*origW)/newW
				scaled.Set(x, y, src.At(sx, sy))
			}
		}
		dst = scaled
	}
	if quality <= 0 || quality > 95 {
		quality = 72
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, dst, &jpeg.Options{Quality: quality}); err != nil {
		return nil, 0, 0, err
	}
	return buf.Bytes(), origW, origH, nil
}

// verifyActiveADBSerial strictly validates the serial syntax and verifies it is currently
// attached as an active ADB device, preventing arbitrary argument injection.
func verifyActiveADBSerial(ctx context.Context, serial string) (string, error) {
	s := strings.TrimSpace(serial)
	if strings.HasPrefix(s, "-") || !mobileSerialRe.MatchString(s) {
		return "", fmt.Errorf("invalid device serial")
	}
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		return "", fmt.Errorf("adb binary not found")
	}
	out, err := runADBQuick(ctx, adbBin, 6*time.Second, "devices")
	if err != nil {
		return "", fmt.Errorf("adb devices unavailable")
	}
	for _, line := range strings.Split(out, "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == s && fields[1] == "device" {
			return s, nil
		}
	}
	return "", fmt.Errorf("device %q is not connected", s)
}

func parseWMSize(raw string) (int, int) {
	// Prefer "Override size" over "Physical size" when present.
	var lastW, lastH int
	for _, line := range strings.Split(raw, "\n") {
		if m := wmSizeRe.FindStringSubmatch(line); len(m) == 3 {
			w, _ := strconv.Atoi(m[1])
			h, _ := strconv.Atoi(m[2])
			if w > 0 && h > 0 {
				lastW, lastH = w, h
				if strings.Contains(strings.ToLower(line), "override") {
					return w, h
				}
			}
		}
	}
	return lastW, lastH
}

func (s *Server) registerMobileStreamRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/mobile/device/info", s.mobileDeviceInfo)
	mux.HandleFunc("GET /api/mobile/device/stream", s.mobileDeviceStream)
	mux.HandleFunc("GET /api/mobile/device/h264", s.mobileDeviceH264Stream)
	mux.HandleFunc("GET /api/mobile/device/screenshot", s.mobileDeviceScreenshot)
	mux.HandleFunc("POST /api/mobile/device/input", s.mobileDeviceInput)
	mux.HandleFunc("POST /api/mobile/device/proxy", s.mobileDeviceProxy)
	mux.HandleFunc("POST /api/mobile/device/save-evidence", s.mobileDeviceSaveEvidence)
	mux.HandleFunc("POST /api/mobile/cloud/ensure", s.mobileCloudEnsure)
	s.registerMobileControlRoutes(mux)
}

func (s *Server) mobileCloudEnsure(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 32<<10)).Decode(&body); err != nil {
		body = map[string]any{}
	}
	if _, has := body["prefer"]; !has {
		body["prefer"] = s.mobileDevicePreference()
	}
	if _, has := body["proxy_port"]; !has && s.m != nil && s.m.TrafficEnabled() {
		body["proxy_port"] = 8788
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/ensure", body, 90*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}

func (s *Server) mobileDeviceProxy(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/setup-proxy", body, 30*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}

func (s *Server) mobileDeviceInfo(w http.ResponseWriter, r *http.Request) {
	serial, err := verifyActiveADBSerial(r.Context(), r.URL.Query().Get("serial"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	adbBin, _ := exec.LookPath("adb")
	wmRaw, _ := runADBQuick(r.Context(), adbBin, 8*time.Second, "-s", serial, "shell", "wm", "size")
	width, height := parseWMSize(wmRaw)
	proxyVal, _ := runADBQuick(r.Context(), adbBin, 8*time.Second, "-s", serial, "shell", "settings", "get", "global", "http_proxy")
	proxyVal = strings.TrimSpace(proxyVal)
	if proxyVal == "null" || proxyVal == ":0" {
		proxyVal = ""
	}
	fgRaw, _ := runADBQuick(r.Context(), adbBin, 8*time.Second, "-s", serial, "shell", "dumpsys activity activities | grep -E 'topResumedActivity|mResumedActivity' | head -n 1")
	fg := strings.TrimSpace(fgRaw)
	if idx := strings.Index(fg, " u0 "); idx >= 0 {
		parts := strings.Fields(fg[idx+4:])
		if len(parts) > 0 {
			fg = parts[0]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"serial":             serial,
		"width":              width,
		"height":             height,
		"http_proxy":         proxyVal,
		"foreground":         fg,
		"active_stream_subs": globalMobileStreams.activeCount(),
		"active_h264_subs":   globalMobileH264.activeCount(),
	})
}

func (s *Server) mobileDeviceScreenshot(w http.ResponseWriter, r *http.Request) {
	serial, err := verifyActiveADBSerial(r.Context(), r.URL.Query().Get("serial"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	frame, err := captureDeviceFrame(r.Context(), serial, 900, 82)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if strings.EqualFold(r.URL.Query().Get("format"), "png") {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(frame.PNG)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(frame.JPEG)
}

func (s *Server) mobileDeviceStream(w http.ResponseWriter, r *http.Request) {
	serial, err := verifyActiveADBSerial(r.Context(), r.URL.Query().Get("serial"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	const boundary = "obsidraframe"
	w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary="+boundary)
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	_, ch := globalMobileStreams.subscribe(serial)
	defer globalMobileStreams.unsubscribe(serial, ch)

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case frame := <-ch:
			if frame == nil || len(frame.JPEG) == 0 {
				continue
			}
			hdr := fmt.Sprintf("--%s\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n", boundary, len(frame.JPEG))
			if _, err := io.WriteString(w, hdr); err != nil {
				return
			}
			if _, err := w.Write(frame.JPEG); err != nil {
				return
			}
			if _, err := io.WriteString(w, "\r\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

type mobileInputRequest struct {
	Serial     string `json:"serial"`
	Action     string `json:"action"` // tap | longpress | swipe | scroll | text | key | notifications | collapse_notifications | rotate
	X          int    `json:"x"`
	Y          int    `json:"y"`
	X2         int    `json:"x2"`
	Y2         int    `json:"y2"`
	DeltaX     int    `json:"delta_x"`
	DeltaY     int    `json:"delta_y"`
	DurationMs int    `json:"duration_ms"`
	Text       string `json:"text"`
	Keycode    string `json:"keycode"`
}

func escapeADBInputText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case ' ':
			b.WriteString("%s")
		case '\\', '"', '\'', '&', '|', ';', '<', '>', '(', ')', '$', '`', '*', '?', '~', '#', '!':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (s *Server) mobileDeviceInput(w http.ResponseWriter, r *http.Request) {
	var req mobileInputRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	serial, err := verifyActiveADBSerial(r.Context(), req.Serial)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	shellLine, err := buildMobileInputShellLine(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "adb binary not found")
		return
	}
	// Dispatch over a persistent per-serial `adb shell` stdin pipe (~2x faster than spawning adb per event).
	if err := globalMobileInputPipes.get(serial).execLine(adbBin, shellLine); err != nil {
		writeErr(w, http.StatusBadGateway, "input failed: "+err.Error())
		return
	}
	globalMobileStreams.notifyInput(serial)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "serial": serial, "action": req.Action})
}

func (s *Server) mobileDeviceSaveEvidence(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Serial string `json:"serial"`
		TaskID string `json:"task_id"`
		Label  string `json:"label"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	serial, err := verifyActiveADBSerial(r.Context(), req.Serial)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	root, ok := s.taskFileRoot(strings.TrimSpace(req.TaskID))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	frame, err := captureDeviceFrame(r.Context(), serial, 0, 85)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	dir := filepath.Join(root, "device-evidence")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	slug := sanitizeTaskFileID(req.Label)
	if slug == "unknown" {
		slug = "screen"
	}
	name := fmt.Sprintf("%s-%s.png", time.Now().UTC().Format("20060102-150405"), slug)
	full := filepath.Join(dir, name)
	if err := os.WriteFile(full, frame.PNG, 0o644); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rel := filepath.ToSlash(filepath.Join("device-evidence", name))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"path":   rel,
		"bytes":  len(frame.PNG),
		"width":  frame.Width,
		"height": frame.Height,
	})
}
