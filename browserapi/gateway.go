package browserapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"obsidra/db"
)

const maxCDPMessageBytes = 64 << 20

type wsConn struct {
	conn      *websocket.Conn
	closeOnce sync.Once
}

func (w *wsConn) close() error {
	if w == nil || w.conn == nil {
		return nil
	}
	w.closeOnce.Do(func() {
		_ = w.conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(time.Second))
		_ = w.conn.Close()
	})
	return nil
}

// Handler returns the dedicated Browser API HTTP/CDP gateway handler.
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(s.handleHTTP)
}

func (s *Service) handleHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}
	switch path {
	case "/healthz":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
		return
	case "/json/version", "/json", "/json/list":
		if r.Method != http.MethodGet {
			writePlain(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleDiscovery(w, r, path)
		return
	}
	if r.Method != http.MethodGet {
		writePlain(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.handleCDP(w, r)
}

func (s *Service) handleDiscovery(w http.ResponseWriter, r *http.Request, path string) {
	username, password, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="obsidra-browser-api"`)
		writePlain(w, http.StatusUnauthorized, "authentication required")
		return
	}
	account, profile, _, err := s.authenticate(r.Context(), username, password)
	if err != nil {
		gatewayError(w, err)
		return
	}
	uri := s.connectionURI(account, profile, nil)
	if path == "/json/version" {
		writeJSON(w, http.StatusOK, map[string]any{
			"Browser":              "Chrome/143.0.0.0",
			"Protocol-Version":     "1.3",
			"User-Agent":           "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
			"V8-Version":           "14.5.0.0",
			"WebKit-Version":       "537.36",
			"webSocketDebuggerUrl": uri,
		})
		return
	}
	writeJSON(w, http.StatusOK, []map[string]any{{
		"description":          "",
		"devtoolsFrontendUrl":  "",
		"id":                   "page-1",
		"title":                "",
		"type":                 "page",
		"url":                  "about:blank",
		"webSocketDebuggerUrl": uri,
	}})
}

func (s *Service) handleCDP(w http.ResponseWriter, r *http.Request) {
	username, password, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="obsidra-browser-api"`)
		writePlain(w, http.StatusUnauthorized, "authentication required")
		return
	}
	account, profile, override, err := s.authenticate(r.Context(), username, password)
	if err != nil {
		gatewayError(w, err)
		return
	}
	proxy, err := s.ResolveProxy(account, profile, override)
	if err != nil {
		gatewayError(w, err)
		return
	}
	ls, err := s.startSession(r.Context(), account, profile, proxy, r.RemoteAddr)
	if err != nil {
		gatewayError(w, err)
		return
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		ReadBufferSize:   64 << 10,
		WriteBufferSize:  64 << 10,
	}
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+ls.token)
	workerConn, _, err := dialer.DialContext(r.Context(), ls.wsURL, headers)
	if err != nil {
		s.finishSession(context.Background(), ls, db.BrowserAPISessionFailed, "worker websocket dial failed")
		gatewayError(w, ErrLaunchFailed)
		return
	}
	workerConn.SetReadLimit(maxCDPMessageBytes)

	upgrader := websocket.Upgrader{
		ReadBufferSize:  64 << 10,
		WriteBufferSize: 64 << 10,
		CheckOrigin:     s.checkOrigin,
	}
	clientConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		_ = workerConn.Close()
		s.finishSession(context.Background(), ls, db.BrowserAPISessionFailed, "client websocket upgrade failed")
		return
	}
	clientConn.SetReadLimit(maxCDPMessageBytes)
	cw := &wsConn{conn: clientConn}
	ww := &wsConn{conn: workerConn}
	ls.setConns(cw, ww)

	timer := time.AfterFunc(time.Until(ls.expiresAt), func() {
		ls.expired.Store(true)
		ls.closeConns()
	})
	defer timer.Stop()

	var wg sync.WaitGroup
	wg.Add(2)
	var clientEnded atomic.Bool
	go func() {
		defer wg.Done()
		for {
			mt, data, err := cw.conn.ReadMessage()
			if err != nil {
				clientEnded.Store(true)
				ls.closeConns()
				return
			}
			ls.bytesIn.Add(int64(len(data)))
			if mt == websocket.TextMessage {
				ls.requests.Add(1)
			}
			if err := ww.conn.WriteMessage(mt, data); err != nil {
				ls.failed.Store(true)
				ls.closeConns()
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			mt, data, err := ww.conn.ReadMessage()
			if err != nil {
				if !clientEnded.Load() && !ls.expired.Load() {
					ls.failed.Store(true)
				}
				ls.closeConns()
				return
			}
			ls.bytesOut.Add(int64(len(data)))
			if err := cw.conn.WriteMessage(mt, data); err != nil {
				ls.closeConns()
				return
			}
		}
	}()
	wg.Wait()
	status := db.BrowserAPISessionEnded
	lastErr := ""
	if ls.expired.Load() {
		status = db.BrowserAPISessionExpired
		lastErr = "session TTL expired"
	} else if ls.failed.Load() {
		status = db.BrowserAPISessionFailed
		lastErr = "browser worker connection lost"
	}
	s.finishSession(context.Background(), ls, status, lastErr)
}

func (s *Service) checkOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	for _, allowed := range strings.Split(s.cfg.AllowedOrigins, ",") {
		allowed = strings.TrimSpace(allowed)
		if allowed == "*" || (allowed != "" && strings.EqualFold(allowed, origin)) {
			return true
		}
	}
	return false
}

func gatewayError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrAuthentication):
		w.Header().Set("WWW-Authenticate", `Basic realm="obsidra-browser-api"`)
		writePlain(w, http.StatusUnauthorized, "authentication required")
	case errors.Is(err, db.ErrBrowserAPINotFound):
		writePlain(w, http.StatusNotFound, "profile not found")
	case errors.Is(err, ErrProfileLocked):
		// 2Captcha returns HTTP 500 with this plain-text reason on the WS
		// handshake; keeping the exact token makes clients easy to port.
		writePlain(w, http.StatusInternalServerError, "profile_locked")
	case errors.Is(err, ErrMaxSessions):
		writePlain(w, http.StatusServiceUnavailable, "max_sessions")
	case errors.Is(err, ErrInvalidArgument):
		writePlain(w, http.StatusBadRequest, "invalid connection")
	case errors.Is(err, ErrLaunchFailed):
		writePlain(w, http.StatusBadGateway, "browser launch failed")
	default:
		log.Printf("[browser-api] gateway error: %v", err)
		writePlain(w, http.StatusInternalServerError, "internal error")
	}
}

func writePlain(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = fmt.Fprintln(w, message)
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}
