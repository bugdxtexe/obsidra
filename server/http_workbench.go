package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/browser"
	"obsidra/netguard"
	"obsidra/requestpolicy"
	"obsidra/runctx"
)

const (
	httpRequestToolName    = "http_request"
	httpSessionToolName    = "http_session"
	diffResponsesToolName  = "diff_responses"
	httpWorkbenchRingLimit = 200
	httpAuthFailTripCount  = 2
	httpDefaultMaxRespBody = 32 << 10
	httpHardMaxRespBody    = 256 << 10
)

// httpRoleSession stores one named per-task HTTP role (e.g. "user_a", "user_b",
// "admin", "anon") with an RFC 6265 cookie jar, persistent auth headers, and a
// 401/403 circuit-breaker counter so workers immediately notice expired tokens.
type httpRoleSession struct {
	Name             string
	Jar              *cookiejar.Jar
	Headers          map[string]string
	ConsecutiveAuthF int
	LastStatus       int
	Requests         int
	UpdatedAt        time.Time
}

type recordedHTTPResponse struct {
	ID          string
	TaskID      int64
	Session     string
	Method      string
	URL         string
	FinalURL    string
	Status      int
	DurationMs  int64
	ContentType string
	Headers     map[string]string
	Body        string
	BodyBytes   int
	SHA256      string
	CapturedAt  time.Time
}

type httpWorkbenchStore struct {
	mu       sync.Mutex
	seq      atomic.Int64
	sessions map[int64]map[string]*httpRoleSession // taskID -> sessionName -> session
	history  map[int64][]*recordedHTTPResponse     // taskID -> ring buffer
	byID     map[string]*recordedHTTPResponse      // req_id -> response
}

var globalHTTPWorkbench = newHTTPWorkbenchStore()

func newHTTPWorkbenchStore() *httpWorkbenchStore {
	return &httpWorkbenchStore{
		sessions: map[int64]map[string]*httpRoleSession{},
		history:  map[int64][]*recordedHTTPResponse{},
		byID:     map[string]*recordedHTTPResponse{},
	}
}

func normalizeSessionName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
		if b.Len() >= 32 {
			break
		}
	}
	return b.String()
}

func (st *httpWorkbenchStore) getOrCreateSessionLocked(taskID int64, name string) *httpRoleSession {
	if st.sessions[taskID] == nil {
		st.sessions[taskID] = map[string]*httpRoleSession{}
	}
	sess := st.sessions[taskID][name]
	if sess == nil {
		jar, _ := cookiejar.New(nil)
		sess = &httpRoleSession{
			Name:      name,
			Jar:       jar,
			Headers:   map[string]string{},
			UpdatedAt: time.Now().UTC(),
		}
		st.sessions[taskID][name] = sess
	}
	return sess
}

func (st *httpWorkbenchStore) setSession(taskID int64, name string, headers map[string]string, bearer string, cookieURL string, cookies map[string]string, reset bool) map[string]any {
	st.mu.Lock()
	defer st.mu.Unlock()
	if reset && st.sessions[taskID] != nil {
		delete(st.sessions[taskID], name)
	}
	sess := st.getOrCreateSessionLocked(taskID, name)
	if bearer = strings.TrimSpace(bearer); bearer != "" {
		if !strings.HasPrefix(strings.ToLower(bearer), "bearer ") {
			bearer = "Bearer " + bearer
		}
		sess.Headers["Authorization"] = bearer
	}
	for k, v := range headers {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if strings.TrimSpace(v) == "" {
			delete(sess.Headers, k)
		} else {
			sess.Headers[k] = v
		}
	}
	cookiesSet := 0
	if len(cookies) > 0 && strings.TrimSpace(cookieURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(cookieURL)); err == nil && u.Host != "" {
			var list []*http.Cookie
			for k, v := range cookies {
				if strings.TrimSpace(k) == "" {
					continue
				}
				list = append(list, &http.Cookie{Name: strings.TrimSpace(k), Value: v, Path: "/"})
				cookiesSet++
			}
			sess.Jar.SetCookies(u, list)
		}
	}
	sess.ConsecutiveAuthF = 0
	sess.UpdatedAt = time.Now().UTC()
	return summarizeSessionRedacted(sess, cookiesSet)
}

func summarizeSessionRedacted(sess *httpRoleSession, cookiesSet int) map[string]any {
	hdrMeta := map[string]string{}
	for k, v := range sess.Headers {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "auth") || strings.Contains(lk, "token") || strings.Contains(lk, "cookie") || strings.Contains(lk, "key") || strings.Contains(lk, "secret") {
			hdrMeta[k] = fmt.Sprintf("[set, %d chars]", len(v))
		} else {
			hdrMeta[k] = v
		}
	}
	out := map[string]any{
		"session":               sess.Name,
		"headers":               hdrMeta,
		"requests":              sess.Requests,
		"last_status":           sess.LastStatus,
		"consecutive_auth_fail": sess.ConsecutiveAuthF,
		"updated_at":            sess.UpdatedAt.Format(time.RFC3339),
	}
	if cookiesSet > 0 {
		out["cookies_seeded"] = cookiesSet
	}
	return out
}

func (st *httpWorkbenchStore) listSessions(taskID int64) []map[string]any {
	st.mu.Lock()
	defer st.mu.Unlock()
	m := st.sessions[taskID]
	if len(m) == 0 {
		return []map[string]any{}
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, n := range names {
		out = append(out, summarizeSessionRedacted(m[n], 0))
	}
	return out
}

func (st *httpWorkbenchStore) clearSession(taskID int64, name string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.sessions[taskID] == nil {
		return false
	}
	if name == "" || name == "*" || name == "all" {
		delete(st.sessions, taskID)
		return true
	}
	if _, ok := st.sessions[taskID][name]; !ok {
		return false
	}
	delete(st.sessions[taskID], name)
	return true
}

func (st *httpWorkbenchStore) recordResponse(r *recordedHTTPResponse) string {
	id := fmt.Sprintf("hr-%d", st.seq.Add(1))
	r.ID = id
	st.mu.Lock()
	defer st.mu.Unlock()
	ring := append(st.history[r.TaskID], r)
	if len(ring) > httpWorkbenchRingLimit {
		evicted := ring[0]
		delete(st.byID, evicted.ID)
		ring = ring[1:]
	}
	st.history[r.TaskID] = ring
	st.byID[id] = r
	return id
}

func (st *httpWorkbenchStore) lookupResponse(taskID int64, id string) *recordedHTTPResponse {
	st.mu.Lock()
	defer st.mu.Unlock()
	r := st.byID[strings.TrimSpace(id)]
	if r == nil {
		return nil
	}
	if taskID > 0 && r.TaskID > 0 && r.TaskID != taskID {
		return nil
	}
	return r
}

// --- Native HTTP execution routed through task's MITM/WARP capture proxy ----

func (s *Server) taskUserAgent(taskID int64) string {
	ua := requestpolicy.ResolveAssessmentUserAgent("")
	if s != nil && s.m != nil && taskID > 0 {
		if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok && t != nil {
			if suf := strings.TrimSpace(resolveTaskUASuffix(s.m.pg, t.Description)); suf != "" {
				ua += " " + suf
			}
		}
	}
	return ua
}

// applyWorkbenchBrowserHeaders fills the ordinary browser headers an agent
// request commonly omits. They are defaults only: explicit session/request
// headers always win.
func applyWorkbenchBrowserHeaders(req *http.Request) {
	if strings.TrimSpace(req.Header.Get("Accept")) == "" {
		req.Header.Set("Accept", "*/*")
	}
	if strings.TrimSpace(req.Header.Get("Accept-Language")) == "" {
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	}
}

func (s *Server) buildWorkbenchHTTPClient(taskID int64, jar http.CookieJar, followRedirects bool, timeout time.Duration) *http.Client {
	if timeout <= 0 || timeout > 60*time.Second {
		timeout = 20 * time.Second
	}
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   12 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	// Route through per-task jump/WARP proxy when present, else instance :8788 capture proxy.
	var proxyAddr, caPath string
	if s != nil && s.m != nil {
		if taskID > 0 {
			if addr, ca, ok := s.m.TaskProxy(taskID); ok && addr != "" {
				proxyAddr, caPath = addr, ca
			}
		}
		if proxyAddr == "" && s.m.TrafficEnabled() {
			proxyAddr = s.captureProxyURLForTask(taskID, false)
			caPath = s.m.ProxyCACert()
		}
	}
	if proxyAddr != "" {
		pStr := proxyAddr
		if !strings.Contains(pStr, "://") {
			pStr = "http://" + pStr
		}
		if pu, err := url.Parse(pStr); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if caPath != "" {
			if pemBytes, err := os.ReadFile(caPath); err == nil {
				pool, err := x509.SystemCertPool()
				if err != nil || pool == nil {
					pool = x509.NewCertPool()
				}
				if pool.AppendCertsFromPEM(pemBytes) {
					tlsCfg.RootCAs = pool
				}
			}
		}
		tr.TLSClientConfig = tlsCfg
	}
	if proxyAddr == "" {
		// Direct dial: validate the resolved address at connect time to close the
		// check-time / dial-time DNS-rebinding window. Proxied dials reach the
		// proxy, so redirect/initial URL checks remain the enforcement layer.
		tr.DialContext = netguard.ValidatingDialContext(nil)
	}

	client := &http.Client{
		Transport: tr,
		Jar:       jar,
		Timeout:   timeout,
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !followRedirects {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return fmt.Errorf("refusing more than 10 redirects")
		}
		if req.URL == nil || req.URL.Hostname() == "" {
			return fmt.Errorf("refusing redirect without a destination host")
		}
		scheme := strings.ToLower(req.URL.Scheme)
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("refusing redirect to unsupported scheme %q", req.URL.Scheme)
		}
		if req.URL.User != nil {
			return fmt.Errorf("refusing redirect with embedded credentials")
		}
		if len(via) > 0 && via[len(via)-1].URL != nil &&
			strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && scheme != "https" {
			return fmt.Errorf("refusing HTTPS to %s redirect downgrade", scheme)
		}
		return s.checkTaskURL(taskID, req.URL.String())
	}
	return client
}

func (s *Server) executeWorkbenchHTTP(ctx context.Context, taskID int64, reqIn struct {
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	JSONBody        json.RawMessage   `json:"json_body"`
	Session         string            `json:"session"`
	FollowRedirects bool              `json:"follow_redirects"`
	TimeoutSec      int               `json:"timeout_sec"`
	MaxBodyBytes    int               `json:"max_body_bytes"`
}) (map[string]any, error) {
	rawURL := strings.TrimSpace(reqIn.URL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("url must be a valid http:// or https:// URL")
	}
	if err := s.checkTaskURL(taskID, rawURL); err != nil {
		return nil, err
	}
	method := strings.ToUpper(strings.TrimSpace(reqIn.Method))
	if method == "" {
		method = http.MethodGet
	}

	var bodyBytes []byte
	defaultCT := ""
	if len(bytes.TrimSpace(reqIn.JSONBody)) > 0 && string(bytes.TrimSpace(reqIn.JSONBody)) != "null" {
		bodyBytes = bytes.TrimSpace(reqIn.JSONBody)
		defaultCT = "application/json"
	} else if reqIn.Body != "" {
		bodyBytes = []byte(reqIn.Body)
	}

	sessName := normalizeSessionName(reqIn.Session)
	var jar http.CookieJar
	sessHeaders := map[string]string{}
	if sessName != "" {
		globalHTTPWorkbench.mu.Lock()
		sess := globalHTTPWorkbench.getOrCreateSessionLocked(taskID, sessName)
		jar = sess.Jar
		for k, v := range sess.Headers {
			sessHeaders[k] = v
		}
		globalHTTPWorkbench.mu.Unlock()
	}

	timeout := time.Duration(reqIn.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	client := s.buildWorkbenchHTTPClient(taskID, jar, reqIn.FollowRedirects, timeout)

	var bodyReader io.Reader
	if len(bodyBytes) > 0 {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, err
	}
	// Apply session headers first, then per-request overrides.
	for k, v := range sessHeaders {
		httpReq.Header.Set(k, v)
	}
	if defaultCT != "" && httpReq.Header.Get("Content-Type") == "" {
		httpReq.Header.Set("Content-Type", defaultCT)
	}
	for k, v := range reqIn.Headers {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		if strings.EqualFold(k, "Host") {
			httpReq.Host = v
		} else {
			httpReq.Header.Set(k, v)
		}
	}
	applyWorkbenchBrowserHeaders(httpReq)
	if httpReq.Header.Get("User-Agent") == "" {
		httpReq.Header.Set("User-Agent", s.taskUserAgent(taskID))
	}

	t0 := time.Now()
	resp, err := client.Do(httpReq)
	durMs := time.Since(t0).Milliseconds()
	if err != nil {
		return nil, fmt.Errorf("http_request %s %s failed: %w", method, rawURL, err)
	}
	defer resp.Body.Close()

	maxRead := reqIn.MaxBodyBytes
	if maxRead <= 0 {
		maxRead = httpDefaultMaxRespBody
	}
	if maxRead > httpHardMaxRespBody {
		maxRead = httpHardMaxRespBody
	}
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, int64(maxRead+1)))
	truncated := len(respBytes) > maxRead
	if truncated {
		respBytes = respBytes[:maxRead]
	}
	sum := sha256.Sum256(respBytes)
	bodyHash := hex.EncodeToString(sum[:16])

	flatHeaders := map[string]string{}
	var setCookieNames []string
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Set-Cookie") {
			for _, sc := range vals {
				if eq := strings.IndexByte(sc, '='); eq > 0 {
					setCookieNames = append(setCookieNames, strings.TrimSpace(sc[:eq]))
				}
			}
		}
		flatHeaders[k] = strings.Join(vals, ", ")
	}
	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	// Update named session circuit breaker state.
	sessionWarning := ""
	if sessName != "" {
		globalHTTPWorkbench.mu.Lock()
		sess := globalHTTPWorkbench.getOrCreateSessionLocked(taskID, sessName)
		sess.Requests++
		sess.LastStatus = resp.StatusCode
		sess.UpdatedAt = time.Now().UTC()
		if sessName != "anon" && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			sess.ConsecutiveAuthF++
			if sess.ConsecutiveAuthF >= httpAuthFailTripCount {
				sessionWarning = fmt.Sprintf("session %q hit %d consecutive %d responses; auth token/cookie may be expired — refresh before trusting negative IDOR/BOLA conclusions",
					sessName, sess.ConsecutiveAuthF, resp.StatusCode)
			}
		} else if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			sess.ConsecutiveAuthF = 0
		}
		globalHTTPWorkbench.mu.Unlock()
	}

	bodyStr := string(respBytes)
	rec := &recordedHTTPResponse{
		TaskID:      taskID,
		Session:     sessName,
		Method:      method,
		URL:         rawURL,
		FinalURL:    finalURL,
		Status:      resp.StatusCode,
		DurationMs:  durMs,
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     flatHeaders,
		Body:        bodyStr,
		BodyBytes:   len(respBytes),
		SHA256:      bodyHash,
		CapturedAt:  time.Now().UTC(),
	}
	reqID := globalHTTPWorkbench.recordResponse(rec)

	injSignals := agent.DetectPromptInjection(bodyStr)
	wrappedBody := agent.WrapUntrustedTargetData("http_request:"+rawURL, bodyStr)

	out := map[string]any{
		"req_id":            reqID,
		"method":            method,
		"url":               rawURL,
		"final_url":         finalURL,
		"status":            resp.StatusCode,
		"duration_ms":       durMs,
		"content_type":      rec.ContentType,
		"body_bytes":        len(respBytes),
		"truncated":         truncated,
		"sha256":            bodyHash,
		"redirect_location": resp.Header.Get("Location"),
		"headers":           flatHeaders,
		"body":              wrappedBody,
	}
	if sessName != "" {
		out["session"] = sessName
	}
	if len(setCookieNames) > 0 {
		out["set_cookie_names"] = setCookieNames
	}
	if sessionWarning != "" {
		out["session_warning"] = sessionWarning
	}
	if len(injSignals) > 0 {
		out["injection_signals"] = injSignals
	}
	return out, nil
}

// --- Structured BOLA / IDOR / Authz Differential Engine ---------------------

func (s *Server) resolveDiffTarget(taskID int64, ref string) (*recordedHTTPResponse, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("empty response id")
	}
	if r := globalHTTPWorkbench.lookupResponse(taskID, ref); r != nil {
		return r, nil
	}
	// Fallback: resolve captured traffic_id directly from Obsidra's recording proxy.
	if s != nil && s.m != nil && s.m.Traffic() != nil {
		reqRaw, respRaw, err := s.m.Traffic().Get(ref)
		if err == nil && len(respRaw) > 0 {
			parsedResp, perr := http.ReadResponse(bufio.NewReader(strings.NewReader(respRaw)), nil)
			if perr == nil {
				defer parsedResp.Body.Close()
				bodyBytes, _ := io.ReadAll(io.LimitReader(parsedResp.Body, httpHardMaxRespBody))
				hdrs := map[string]string{}
				for k, v := range parsedResp.Header {
					hdrs[k] = strings.Join(v, ", ")
				}
				sum := sha256.Sum256(bodyBytes)
				method, rawURL := "", ""
				if parsedReq, rerr := http.ReadRequest(bufio.NewReader(strings.NewReader(reqRaw))); rerr == nil {
					method = parsedReq.Method
					rawURL = parsedReq.URL.String()
					_ = parsedReq.Body.Close()
				}
				return &recordedHTTPResponse{
					ID:          ref,
					TaskID:      taskID,
					Method:      method,
					URL:         rawURL,
					Status:      parsedResp.StatusCode,
					ContentType: parsedResp.Header.Get("Content-Type"),
					Headers:     hdrs,
					Body:        string(bodyBytes),
					BodyBytes:   len(bodyBytes),
					SHA256:      hex.EncodeToString(sum[:16]),
				}, nil
			}
		}
	}
	return nil, fmt.Errorf("response %q not found (pass an hr-N req_id from http_request or a traffic_id from traffic_search)", ref)
}

func flattenJSONFields(prefix string, v any, out map[string]string, maxFields int) {
	if len(out) >= maxFields {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			flattenJSONFields(next, x[k], out, maxFields)
		}
	case []any:
		out[prefix+".length"] = strconv.Itoa(len(x))
		for i := 0; i < len(x) && i < 3; i++ {
			flattenJSONFields(fmt.Sprintf("%s[%d]", prefix, i), x[i], out, maxFields)
		}
	default:
		val := fmt.Sprint(x)
		if len(val) > 160 {
			val = val[:160] + "..."
		}
		out[prefix] = val
	}
}

func computeStructuredResponseDiff(a, b *recordedHTTPResponse) map[string]any {
	ignoreHeaders := map[string]bool{
		"date": true, "etag": true, "cf-ray": true, "x-request-id": true,
		"x-amzn-requestid": true, "x-trace-id": true, "age": true, "content-length": true,
	}
	hdrDiffs := map[string]map[string]string{}
	seenH := map[string]bool{}
	normA, normB := map[string]string{}, map[string]string{}
	for k, v := range a.Headers {
		lk := strings.ToLower(k)
		normA[lk] = v
		seenH[lk] = true
	}
	for k, v := range b.Headers {
		lk := strings.ToLower(k)
		normB[lk] = v
		seenH[lk] = true
	}
	for lk := range seenH {
		if ignoreHeaders[lk] {
			continue
		}
		va, vb := normA[lk], normB[lk]
		if va != vb {
			hdrDiffs[lk] = map[string]string{"a": va, "b": vb}
		}
	}

	out := map[string]any{
		"id_a":           a.ID,
		"id_b":           b.ID,
		"session_a":      a.Session,
		"session_b":      b.Session,
		"status_a":       a.Status,
		"status_b":       b.Status,
		"status_changed": a.Status != b.Status,
		"bytes_a":        a.BodyBytes,
		"bytes_b":        b.BodyBytes,
		"size_delta":     b.BodyBytes - a.BodyBytes,
		"same_sha256":    a.SHA256 != "" && a.SHA256 == b.SHA256,
		"header_diffs":   hdrDiffs,
	}

	// Attempt deep JSON comparison first.
	var ja, jb any
	if json.Unmarshal([]byte(a.Body), &ja) == nil && json.Unmarshal([]byte(b.Body), &jb) == nil {
		fa, fb := map[string]string{}, map[string]string{}
		flattenJSONFields("", ja, fa, 120)
		flattenJSONFields("", jb, fb, 120)
		var onlyA, onlyB []string
		changed := map[string]map[string]string{}
		shared := 0
		changedCount := 0
		allChangedMasked := true
		for k, va := range fa {
			if vb, ok := fb[k]; !ok {
				onlyA = append(onlyA, k)
			} else {
				shared++
				if va != vb {
					changedCount++
					if !isMaskedDiffValue(vb) {
						allChangedMasked = false
					}
					if len(changed) < 30 {
						changed[k] = map[string]string{"a": va, "b": vb}
					}
				}
			}
		}
		for k := range fb {
			if _, ok := fa[k]; !ok {
				onlyB = append(onlyB, k)
			}
		}
		sort.Strings(onlyA)
		sort.Strings(onlyB)
		totalKeys := shared + len(onlyA) + len(onlyB)
		sim := 0.0
		if totalKeys > 0 {
			sim = float64(shared) / float64(totalKeys)
		}
		out["format"] = "json"
		out["json_only_in_a"] = onlyA
		out["json_only_in_b"] = onlyB
		out["json_changed_fields"] = changed
		out["json_schema_similarity"] = float64(int(sim*100)) / 100.0
		out["authz_signal"] = classifyAuthzDiffSignal(a, b, sim, changedCount)
		out["semantic_verdict"] = classifySemanticDiff(a, b, semanticDiffFacts{
			format:           "json",
			jsonSim:          sim,
			changedCount:     changedCount,
			allChangedMasked: changedCount > 0 && allChangedMasked,
			onlyBCount:       len(onlyB),
		})
		addSemanticPivotGuidance(out)
		return out
	}

	// Plain-text / HTML line delta summary.
	setA := map[string]bool{}
	setB := map[string]bool{}
	for _, l := range strings.Split(a.Body, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			setA[t] = true
		}
	}
	for _, l := range strings.Split(b.Body, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			setB[t] = true
		}
	}
	var uniqueA, uniqueB []string
	for l := range setA {
		if !setB[l] && len(uniqueA) < 15 {
			if len(l) > 160 {
				l = l[:160] + "..."
			}
			uniqueA = append(uniqueA, l)
		}
	}
	for l := range setB {
		if !setA[l] && len(uniqueB) < 15 {
			if len(l) > 160 {
				l = l[:160] + "..."
			}
			uniqueB = append(uniqueB, l)
		}
	}
	sort.Strings(uniqueA)
	sort.Strings(uniqueB)
	out["format"] = "text"
	out["text_only_in_a"] = uniqueA
	out["text_only_in_b"] = uniqueB
	out["authz_signal"] = classifyAuthzDiffSignal(a, b, 0, len(uniqueA)+len(uniqueB))
	out["semantic_verdict"] = classifySemanticDiff(a, b, semanticDiffFacts{
		format:     "text",
		onlyBCount: len(uniqueB),
	})
	addSemanticPivotGuidance(out)
	return out
}

func classifyAuthzDiffSignal(a, b *recordedHTTPResponse, jsonSim float64, changedFields int) string {
	if a.Status == b.Status && a.SHA256 == b.SHA256 {
		if a.Status >= 200 && a.Status < 300 && a.Session != b.Session && a.Session != "" && b.Session != "" {
			return "IDENTICAL_2XX_ACROSS_DIFFERENT_SESSIONS_CHECK_BOLA"
		}
		return "IDENTICAL_RESPONSE"
	}
	if a.Status >= 200 && a.Status < 300 && (b.Status == 401 || b.Status == 403 || b.Status == 404) {
		return "B_DENIED_OR_NOT_FOUND"
	}
	if b.Status >= 200 && b.Status < 300 && (a.Status == 401 || a.Status == 403 || a.Status == 404) {
		return "A_DENIED_B_SUCCEEDED"
	}
	if a.Status >= 200 && a.Status < 300 && b.Status >= 200 && b.Status < 300 && jsonSim >= 0.7 && changedFields > 0 {
		return "BOTH_2XX_SAME_SCHEMA_DIFFERENT_DATA_CHECK_BOLA"
	}
	return "DIFFERENT_RESPONSES"
}

// addSemanticPivotGuidance turns a kill-shaped semantic verdict into the
// outcome signature and dimensions to pivot on next. It is deliberately a
// pure mapping: diff_responses observes, the planner decides.
func addSemanticPivotGuidance(out map[string]any) {
	verdict, _ := out["semantic_verdict"].(string)
	signature, dimensions, skipSimilar := semanticPivotForVerdict(verdict)
	if signature == "" {
		return
	}
	out["kill_signature"] = signature
	out["pivot_dimensions"] = dimensions
	out["skip_similar"] = skipSimilar
}

func semanticPivotForVerdict(verdict string) (string, []string, bool) {
	switch verdict {
	case "DENIED_B":
		return "authorization_holds", []string{"api_version", "parser", "role", "tenant"}, false
	case "EMPTY_B":
		return "empty_response", []string{"api_version", "property", "parser"}, true
	case "SPA_SHELL_B":
		return "spa_shell", []string{"parser", "api_version"}, true
	case "MASKED_B":
		return "masked_data", []string{"api_version", "role", "property"}, false
	case "ECHO_B":
		return "own_data_echo", []string{"object_type", "property", "role"}, false
	case "IDENTICAL":
		return "same_response", []string{"object_type", "tenant", "role", "api_version"}, false
	}
	return "", nil, false
}

type semanticDiffFacts struct {
	format           string
	jsonSim          float64
	changedCount     int
	allChangedMasked bool
	onlyBCount       int
}

// classifySemanticDiff returns a conservative HACKBOT-style verdict alongside
// the older authz_signal. The only values that sound conclusive are the ones
// the two bodies themselves prove (identical/empty/denied/masked/echo/SPA
// shell). A same-schema data difference is still only CROSSED_CANDIDATE: the
// pair alone cannot distinguish a crossing from public-by-design data.
func classifySemanticDiff(a, b *recordedHTTPResponse, facts semanticDiffFacts) string {
	if a == nil || b == nil {
		return "DIFFERENT"
	}
	aOK := a.Status >= 200 && a.Status < 300
	bOK := b.Status >= 200 && b.Status < 300
	if a.Status == b.Status && ((a.SHA256 != "" && a.SHA256 == b.SHA256) || strings.TrimSpace(a.Body) == strings.TrimSpace(b.Body)) {
		return "IDENTICAL"
	}
	if aOK && (b.Status == 401 || b.Status == 403 || b.Status == 404) {
		return "DENIED_B"
	}
	if bOK && (a.Status == 401 || a.Status == 403 || a.Status == 404) {
		return "CROSSED_CANDIDATE"
	}
	if bOK {
		trimmed := strings.TrimSpace(b.Body)
		if trimmed == "" || trimmed == "{}" || trimmed == "[]" || trimmed == "null" {
			return "EMPTY_B"
		}
	}
	if bOK && isSPAShellBody(b) {
		return "SPA_SHELL_B"
	}
	if facts.format == "json" && aOK && bOK && facts.jsonSim >= 0.7 && facts.changedCount > 0 && facts.allChangedMasked {
		return "MASKED_B"
	}
	if aOK && bOK && facts.onlyBCount == 0 && (facts.format == "text" || facts.changedCount == 0) {
		return "ECHO_B"
	}
	if aOK && bOK && facts.format == "json" && facts.jsonSim >= 0.7 && facts.changedCount > 0 {
		return "CROSSED_CANDIDATE"
	}
	return "DIFFERENT"
}

func isMaskedDiffValue(v string) bool {
	v = strings.TrimSpace(strings.ToLower(v))
	switch v {
	case "", "<nil>", "null", "[redacted]", "redacted", "***", "•••", "…", "...":
		return true
	}
	return strings.Contains(v, "***") || strings.Contains(v, "[redacted]") || strings.Contains(v, "••")
}

func isSPAShellBody(r *recordedHTTPResponse) bool {
	if r == nil {
		return false
	}
	body := strings.ToLower(r.Body)
	if !strings.Contains(body, "<script") {
		return false
	}
	markers := 0
	for _, marker := range []string{
		`id="root"`, `id='root'`, `id="app"`, `id='app'`, `id="__next"`,
		`__next_data__`, `__next_f.push`, `__nuxt__`, `ng-app`, `data-reactroot`,
	} {
		if strings.Contains(body, marker) {
			markers++
		}
	}
	if markers == 0 {
		return false
	}
	ct := strings.ToLower(r.ContentType)
	return ct == "" || strings.Contains(ct, "text/html")
}

// --- CoreTool Definitions & Seeding -----------------------------------------

// cookiesFromBrowserStorageState turns a browser storage-state payload
// (Playwright interchange shape: cookies + origins/localStorage) into what
// http_session set needs: a cookie name→value map and the base URL the jar
// should be scoped to. It also returns localStorage key NAMES only (never
// values) so the caller can tell the worker a token store exists without
// leaking secrets. Pure function so the mapping is unit-testable.
func cookiesFromBrowserStorageState(state []byte) (cookies map[string]string, cookieURL string, localKeys []string, err error) {
	var parsed struct {
		Cookies []map[string]any `json:"cookies"`
		Origins []struct {
			Origin       string `json:"origin"`
			LocalStorage []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"localStorage"`
		} `json:"origins"`
	}
	if err := json.Unmarshal(state, &parsed); err != nil {
		return nil, "", nil, fmt.Errorf("browser storage state is not valid JSON: %v", err)
	}
	cookies = make(map[string]string, len(parsed.Cookies))
	hostCounts := map[string]int{}
	for _, c := range parsed.Cookies {
		name, _ := c["name"].(string)
		value, _ := c["value"].(string)
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		cookies[name] = value
		if domain, _ := c["domain"].(string); strings.TrimSpace(domain) != "" {
			hostCounts[strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), ".")]++
		}
	}
	bestHost, bestCount := "", 0
	for host, n := range hostCounts {
		if n > bestCount || (n == bestCount && host < bestHost) {
			bestHost, bestCount = host, n
		}
	}
	if bestHost != "" {
		cookieURL = "https://" + bestHost
	} else if len(parsed.Origins) > 0 && strings.TrimSpace(parsed.Origins[0].Origin) != "" {
		cookieURL = strings.TrimSpace(parsed.Origins[0].Origin)
	}
	seenKey := map[string]bool{}
	for _, o := range parsed.Origins {
		for _, it := range o.LocalStorage {
			name := strings.TrimSpace(it.Name)
			if name != "" && !seenKey[name] {
				seenKey[name] = true
				localKeys = append(localKeys, name)
			}
		}
	}
	sort.Strings(localKeys)
	return cookies, cookieURL, localKeys, nil
}

func (s *Server) toolHTTPSession() actool.CoreTool {
	return wrTool(httpSessionToolName,
		"Manage named multi-role HTTP session jars for this task (e.g. 'user_a', 'user_b', 'admin', 'anon') used by http_request. Automatically persists RFC 6265 cookies and auth headers per role and tracks consecutive 401/403 responses to detect expired sessions. "+
			"action=import_from_browser copies the cookies of the task's live browser_session lease (default: the task's current lease, or pass lease_id) into the named jar so http_request, AuthMatrix, race_probe and the authz sweep can replay what the browser logged in as; localStorage key names are reported (never values) but not imported.",
		objSchema(map[string]any{
			"action":     map[string]any{"type": "string", "enum": []string{"set", "list", "clear", "import_from_browser"}, "description": "set: create/update a named session jar; list: show active sessions (redacted); clear: reset one or all sessions; import_from_browser: copy cookies from the task's live browser_session lease into the named jar"},
			"session":    strParam("role/session name (e.g. user_a, user_b, admin, anon)"),
			"bearer":     strParam("for set: optional Bearer token (auto-prefixed with 'Bearer ')"),
			"headers":    map[string]any{"type": "object", "description": "for set: persistent headers map (e.g. X-API-Key, X-CSRF-Token, Origin)"},
			"cookie_url": strParam("for set: base URL to scope seeded cookies to (e.g. https://app.example.com)"),
			"cookies":    map[string]any{"type": "object", "description": "for set: map of cookie_name -> cookie_value to seed into the session jar"},
			"reset":      map[string]any{"type": "boolean", "description": "for set: wipe previous cookies/headers on this session before applying new values"},
			"lease_id":   map[string]any{"type": "integer", "description": "for import_from_browser: optional browser lease id (default: the task's current live lease)"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action    string            `json:"action"`
				Session   string            `json:"session"`
				Bearer    string            `json:"bearer"`
				Headers   map[string]string `json:"headers"`
				CookieURL string            `json:"cookie_url"`
				Cookies   map[string]string `json:"cookies"`
				Reset     bool              `json:"reset"`
				LeaseID   int64             `json:"lease_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
			}
			taskID := runctx.From(ctx).TaskID
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "set":
				name := normalizeSessionName(a.Session)
				if name == "" {
					return actool.Errorf("session name is required (e.g. user_a, user_b, admin)"), nil
				}
				res := globalHTTPWorkbench.setSession(taskID, name, a.Headers, a.Bearer, a.CookieURL, a.Cookies, a.Reset)
				b, _ := json.Marshal(res)
				return actool.Text(string(b)), nil
			case "list":
				b, _ := json.Marshal(map[string]any{"sessions": globalHTTPWorkbench.listSessions(taskID)})
				return actool.Text(string(b)), nil
			case "clear":
				cleared := globalHTTPWorkbench.clearSession(taskID, normalizeSessionName(a.Session))
				b, _ := json.Marshal(map[string]any{"cleared": cleared, "session": a.Session})
				return actool.Text(string(b)), nil
			case "import_from_browser":
				name := normalizeSessionName(a.Session)
				if name == "" {
					return actool.Errorf("session name is required (e.g. user_a, user_b, admin)"), nil
				}
				if s == nil || s.m == nil {
					return actool.Errorf("http_session import_from_browser is unavailable"), nil
				}
				stack := s.m.browserSessionStackOf()
				if stack == nil {
					return actool.Errorf("http_session import_from_browser: the browser session stack is unavailable"), nil
				}
				runInfo := runctx.From(ctx)
				row, fail, ok := s.browserSessionResolveLease("status", runInfo, a.LeaseID)
				if !ok {
					return fail, nil
				}
				session, openFail, opened := s.browserSessionOpenForAction(ctx, "http_session import_from_browser", row, stack)
				if !opened {
					return openFail, nil
				}
				state, serr := session.StorageState(ctx)
				if serr != nil {
					msg := "the browser session has no storage state to import"
					if errors.Is(serr, browser.ErrStorageStateUnsupported) {
						msg = "this browser engine does not expose its storage state; use http_session set with cookies copied from the login response instead"
					}
					return actool.Errorf("http_session import_from_browser: " + msg), nil
				}
				cookies, cookieURL, localKeys, cerr := cookiesFromBrowserStorageState(state)
				if cerr != nil {
					return actool.Errorf("http_session import_from_browser: " + cerr.Error()), nil
				}
				if len(cookies) == 0 {
					return actool.Errorf("http_session import_from_browser: the browser session has no cookies yet; log in through the browser first"), nil
				}
				if cookieURL == "" {
					return actool.Errorf("http_session import_from_browser: the browser storage state names no cookie domain to scope the jar to"), nil
				}
				res := globalHTTPWorkbench.setSession(taskID, name, nil, "", cookieURL, cookies, a.Reset)
				res["imported_from_browser"] = true
				res["cookies_imported"] = len(cookies)
				res["cookie_url"] = cookieURL
				if len(localKeys) > 0 {
					res["local_storage_keys"] = localKeys
				}
				b, _ := json.Marshal(res)
				return actool.Text(string(b)), nil
			default:
				return actool.Errorf("action must be one of set, list, clear, import_from_browser"), nil
			}
		})
}

func (s *Server) toolHTTPRequest() actool.CoreTool {
	return wrTool(httpRequestToolName,
		"Native Go HTTP client routed automatically through this task's MITM capture proxy / HackerOne WARP Gateway with zero shell-quoting or Python syntax errors. Supports named multi-role session jars (session='user_a'|'user_b'|'admin'|'anon'), disables auto-redirects by default (preserving 302 OAuth Location headers), wraps target bodies in <UNTRUSTED_TARGET_DATA> with prompt-injection detection, and returns a req_id (hr-N) you can pass directly into diff_responses.",
		objSchema(map[string]any{
			"method":           strParam("HTTP method (default GET: GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD)"),
			"url":              strParam("Full http:// or https:// URL"),
			"headers":          map[string]any{"type": "object", "description": "Optional request headers (overrides session defaults)"},
			"body":             strParam("Optional raw string request body"),
			"json_body":        map[string]any{"description": "Optional JSON object/array body (sets Content-Type: application/json automatically)"},
			"session":          strParam("Optional named session jar from http_session (e.g. user_a, user_b, admin, anon); cookies persist automatically"),
			"follow_redirects": map[string]any{"type": "boolean", "description": "Follow 3xx redirects (default false so 302 Location headers are visible)"},
			"timeout_sec":      map[string]any{"type": "integer", "description": "Request timeout in seconds (default 20, max 60)"},
			"max_body_bytes":   map[string]any{"type": "integer", "description": "Max response body bytes returned (default 32768, max 262144)"},
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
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
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
			}
			taskID := runctx.From(ctx).TaskID
			res, err := s.executeWorkbenchHTTP(ctx, taskID, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(res)
			return actool.Text(string(b)), nil
		})
}

func (s *Server) toolDiffResponses() actool.CoreTool {
	return roTool(diffResponsesToolName,
		"Structured differential analyzer for BOLA, IDOR, auth bypass, and state-machine proof. Compares two responses (either hr-N req_ids from http_request or captured traffic_ids from traffic_search) and returns status/size/header diffs, deep JSON field-level diffs, schema similarity, a deterministic authz_signal, and a conservative semantic_verdict (IDENTICAL, EMPTY_B, DENIED_B, SPA_SHELL_B, MASKED_B, ECHO_B, CROSSED_CANDIDATE, or DIFFERENT), plus kill_signature/pivot_dimensions/skip_similar for kill-shaped verdicts. CROSSED_CANDIDATE is a lead requiring baselines/crossing/negative controls, never proof by itself.",
		objSchema(map[string]any{
			"id_a": strParam("Baseline / owner response id (hr-N from http_request or traffic_id from traffic_search)"),
			"id_b": strParam("Cross-account / unauthenticated / mutated response id (hr-N or traffic_id)"),
		}, "id_a", "id_b"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IDA string `json:"id_a"`
				IDB string `json:"id_b"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
			}
			taskID := runctx.From(ctx).TaskID
			respA, err := s.resolveDiffTarget(taskID, a.IDA)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			respB, err := s.resolveDiffTarget(taskID, a.IDB)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			diff := computeStructuredResponseDiff(respA, respB)
			b, _ := json.Marshal(diff)
			return actool.Text(string(b)), nil
		})
}

func (s *Server) seedHTTPWorkbenchTools() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	agents := json.RawMessage(`["auto","worker","planner","triager","pentest","mobile_pentest"]`)
	tools := []actool.CoreTool{s.toolHTTPRequest(), s.toolHTTPSession(), s.toolDiffResponses()}
	names := make([]string, 0, len(tools))
	for _, tl := range tools {
		schema, _ := json.Marshal(tl.InputSchema())
		if err := s.m.pg.SeedTool(tl.Name(), tl.Description(), schema, agents); err != nil {
			log.Printf("[http-workbench] seed %s failed: %v", tl.Name(), err)
			continue
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET deferred=false WHERE key=$1 AND system=true`, tl.Name()); err != nil {
			log.Printf("[http-workbench] un-defer %s failed: %v", tl.Name(), err)
		}
		names = append(names, tl.Name())
	}
	const flag = "http_workbench_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v != "true" && len(names) > 0 {
		for _, k := range []string{"auto", "worker", "planner", "triager", "pentest", mobilePentestAgentKey} {
			_ = s.m.pg.AddAgentToToolBinding(k, names)
		}
		_ = s.m.pg.SetSetting(flag, "true")
	}
}
