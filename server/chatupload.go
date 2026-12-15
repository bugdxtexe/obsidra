package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/netguard"
)

// maxChatUpload caps a single chat-attachment upload request (memory + spill).
const maxChatUpload = 512 << 20 // 512 MiB (261 MiB APKs are routine for mobile tests)

// chatUploadCheckURL and chatUploadDialContext are package seams around netguard
// (overridden by tests that need to reach an httptest loopback server). Production
// uses the deterministic egress guard: URL checks before the request, again for
// every redirect hop, and a validating dialer that closes the DNS-rebinding gap.
var (
	chatUploadCheckURL     = netguard.CheckURL
	chatUploadDialContext  = netguard.ValidatingDialContext(nil)
	chatUploadRedirectHops = 5
)

// safeChatID guards the {id} path segment against traversal — task ids are numeric,
// session ids are alnum/_/- ; anything with "/" or ".." is rejected.
var safeChatID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// chatAttachment is one uploaded file as the frontend + agent see it. Path is relative
// to the chat's working dir (e.g. "uploads/report.txt"), which is the agent's CWD, so
// it can Read/Bash the file directly; Name/Size drive the UI card.
type chatAttachment struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	// Abs is the absolute path on disk (m.dir is already absolute). When staging before task creation (scope=staging) the frontend
	// uses it to write the prompt into the description; task/session go through composeAgentMessage, which joins paths on the backend and does not rely on this field.
	Abs string `json:"abs,omitempty"`
}

// chatUpload implements method-1 file support: it saves one or more files into a chat's
// working dir under uploads/, so the agent opens them with its existing Read/Bash tools
// and the sent message carries their paths. No LLM-layer change, no multimodal.
//
// POST /api/chat/upload?scope=task|session|staging&id=<id>, multipart field "file"
// (repeatable). Returns {attachments:[{name,path,size,abs}]}. Target dir mirrors the
// agent CWD layout:
//
//	scope=task    → <workDir>/tasks/<id>/uploads/
//	scope=session → <workDir>/sessions/<id>/uploads/
//	scope=staging → <workDir>/drafts/<id>/uploads/   (staged before task creation: the task has no ID yet,
//	                so files land here first and the frontend writes the returned abs path into the task description)
func (s *Server) chatUpload(w http.ResponseWriter, r *http.Request) {
	var sub string
	taskScoped := false
	switch r.URL.Query().Get("scope") {
	case "task":
		sub = "tasks"
		taskScoped = true
	case "session":
		sub = "sessions"
	case "staging":
		sub = "drafts"
	default:
		writeErr(w, 400, "scope must be task / session / staging")
		return
	}
	id := r.URL.Query().Get("id")
	if !safeChatID.MatchString(id) {
		writeErr(w, 400, "invalid id")
		return
	}
	if taskScoped {
		if s.m.ResolveTask(id) == nil {
			writeErr(w, 404, "task not found")
			return
		}
		if !s.engine.beginTaskOperation(id) {
			writeErr(w, http.StatusConflict, "the task is being deleted, cannot upload attachments")
			return
		}
		defer s.engine.decInflight(id)
	}
	dir := filepath.Join(s.m.dir, sub, id, "uploads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		writeErr(w, 500, "failed to create directory: "+err.Error())
		return
	}
	// Copy/paste path: the same endpoint also accepts a small JSON body
	// {"url": "https://..."} or {"path": "/app/data/..."} so an artifact already
	// reachable by the panel (or on the server) can be attached without a slow
	// browser upload through a remote tunnel.
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "application/json") {
		s.chatImportLink(w, r, dir)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxChatUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse the upload or the size limit was exceeded: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing uploaded file (form field file)")
		return
	}
	out := make([]chatAttachment, 0, len(files))
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		dest := uniqueUploadPath(dir, name)
		if err := saveUpload(hdr, dest); err != nil {
			writeErr(w, 500, "save failed: "+err.Error())
			return
		}
		base := filepath.Base(dest)
		out = append(out, chatAttachment{Name: base, Path: "uploads/" + base, Size: hdr.Size, Abs: dest})
	}
	writeJSON(w, 200, map[string]any{"attachments": out})
}

// chatImportLink stages one attachment from a pasted URL or an absolute server
// path (inside the Obsidra data dir). It is reached through POST /api/chat/upload
// with a JSON body, so the browser can attach artifacts that are already
// reachable on the server without uploading them over the remote tunnel.
func (s *Server) chatImportLink(w http.ResponseWriter, r *http.Request, uploadDir string) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		URL  string `json:"url"`
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON body: "+err.Error())
		return
	}
	req.URL = strings.TrimSpace(req.URL)
	req.Path = strings.TrimSpace(req.Path)
	if (req.URL == "") == (req.Path == "") {
		writeErr(w, 400, "provide exactly one of url or path")
		return
	}
	var dest string
	var size int64
	var err error
	if req.URL != "" {
		dest, size, err = downloadAttachmentFromURL(r.Context(), uploadDir, req.URL, maxChatUpload)
	} else {
		dest, size, err = copyAttachmentFromPath(s.m.dir, uploadDir, req.Path, maxChatUpload)
	}
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	base := filepath.Base(dest)
	writeJSON(w, 200, map[string]any{"attachments": []chatAttachment{{
		Name: base, Path: "uploads/" + base, Size: size, Abs: dest,
	}}})
}

// uploadBaseName validates a filename derived from a URL or server path.
func uploadBaseName(raw string) string {
	name := filepath.Base(raw)
	if name == "" || name == "." || name == ".." || name == string(filepath.Separator) || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return ""
	}
	return name
}

// chatImportRoot is the only server-side subtree copyAttachmentFromPath may read.
// Keeping imports separate from the rest of the data dir means .keys, transcripts,
// task/session workdirs, traffic, evidence and data/protected are never reachable
// through the attachment-import endpoint even if the caller has a valid session.
func chatImportRoot(dataDir string) string {
	return filepath.Join(dataDir, "imports")
}

// resolveChatImportPath resolves a pasted absolute server path with symlinks
// resolved, rejects anything whose real target is outside <dataDir>/imports, and
// requires the real target itself to be a regular file.
func resolveChatImportPath(dataDir, rawPath string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(rawPath))
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("path must be an absolute server path inside the Obsidra import directory (%s)", chatImportRoot(dataDir))
	}
	root, err := filepath.EvalSymlinks(chatImportRoot(dataDir))
	if err != nil {
		return "", fmt.Errorf("import directory %s is unavailable: %v", chatImportRoot(dataDir), err)
	}
	resolved, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", fmt.Errorf("cannot read server path: %v", err)
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path must be inside the Obsidra import directory (%s)", chatImportRoot(dataDir))
	}
	if rel == "." {
		return "", fmt.Errorf("server path is not a regular file")
	}
	fi, err := os.Lstat(resolved)
	if err != nil {
		return "", fmt.Errorf("cannot read server path: %v", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("server path is not a regular file")
	}
	return resolved, nil
}

// copyAttachmentFromPath copies a regular file inside <dataDir>/imports into uploadDir.
func copyAttachmentFromPath(dataDir, uploadDir, rawPath string, limit int64) (string, int64, error) {
	resolved, err := resolveChatImportPath(dataDir, rawPath)
	if err != nil {
		return "", 0, err
	}
	fi, err := os.Lstat(resolved)
	if err != nil {
		return "", 0, fmt.Errorf("cannot read server path: %v", err)
	}
	if fi.Size() > limit {
		return "", 0, fmt.Errorf("file is %s; upload limit is %s", humanBytes(fi.Size()), humanBytes(limit))
	}
	name := uploadBaseName(resolved)
	if name == "" {
		return "", 0, fmt.Errorf("server path has no usable filename")
	}
	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		return "", 0, err
	}
	dest := uniqueUploadPath(uploadDir, name)
	src, err := os.Open(resolved)
	if err != nil {
		return "", 0, err
	}
	defer src.Close()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", 0, err
	}
	n, copyErr := io.Copy(out, io.LimitReader(src, limit+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dest)
		return "", 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dest)
		return "", 0, closeErr
	}
	if n > limit {
		_ = os.Remove(dest)
		return "", 0, fmt.Errorf("file exceeds upload limit of %s", humanBytes(limit))
	}
	return dest, n, nil
}

// downloadAttachmentFromURL fetches an http(s) URL server-side into uploadDir.
// Egress is guarded by netguard: blocked hosts/IPs (loopback, private, link-local,
// metadata) are refused before the request, every redirect hop is re-validated,
// and the dialer validates the resolved address so DNS rebinding cannot reach an
// internal target. Size is streamed-capped and the whole request is time-bounded.
func downloadAttachmentFromURL(ctx context.Context, uploadDir, rawURL string, limit int64) (string, int64, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", 0, fmt.Errorf("URL must start with http:// or https://")
	}
	if err := chatUploadCheckURL(rawURL); err != nil {
		return "", 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", 0, fmt.Errorf("invalid URL: %v", err)
	}
	transport := &http.Transport{
		// Do not honor HTTP(S)_PROXY here: a proxy dial would bypass the
		// validating dialer, so this fetch always dials directly through netguard.
		Proxy:                 nil,
		DialContext:           chatUploadDialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	client := &http.Client{
		Timeout:   10 * time.Minute,
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) >= chatUploadRedirectHops {
				return fmt.Errorf("too many redirects")
			}
			return chatUploadCheckURL(next.URL.String())
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("download failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}
	name := ""
	if resp.Request != nil && resp.Request.URL != nil {
		name = uploadBaseName(resp.Request.URL.Path)
	}
	if name == "" {
		name = "attachment"
	}
	if err := os.MkdirAll(uploadDir, 0o755); err != nil {
		return "", 0, err
	}
	dest := uniqueUploadPath(uploadDir, name)
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", 0, err
	}
	n, copyErr := io.Copy(out, io.LimitReader(resp.Body, limit+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dest)
		return "", 0, fmt.Errorf("download failed: %v", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(dest)
		return "", 0, closeErr
	}
	if n > limit {
		_ = os.Remove(dest)
		return "", 0, fmt.Errorf("file exceeds upload limit of %s", humanBytes(limit))
	}
	return dest, n, nil
}

// uniqueUploadPath returns dir/name, or dir/name-1, dir/name-2… when it already exists,
// so re-uploading the same filename never clobbers a prior attachment.
func uniqueUploadPath(dir, name string) string {
	dest := filepath.Join(dir, name)
	if _, err := os.Stat(dest); os.IsNotExist(err) {
		return dest
	}
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	for i := 1; ; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, i, ext))
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
}

// composeAgentMessage appends an attachment manifest to the user's message so the agent
// knows which files were uploaded and where to Read them. baseDir is the agent's working
// dir (its CWD); we emit ABSOLUTE paths (baseDir + relative) so the agent can Read/Bash
// them unambiguously regardless of how it interprets relative paths.
func composeAgentMessage(msg string, atts []chatAttachment, baseDir string) string {
	if len(atts) == 0 {
		return msg
	}
	var b strings.Builder
	b.WriteString(msg)
	b.WriteString("\n\n[Attachments uploaded by the user] (absolute paths; use Read/Bash to open them when needed):")
	for _, a := range atts {
		fmt.Fprintf(&b, "\n- %s (%s)", filepath.Join(baseDir, a.Path), humanBytes(a.Size))
	}
	return b.String()
}

// userActivityWithAttachments builds the persisted 'user' activity. With attachments,
// Detail holds JSON {text, attachments} so the transcript renders text + attachment
// cards; Summary stays the plain text (the list payload omits Detail, lazy-loaded).
func userActivityWithAttachments(worker, text string, atts []chatAttachment) db.Activity {
	a := db.Activity{Worker: worker, Kind: "user", Summary: text}
	if len(atts) > 0 {
		blob, _ := json.Marshal(map[string]any{"text": text, "attachments": atts})
		a.Detail = string(blob)
	}
	return a
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
