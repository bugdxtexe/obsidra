package server

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// confined to the work dir root (traversal via ".." is neutralised). All routes sit
// behind requireAuth (see Handler()).

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

// Names of workspace-root entries that belong to the platform rather than to the
// shared work dir. The workspace API is rooted at the data dir, so these sit
// beside ordinary explorer-visible files: the signing key dir and key files,
// .env and the control-plane stores (transcripts, captures, archives, imports,
// browser profiles). They are never listed, read, written, created, deleted,
// downloaded or used as an upload directory through the workspace API. The
// nested data/protected subtree, top-level dot entries and top-level key-file
// names are denied by wsDeniedPath alongside this list.
var wsDeniedTopLevel = map[string]struct{}{
	"transcripts":      {},
	"imports":          {},
	"archives":         {},
	"backups":          {},
	"blobs":            {},
	"mcp":              {},
	"browser-profiles": {},
	"evidence":         {},
	"traffic":          {},
	// Root-level secret/state files: the default master.key lives here and
	// older installs kept jwt.key beside it.
	"master.key":       {},
	"jwt.key":          {},
	".env":             {},
	"traffic.db":       {},
	"index.sqlite":     {},
	"index.sqlite-wal": {},
	"index.sqlite-shm": {},
}

// wsDeniedKeySuffixes are root-level file-name suffixes treated as key material.
var wsDeniedKeySuffixes = []string{".key", ".pem", ".p12", ".pfx", ".jks"}

// wsDeniedPath reports whether rel (a cleaned, workspace-relative slash path) is
// at or under a secret/control-plane entry. The rule is lexical and
// case-insensitive so it refuses a path before it exists (a write or mkdir
// target) and on case-sensitive filesystems too. wsResolve also runs it on the
// symlink-resolved target, so a link planted anywhere in the workspace is an
// alias of the denied path it points at.
func wsDeniedPath(rel string) bool {
	rel = strings.Trim(filepath.ToSlash(rel), "/")
	if rel == "" || rel == "." {
		return false
	}
	top := rel
	if i := strings.IndexByte(rel, '/'); i >= 0 {
		top = rel[:i]
	}
	top = strings.ToLower(top)
	// Every top-level dot entry is platform state or a workspace-local config
	// store (.keys, .env, .delete-staging, .git, ...).
	if strings.HasPrefix(top, ".") {
		return true
	}
	if _, denied := wsDeniedTopLevel[top]; denied {
		return true
	}
	for _, suffix := range wsDeniedKeySuffixes {
		if strings.HasSuffix(top, suffix) {
			return true
		}
	}
	// A backup/copy of a key file is still key material.
	if strings.HasPrefix(top, "master.key.") || strings.HasPrefix(top, "jwt.key.") {
		return true
	}
	// The protected evidence subtree (raw assessment artifacts, captured JS
	// bodies and secrets) stays reachable only through its audited reveal path.
	lower := strings.ToLower(rel)
	return lower == "data/protected" || strings.HasPrefix(lower, "data/protected/")
}

// wsResolve maps a user-supplied relative path to an absolute path INSIDE the work
// dir. It returns ok=false if the path would escape the root or lands on a denied
// platform entry. filepath.Clean on a rooted copy collapses any ".." so nothing
// can climb above the root (traversal is clamped, not rejected).
//
// A lexical check alone does not cover a symlink that already sits under the work
// dir: the agent has shell access to that same directory and can plant
// ln -s ../../.keys/jwt.key workspace/leak, after which every path string stays
// inside the root while the real target is a secret. resolveWorkspaceRealPath
// resolves the real target — including a dangling link whose target does not
// exist yet — and the deny policy is applied to that target as well.
//
// The data/protected subtree and the platform's keys and control-plane stores are
// excluded from the ordinary workspace browser: those files require an explicit,
// audited reveal rather than generic list/read/write/delete/download/upload.
func (s *Server) wsResolve(rel string) (string, bool) {
	base := filepath.Clean(s.m.dir)
	rel = strings.TrimPrefix(strings.TrimSpace(rel), "/")
	clean := filepath.Clean("/" + rel) // e.g. "/a/../../etc" → "/etc" (still rooted at "/")
	abs := filepath.Clean(filepath.Join(base, clean))
	if abs != base && !strings.HasPrefix(abs, base+string(os.PathSeparator)) {
		return "", false
	}
	slashRel := filepath.ToSlash(strings.TrimPrefix(abs, base))
	slashRel = strings.TrimPrefix(slashRel, "/")
	if wsDeniedPath(slashRel) {
		return "", false
	}
	// Reject an existing symlink escape, then resolve the path ourselves so a
	// dangling link to a denied or outside target is judged by where it points.
	if !withinRealRoot(base, abs) {
		return "", false
	}
	resolved, ok := resolveWorkspaceRealPath(abs)
	if !ok {
		return "", false
	}
	realBase, ok := resolveWorkspaceRealPath(base)
	if !ok {
		return "", false
	}
	if resolved != realBase && !strings.HasPrefix(resolved, realBase+string(os.PathSeparator)) {
		return "", false
	}
	realRel, err := filepath.Rel(realBase, resolved)
	if err != nil || realRel == ".." || strings.HasPrefix(realRel, ".."+string(os.PathSeparator)) {
		return "", false
	}
	// The lexical check above cannot see a symlink alias or a case alias on a
	// case-insensitive filesystem, so apply the same policy to the real target.
	if wsDeniedPath(filepath.ToSlash(realRel)) {
		return "", false
	}
	// Keep the inode-identity guard for the protected evidence subtree so any
	// remaining alias of that directory is refused too.
	if withinProtected(base, abs) {
		return "", false
	}
	return abs, true
}

// resolveWorkspaceRealPath resolves every symlink in path, including a link
// whose target does not exist yet. Write and mkdir targets are allowed to be
// missing, so filepath.EvalSymlinks alone rejects them; walking component by
// component keeps a missing tail literal while still resolving links in the
// existing prefix. It reports ok=false on a symlink loop or an unreadable
// component.
func resolveWorkspaceRealPath(path string) (string, bool) {
	if !filepath.IsAbs(path) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", false
		}
		path = abs
	}
	return resolveWorkspaceRealPathDepth(filepath.Clean(path), 0)
}

func resolveWorkspaceRealPathDepth(path string, depth int) (string, bool) {
	if depth > 64 {
		return "", false
	}
	path = filepath.Clean(path)
	vol := filepath.VolumeName(path)
	rest := strings.TrimPrefix(path, vol)
	parts := strings.Split(strings.Trim(rest, string(os.PathSeparator)), string(os.PathSeparator))
	current := vol + string(os.PathSeparator)
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		next := filepath.Join(current, part)
		info, err := os.Lstat(next)
		if err != nil {
			if os.IsNotExist(err) {
				// Nothing from here down exists, so the tail cannot contain a
				// symlink yet; attach it literally.
				for _, tail := range parts[i:] {
					current = filepath.Join(current, tail)
				}
				return filepath.Clean(current), true
			}
			return "", false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(next)
			if err != nil {
				return "", false
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(current, target)
			}
			combined := filepath.Join(append([]string{target}, parts[i+1:]...)...)
			return resolveWorkspaceRealPathDepth(combined, depth+1)
		}
		current = next
	}
	return filepath.Clean(current), true
}

// withinRealRoot reports whether abs's real (symlink-resolved) location is base
// or inside it. abs, or any suffix of it, may not exist yet (a write or mkdir
// target), so it walks up to the deepest existing ancestor and resolves that:
// the earliest point a planted symlink could divert the path. That is
// sufficient regardless of how much of the rest is still to be created.
func withinRealRoot(base, abs string) bool {
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		realBase = base // base is expected to exist; fall back to the lexical form
	}
	realBase = filepath.Clean(realBase)
	real, ok := deepestRealPath(abs)
	if !ok {
		return false
	}
	return real == realBase || strings.HasPrefix(real, realBase+string(os.PathSeparator))
}

// withinProtected reports whether abs resolves into the protected subtree. The
// lexical rejection in wsResolve cannot see a symlink that points there.
func withinProtected(base, abs string) bool {
	protectedReal, err := filepath.EvalSymlinks(filepath.Join(base, "data", "protected"))
	if err != nil {
		return false // no protected subtree on disk: the lexical rule is the whole rule
	}
	real, ok := deepestRealPath(abs)
	if !ok {
		return false
	}
	// Compare by IDENTITY, not by spelling. A string prefix test is case-sensitive,
	// so on a case-insensitive filesystem (macOS, Windows - the machines this is
	// developed on) "Data/Protected/tasks/1/js/x.js" names the same inode as
	// "data/protected/..." and passed the check, handing out the raw captured bodies
	// the exclusion exists to withhold.
	if sameFileOrUnder(real, protectedReal) {
		return true
	}
	return false
}

// sameFileOrUnder reports whether path is the same file as root or lies under it,
// comparing by device and inode so case differences and other aliases of the same
// directory cannot slip past.
func sameFileOrUnder(path, root string) bool {
	rootInfo, err := os.Stat(root)
	if err != nil {
		return false
	}
	current := filepath.Clean(path)
	for {
		if info, statErr := os.Stat(current); statErr == nil && os.SameFile(info, rootInfo) {
			return true
		}
		parent := filepath.Dir(current)
		if parent == current {
			return false
		}
		current = parent
	}
}

// deepestRealPath resolves abs, or its deepest existing ancestor when the path
// does not exist yet (a write or mkdir target), to a cleaned real path.
func deepestRealPath(abs string) (string, bool) {
	p := abs
	for {
		real, err := filepath.EvalSymlinks(p)
		if err == nil {
			return filepath.Clean(real), true
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", false
		}
		p = parent
	}
}

// wsRel renders an absolute path back as a workspace-relative path (forward slashes).
func (s *Server) wsRel(abs string) string {
	base := filepath.Clean(s.m.dir)
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	root, rel, ok := s.wsSafeRootAndRel(abs)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	dir, err := workspaceSafeOpen(root, rel)
	if err != nil {
		if os.IsNotExist(err) {
			writeErr(w, 404, "path does not exist")
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	fi, err := dir.Stat()
	if err != nil {
		_ = dir.Close()
		writeErr(w, 500, err.Error())
		return
	}
	if !fi.IsDir() {
		_ = dir.Close()
		writeErr(w, 400, "not a directory")
		return
	}
	ents, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			continue
		}
		// Hide denied children and symlink aliases to denied/outside paths, so a
		// listing never reveals the platform entries the API refuses to serve.
		childRel := strings.TrimSpace(s.wsRel(filepath.Join(abs, e.Name())))
		if wsDeniedPath(childRel) {
			continue
		}
		// Also check the resolved path: the listed directory itself may have been
		// reached through a link (rootlink -> . or data-alias -> data), in which
		// case a child spelling no longer looks like a denied top-level name.
		if _, ok := s.wsResolve(childRel); !ok {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  s.wsRel(filepath.Join(abs, e.Name())),
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// Directories first, each group sorted by name.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	root, rel, ok := s.wsSafeRootAndRel(abs)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	f, err := workspaceSafeOpen(root, rel)
	if err != nil {
		if os.IsNotExist(err) {
			writeErr(w, 404, "file does not exist")
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "it is a directory, cannot be read as a file")
		return
	}
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxWorkspaceRead+1))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(data) > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": int64(len(data)), "too_large": true, "binary": true})
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": false, "content": string(data)})
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "invalid path")
		return
	}
	root, rel, ok := s.wsSafeRootAndRel(abs)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if f, err := workspaceSafeOpen(root, rel); err == nil {
		fi, statErr := f.Stat()
		_ = f.Close()
		if statErr == nil && fi.IsDir() {
			writeErr(w, 400, "the target is a directory")
			return
		}
	}
	if err := workspaceSafeWriteFile(root, rel, []byte(req.Content)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "invalid path")
		return
	}
	root, rel, ok := s.wsSafeRootAndRel(abs)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if err := workspaceSafeMkdirAll(root, rel); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "cannot delete the workspace root")
		return
	}
	if _, err := os.Stat(abs); err != nil {
		writeErr(w, 404, "path does not exist")
		return
	}
	// A denied entry cannot be deleted directly (wsResolve refused it above),
	// but deleting an allowed ancestor would remove it as a side effect.
	// Deleting "data", for example, would take data/protected with it.
	if wsDeleteWouldRemoveDenied(filepath.Clean(s.m.dir), abs) {
		writeErr(w, 400, "invalid path")
		return
	}
	root, rel, ok := s.wsSafeRootAndOriginalRel(abs)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	if err := workspaceSafeRemoveAll(root, rel); err != nil {
		if os.IsNotExist(err) {
			writeErr(w, 404, "path does not exist")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// wsDeleteWouldRemoveDenied reports whether removing abs would also remove a
// denied entry (deleting "data" would take data/protected; a link to the root
// would take everything). The ancestor check uses the symlink-resolved path, so
// a link in the path cannot turn a parent delete into a deny-policy bypass.
func wsDeleteWouldRemoveDenied(base, abs string) bool {
	resolved, ok := resolveWorkspaceRealPath(abs)
	if !ok {
		return false
	}
	realBase, ok := resolveWorkspaceRealPath(base)
	if !ok {
		return false
	}
	rel, err := filepath.Rel(realBase, resolved)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	if rel == "." {
		return true
	}
	// Denied top-level entries can only be inside the root, which is refused
	// above; the one nested denied root is data/protected.
	denied := filepath.Join(realBase, "data", "protected")
	if strings.HasPrefix(denied, resolved+string(os.PathSeparator)) {
		if _, err := os.Lstat(denied); err == nil {
			return true
		}
	}
	// A top-level directory that is an ancestor of a denied entry (only
	// possible for the root itself, but keep the rule general).
	for name := range wsDeniedTopLevel {
		target := filepath.Join(realBase, name)
		if strings.HasPrefix(target, resolved+string(os.PathSeparator)) {
			if _, err := os.Lstat(target); err == nil {
				return true
			}
		}
	}
	return false
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	root, rel, ok := s.wsSafeRootAndRel(abs)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	f, err := workspaceSafeOpen(root, rel)
	if err != nil {
		writeErr(w, 404, "file does not exist")
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "file does not exist")
		return
	}
	name := filepath.Base(abs)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	// Attachment already prevents inline rendering; nosniff keeps a browser from
	// second-guessing the type if the disposition is ever relaxed. The task-file
	// endpoint sets it for the same reason.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dirAbs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	root, dirRel, ok := s.wsSafeRootAndRel(dirAbs)
	if !ok {
		writeErr(w, 400, "invalid path")
		return
	}
	dirFile, err := workspaceSafeOpen(root, dirRel)
	if err != nil {
		writeErr(w, 400, "the target directory does not exist")
		return
	}
	dirInfo, err := dirFile.Stat()
	_ = dirFile.Close()
	if err != nil || !dirInfo.IsDir() {
		writeErr(w, 400, "the target directory does not exist")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "parsing the upload failed or the size limit was exceeded: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "no uploaded file (form field file)")
		return
	}
	type uploadTarget struct {
		hdr  *multipart.FileHeader
		root string
		rel  string
	}
	targets := make([]uploadTarget, 0, len(files))
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		destAbs, okd := s.wsResolve(filepath.Join(s.wsRel(dirAbs), name))
		if !okd {
			// Refuse a denied/escaping destination (a key dir, the root master
			// key, .env, a control-plane store, data/protected) rather than
			// writing or silently skipping it.
			writeErr(w, 400, "invalid path")
			return
		}
		destRoot, destRel, okr := s.wsSafeRootAndRel(destAbs)
		if !okr {
			writeErr(w, 400, "invalid path")
			return
		}
		targets = append(targets, uploadTarget{hdr: hdr, root: destRoot, rel: destRel})
	}
	saved := 0
	for _, target := range targets {
		if err := saveUploadSafe(target.hdr, target.root, target.rel); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

// saveUploadSafe writes an uploaded file through the no-symlink fd-based
// workspace helpers. The multipart source is opened by the stdlib; the
// destination is confined to the real workspace root.
func saveUploadSafe(hdr *multipart.FileHeader, root, rel string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := workspaceSafeCreate(root, rel)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, src); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func saveUpload(hdr *multipart.FileHeader, dest string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
