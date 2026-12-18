package server

import (
	"os"
	"path/filepath"
	"strings"
)

// wsSafeRootAndRel converts an absolute path validated by wsResolve into a
// (real workspace root, canonical relative path) pair. The file operations
// below then open that relative path component-by-component without following
// symlinks, so a link swapped in after wsResolve cannot redirect the syscall
// to a key or protected file.
func (s *Server) wsSafeRootAndRel(abs string) (rootDir, rel string, ok bool) {
	base := filepath.Clean(s.m.dir)
	realBase, ok := resolveWorkspaceRealPath(base)
	if !ok {
		return "", "", false
	}
	resolved, ok := resolveWorkspaceRealPath(abs)
	if !ok {
		return "", "", false
	}
	rel, err := filepath.Rel(realBase, resolved)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", "", false
	}
	rel = filepath.ToSlash(filepath.Clean(rel))
	// Re-apply the deny policy to the path resolved at operation time: a
	// symlink swapped in after wsResolve can make this second resolution land
	// on a key or protected file even though the earlier check saw a benign
	// workspace path.
	if wsDeniedPath(rel) {
		return "", "", false
	}
	return realBase, rel, true
}

// wsSafeRootAndOriginalRel preserves the requested (unresolved) relative path,
// which is what deletion must remove: deleting a symlink removes the link,
// not its target. Safe removal still refuses symlinked parent components.
func (s *Server) wsSafeRootAndOriginalRel(abs string) (rootDir, rel string, ok bool) {
	base := filepath.Clean(s.m.dir)
	rel, err := filepath.Rel(base, abs)
	if err != nil || filepath.IsAbs(rel) || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", "", false
	}
	return base, filepath.ToSlash(rel), true
}
