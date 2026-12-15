package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	fridahooks "obsidra/mobileanalysis/frida"
	"obsidra/pathguard"
)

// mobileFridaHookDir is where the embedded hook library is materialized so an
// agent (or operator) can pass a real file path to `frida -l`. The scripts are
// go:embed data assets; the deployed binary previously had no way to expose
// them (the repo directory mobileanalysis/frida/ does not exist in the running
// container), leaving the P0 hook library unusable in live task-84 mobile runs.
const mobileFridaHookDirName = "frida-scripts"

type mobileHookScriptInfo struct {
	Name   string `json:"name"`
	Mode   string `json:"mode"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ensureMobileFridaHookScripts writes the shipped scripts under
// <data>/mobile/frida-scripts with deterministic names/content, returning the
// directory and metadata. It is idempotent and never executes a script.
func ensureMobileFridaHookScripts(dataDir string) (string, []mobileHookScriptInfo, error) {
	dir := filepath.Join(dataDir, "mobile", mobileFridaHookDirName)
	// The data directory is agent-writable: refuse a symlinked hook directory
	// (or symlinked parent) that resolves outside the data root, so mobile_doctor
	// cannot be pointed at a control-plane directory.
	if info, lerr := os.Lstat(dir); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("hook directory %s is a symlink; refusing to write", dir)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", nil, err
	}
	realRoot, err := filepath.EvalSymlinks(dataDir)
	if err != nil {
		return "", nil, err
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", nil, err
	}
	if !pathguard.WithinRoot(realRoot, realDir) {
		return "", nil, fmt.Errorf("hook directory escapes the data directory via symlink")
	}
	out := make([]mobileHookScriptInfo, 0, len(fridahooks.All()))
	for _, sc := range fridahooks.All() {
		path := filepath.Join(dir, sc.Name+".js")
		// Atomic replace through an O_EXCL temp file with an unpredictable name:
		// a planted symlink at a predictable "*.tmp" name must not redirect this
		// write to another file, and a reader never observes a partial hook.
		tmpFile, err := os.CreateTemp(dir, ".hook-*.tmp")
		if err != nil {
			return "", nil, err
		}
		tmp := tmpFile.Name()
		if _, err = tmpFile.Write([]byte(sc.Content)); err != nil {
			tmpFile.Close()
			os.Remove(tmp)
			return "", nil, err
		}
		if err = tmpFile.Chmod(0o644); err != nil {
			tmpFile.Close()
			os.Remove(tmp)
			return "", nil, err
		}
		if err = tmpFile.Close(); err != nil {
			os.Remove(tmp)
			return "", nil, err
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return "", nil, err
		}
		sum := sha256.Sum256([]byte(sc.Content))
		out = append(out, mobileHookScriptInfo{
			Name:   sc.Name,
			Mode:   string(sc.Mode),
			Path:   path,
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	return dir, out, nil
}

func (s *Server) mobileFridaHooksBlock() map[string]any {
	if s == nil || s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		return map[string]any{
			"available": false,
			"error":     "obsidra data directory is not configured",
		}
	}
	dir, scripts, err := ensureMobileFridaHookScripts(s.m.dir)
	if err != nil {
		return map[string]any{"available": false, "error": err.Error()}
	}
	return map[string]any{
		"available": true,
		"dir":       dir,
		"scripts":   scripts,
		"usage": "Requires mobile_ensure_device(..., bootstrap_frida=true) and the returned Frida endpoint. " +
			"Load with `frida -H host.docker.internal:<port> -f <package> -l <path> --no-pause` (passive observer first; " +
			"active unpin hooks change what they measure and must not be cited as the app's TLS posture).",
	}
}
