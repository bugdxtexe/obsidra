package tool

import (
	"fmt"
	"path/filepath"
	"strings"
)

// sandboxRoot returns the ExecSandbox root carried by tc, or "" when the run
// has no sandbox (host tooling / non-root dev runs). Rooted opens anchor at
// this directory; unrooted opens keep the historical path-based behaviour.
func sandboxRoot(tc *ToolContext) string {
	if tc == nil {
		return ""
	}
	sb := SandboxFromEnv(tc.Env)
	if sb == nil {
		return ""
	}
	return sb.RootDir
}

// relBeneathRoot returns the path of target relative to root, refusing any
// result that escapes root. Both sides are resolved through their deepest
// existing ancestors first (realPathLite, the same resolution pathWithin
// uses), so a root spelled through a symlinked prefix (e.g. /tmp) still
// matches targets spelled through the real prefix, and a target whose
// existing prefix resolves outside the root is refused here — before any
// syscall. The platform rooted-open layers re-check confinement against a
// swap landing between this computation and the open (linux: openat2
// RESOLVE_BENEATH in-kernel, fd-walk fallback pre-openat2; darwin/BSD:
// fd-walk from the root fd with per-component O_NOFOLLOW; windows:
// reparse-confining component walk); this function also guarantees the
// returned rel never starts with "..", which those checks are not relied
// on for.
func relBeneathRoot(root, target string) (string, error) {
	return relFromRealRoot(root, target, realPathLite(target))
}

// relBeneathRootFinal resolves only the parent chain of target and keeps the
// final component lexical. Used for writes/edits, where a final-component
// symlink must still be seen (and refused via O_NOFOLLOW) rather than
// resolved away during canonicalisation — resolving the full target here
// would silently turn the write into one through the symlink.
func relBeneathRootFinal(root, target string) (string, error) {
	resolved := filepath.Join(realPathLite(filepath.Dir(target)), filepath.Base(target))
	return relFromRealRoot(root, target, resolved)
}

// relFromRealRoot computes target's rel to root's real path, taking the
// already-resolved form of the target as given (the two callers above
// resolve different amounts of it).
func relFromRealRoot(root, target, resolvedTarget string) (string, error) {
	rel, err := filepath.Rel(realPathLite(root), resolvedTarget)
	if err != nil {
		return "", fmt.Errorf("path %q is outside sandbox root %q: %w", target, root, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q is outside sandbox root %q", target, root)
	}
	return rel, nil
}
