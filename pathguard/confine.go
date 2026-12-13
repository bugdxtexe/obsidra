package pathguard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrPathEscape is returned when a relative path, or a symlink in one of its
// components, resolves outside its root directory.
var ErrPathEscape = errors.New("invalid path")

// ConfinedPath holds the canonicalized result of resolving a relative path
// inside a root directory.
type ConfinedPath struct {
	RealRoot  string // canonical root directory after symlink evaluation
	RealPath  string // resolved target path (deepest existing ancestor resolved + non-existent remainder)
	EntryPath string // resolved parent + final segment (differs from RealPath when the final segment is a symlink)
	Exists    bool   // whether the target itself exists on disk (and, if a symlink, its target exists)
}

// WithinRoot reports whether target is equal to or strictly beneath root.
// Both paths must be cleaned and canonicalized in the same coordinate space.
func WithinRoot(root, target string) bool {
	root = filepath.Clean(root)
	target = filepath.Clean(target)
	if target == root {
		return true
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

// ResolveRealRoot returns the cleaned, symlink-evaluated absolute path of root.
func ResolveRealRoot(root string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", err
	}
	return filepath.Clean(realRoot), nil
}

// splitRelSegments validates and splits a relative path into individual safe
// path segments. It rejects NUL bytes, volume prefixes, ".." segments, and
// (unless trimLeadingSlash is true) leading separators.
func splitRelSegments(rel string, trimLeadingSlash bool) ([]string, error) {
	if strings.ContainsRune(rel, 0) {
		return nil, ErrPathEscape
	}
	rel = strings.TrimSpace(rel)
	// Reject Windows drive-letter prefixes (e.g. "C:foo" or "C:/foo").
	if filepath.VolumeName(rel) != "" {
		return nil, ErrPathEscape
	}
	// Normalize backslashes so "..\foo" is caught uniformly across platforms.
	slashed := strings.ReplaceAll(rel, "\\", "/")
	if trimLeadingSlash {
		slashed = strings.TrimLeft(slashed, "/")
	} else if strings.HasPrefix(slashed, "/") {
		return nil, ErrPathEscape
	}
	if slashed == "" || slashed == "." {
		return nil, nil
	}
	rawSegs := strings.Split(slashed, "/")
	segs := make([]string, 0, len(rawSegs))
	for _, seg := range rawSegs {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, ErrPathEscape
		}
		segs = append(segs, seg)
	}
	return segs, nil
}

func isNotDirErr(err error) bool {
	return errors.Is(err, syscall.ENOTDIR)
}

// ResolveWithinRoot resolves rel beneath root, walking each path component so
// that symlinks in any component are evaluated and verified to stay within
// root.
//
// For paths that do not exist yet (write, upload, mkdir), the deepest existing
// ancestor is resolved via Lstat + EvalSymlinks, then the remaining
// non-existent components are re-joined and checked against the real root.
//
// Broken symlinks, symlink loops, ".." segments, and any symlink whose target
// escapes root return ErrPathEscape. Symlinks whose resolved target stays
// inside root are permitted.
func ResolveWithinRoot(root, rel string, trimLeadingSlash bool) (ConfinedPath, error) {
	realRoot, err := ResolveRealRoot(root)
	if err != nil {
		return ConfinedPath{}, err
	}
	segs, err := splitRelSegments(rel, trimLeadingSlash)
	if err != nil {
		return ConfinedPath{}, err
	}
	if len(segs) == 0 {
		return ConfinedPath{
			RealRoot:  realRoot,
			RealPath:  realRoot,
			EntryPath: realRoot,
			Exists:    true,
		}, nil
	}

	cur := realRoot
	for i, seg := range segs {
		candidate := filepath.Join(cur, seg)
		fi, err := os.Lstat(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || isNotDirErr(err) {
				// cur is the deepest existing ancestor (already verified within
				// realRoot). Re-join the remaining non-existent segments and
				// verify confinement.
				rem := make([]string, 0, 1+len(segs)-i)
				rem = append(rem, cur)
				rem = append(rem, segs[i:]...)
				full := filepath.Clean(filepath.Join(rem...))
				if !WithinRoot(realRoot, full) {
					return ConfinedPath{}, ErrPathEscape
				}
				return ConfinedPath{
					RealRoot:  realRoot,
					RealPath:  full,
					EntryPath: full,
					Exists:    false,
				}, nil
			}
			return ConfinedPath{}, ErrPathEscape
		}

		if fi.Mode()&os.ModeSymlink != 0 {
			target, evalErr := filepath.EvalSymlinks(candidate)
			if evalErr != nil {
				// Broken symlink, symlink loop, or unreadable symlink target.
				return ConfinedPath{}, ErrPathEscape
			}
			target = filepath.Clean(target)
			if !WithinRoot(realRoot, target) {
				return ConfinedPath{}, ErrPathEscape
			}
			if i == len(segs)-1 {
				return ConfinedPath{
					RealRoot:  realRoot,
					RealPath:  target,
					EntryPath: candidate,
					Exists:    true,
				}, nil
			}
			cur = target
			continue
		}

		cur = candidate
	}

	if !WithinRoot(realRoot, cur) {
		return ConfinedPath{}, ErrPathEscape
	}
	return ConfinedPath{
		RealRoot:  realRoot,
		RealPath:  cur,
		EntryPath: cur,
		Exists:    true,
	}, nil
}

// ResolveSkillDir resolves <skillDir>/<name> and ensures it does not escape
// skillDir. If skillDir itself does not exist yet, it returns
// (ConfinedPath{Exists: false}, nil) so read/delete handlers can return 404
// rather than 400.
func ResolveSkillDir(skillDir, name string) (ConfinedPath, error) {
	cp, err := ResolveWithinRoot(skillDir, name, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ConfinedPath{Exists: false}, nil
		}
		return ConfinedPath{}, ErrPathEscape
	}
	return cp, nil
}

// ResolveSkillFile resolves <skillDir>/<name>/<relFile>, confining both the
// skill directory under skillDir and the file under that skill's directory.
func ResolveSkillFile(skillDir, name, relFile string) (skillExists bool, cp ConfinedPath, err error) {
	dirCP, err := ResolveSkillDir(skillDir, name)
	if err != nil {
		return false, ConfinedPath{}, err
	}
	if !dirCP.Exists {
		return false, ConfinedPath{}, nil
	}
	fi, statErr := os.Stat(dirCP.RealPath)
	if statErr != nil || !fi.IsDir() {
		return false, ConfinedPath{}, nil
	}
	fileCP, err := ResolveWithinRoot(dirCP.RealPath, relFile, false)
	if err != nil {
		return true, ConfinedPath{}, ErrPathEscape
	}
	return true, fileCP, nil
}
