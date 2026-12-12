//go:build unix

package tool

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// errFDWalkUnsupported marks platforms with no fd-anchored openat helper
// (see files_openat_nr_fallback_unix.go); the rooted open then degrades to
// the plain path-based open and its documented parent-swap residual.
var errFDWalkUnsupported = errors.New("fd-walk openat unsupported on this platform")

var errSymlinkEscapesRoot = errors.New("symlink target escapes sandbox root")

// maxRootedSymlinkRestarts bounds fd-walk symlink resolution restarts, the
// walk-side analogue of the kernel's MAXSYMLINKS: a symlink loop (or an
// attacker flipping a component back and forth) fails closed instead of
// spinning.
const maxRootedSymlinkRestarts = 40

// openRelFDWalk walks rel beneath rootFd, restarting from the root whenever
// a symlink component resolves to a new in-root relative path. It is shared
// by the darwin/BSD rooted open (files_nofollow_unix.go) and the linux
// pre-openat2 (ENOSYS) fallback (files_openat2_linux.go); the per-platform
// openatFD/readlinkatFD helpers are supplied by the files_openat_nr_*.go
// files. Callers pass the canonicalised rel (relBeneathRoot /
// relBeneathRootFinal); the walk re-judges any component swapped in after
// that canonicalisation — the check-to-open window the fd anchor closes.
func openRelFDWalk(rootFd int, rootReal, rel string, flag int, perm os.FileMode, noFollowFinal bool, path, root string) (*os.File, error) {
	for restart := 0; ; restart++ {
		f, newRel, err := fdWalkOnce(rootFd, rootReal, rel, flag, perm, noFollowFinal, path, root)
		if err != nil {
			return nil, err
		}
		if newRel == "" {
			return f, nil
		}
		if restart >= maxRootedSymlinkRestarts {
			return nil, fmt.Errorf("refusing to open %s: too many symlinks: %w", path, syscall.ELOOP)
		}
		rel = newRel
	}
}

// fdWalkOnce performs one fd-anchored walk of rel. It returns a non-empty
// restartRel (and no file) when a symlink component resolved to a different
// in-root path that must be re-walked from the root fd.
func fdWalkOnce(rootFd int, rootReal, rel string, flag int, perm os.FileMode, noFollowFinal bool, path, root string) (*os.File, string, error) {
	comps := splitRelPath(rel)
	curFd := rootFd
	curOwned := false
	closeCur := func() {
		if curOwned {
			syscall.Close(curFd)
			curOwned = false
		}
	}
	defer closeCur()

	// The final component is always probed with O_NOFOLLOW: writes refuse
	// a symlink outright, reads resolve it only via the containment-checked
	// restart below — never by letting the kernel follow it from this fd
	// unchecked (a final symlink swapped in after canonicalisation would
	// otherwise escape on the read path).
	flags := flag | syscall.O_CLOEXEC | syscall.O_NOFOLLOW

	for i, comp := range comps {
		final := i == len(comps)-1
		if final {
			fd, err := openatFD(curFd, comp, flags, uint32(perm.Perm()))
			if err == nil {
				return os.NewFile(uintptr(fd), path), "", nil
			}
			if errors.Is(err, errFDWalkUnsupported) {
				return nil, "", err
			}
			if errors.Is(err, syscall.ELOOP) {
				if noFollowFinal {
					return nil, "", fmt.Errorf("refusing to follow symlink: %s: %w", path, err)
				}
				newRel, rerr := resolveSymlinkComponentBeneath(rootReal, comps[:i], curFd, comp, nil, path, root)
				if rerr != nil {
					return nil, "", rerr
				}
				return nil, newRel, nil
			}
			return nil, "", &os.PathError{Op: "open", Path: path, Err: err}
		}

		fd, err := openatFD(curFd, comp, syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err == nil {
			closeCur()
			curFd = fd
			curOwned = true
			continue
		}
		if errors.Is(err, errFDWalkUnsupported) {
			return nil, "", err
		}
		// Linux reports a symlinked dir component as ELOOP under
		// O_NOFOLLOW; darwin reports ENOTDIR (O_DIRECTORY is judged
		// first). Probe with readlinkat in the ENOTDIR case: a genuine
		// non-directory keeps its ENOTDIR, a symlink takes the same
		// resolve+confine restart linux takes on ELOOP.
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			if errors.Is(err, syscall.ENOTDIR) {
				if _, rerr := readlinkatFD(curFd, comp); rerr != nil {
					if errors.Is(rerr, errFDWalkUnsupported) {
						return nil, "", rerr
					}
					return nil, "", &os.PathError{Op: "open", Path: path, Err: err}
				}
			}
			newRel, rerr := resolveSymlinkComponentBeneath(rootReal, comps[:i], curFd, comp, comps[i+1:], path, root)
			if rerr != nil {
				return nil, "", rerr
			}
			return nil, newRel, nil
		}
		return nil, "", &os.PathError{Op: "open", Path: path, Err: err}
	}

	// rel == "." — the target is the root directory itself.
	fd, err := openatFD(rootFd, ".", flags, uint32(perm.Perm()))
	if err != nil {
		if errors.Is(err, errFDWalkUnsupported) {
			return nil, "", err
		}
		return nil, "", &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), "", nil
}

// resolveSymlinkComponentBeneath reads the symlink at dirFd/name and returns
// the root-relative path of its target (plus any not-yet-walked suffix),
// refusing a target that resolves outside rootReal. Absolute targets are
// judged on their real path (a target spelled through a symlinked prefix
// such as /tmp still matches); relative targets resolve against the
// directory the walk has actually reached, comps[:i] beneath the root. The
// returned path is only ever opened by re-walking it from the root fd, so a
// further swap in the meantime is re-judged on the next walk.
func resolveSymlinkComponentBeneath(rootReal string, curComps []string, dirFd int, name string, suffix []string, path, root string) (string, error) {
	target, err := readlinkatFD(dirFd, name)
	if err != nil {
		if errors.Is(err, errFDWalkUnsupported) {
			return "", err
		}
		return "", &os.PathError{Op: "readlink", Path: path, Err: err}
	}
	var resolved string
	if filepath.IsAbs(target) {
		resolved = filepath.Clean(target)
	} else {
		base := rootReal
		if len(curComps) > 0 {
			base = filepath.Join(append([]string{rootReal}, curComps...)...)
		}
		resolved = filepath.Join(base, target)
	}
	rel, err := filepath.Rel(rootReal, realPathLite(resolved))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("refusing to open %s: %w", path, errSymlinkEscapesRoot)
	}
	var comps []string
	if rel != "." {
		comps = append(comps, strings.Split(rel, string(filepath.Separator))...)
	}
	comps = append(comps, suffix...)
	if len(comps) == 0 {
		return ".", nil
	}
	return filepath.Join(comps...), nil
}

func splitRelPath(rel string) []string {
	if rel == "" || rel == "." {
		return nil
	}
	return strings.Split(rel, string(filepath.Separator))
}
