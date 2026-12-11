//go:build unix && !linux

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

// openFileRooted on non-linux unix (darwin has no openat2): with a sandbox
// root, the open is anchored at an fd for the root directory and the
// canonical relative path (relBeneathRoot / relBeneathRootFinal, the same
// canonicalisation the linux openat2 layer consumes) is walked one
// component at a time with openat(O_NOFOLLOW) from the root fd. A component
// that arrives as a symlink — swapped in after canonicalisation — fails
// O_NOFOLLOW, is read with readlinkat, and is only followed when its target
// resolves beneath the root's real path; the walk then restarts from the
// root fd with the resolved relative path, so every component of the
// successful walk was itself opened O_NOFOLLOW relative to a pinned parent
// directory fd. A swap landing after a directory fd is opened cannot
// redirect it (the fd pins the inode), and a swap landing before the walk
// reaches that component is seen and judged by the same check. Writes keep
// O_NOFOLLOW on the final component (a planted final symlink is refused,
// never resolved); reads resolve a final symlink only while it stays
// beneath the root, matching the linux semantics.
//
// Platforms without an openat/readlinkat helper degrade to the plain
// path-based open below (documented residual there); windows keeps its
// Lstat fallback (files_nofollow_fallback.go) with no fd-walk parity claim.
func openFileRooted(path string, flag int, perm os.FileMode, root string, noFollowFinal bool) (*os.File, error) {
	if root == "" {
		return openFilePlainUnix(path, flag, perm, noFollowFinal)
	}
	var rel string
	var err error
	if noFollowFinal {
		rel, err = relBeneathRootFinal(root, path)
	} else {
		rel, err = relBeneathRoot(root, path)
	}
	if err != nil {
		return nil, err
	}
	rootReal := realPathLite(root)
	rootFile, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	defer rootFile.Close()

	f, err := openRelFDWalk(int(rootFile.Fd()), rootReal, rel, flag, perm, noFollowFinal, path, root)
	if errors.Is(err, errFDWalkUnsupported) {
		return openFilePlainUnix(path, flag, perm, noFollowFinal)
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}

// openFilePlainUnix is the historical path-based open: O_NOFOLLOW when
// noFollowFinal is set, following the already-resolved path otherwise.
func openFilePlainUnix(path string, flag int, perm os.FileMode, noFollowFinal bool) (*os.File, error) {
	if noFollowFinal {
		flag |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flag, perm)
	if err != nil {
		if noFollowFinal && errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing to follow symlink: %s: %w", path, err)
		}
		return nil, err
	}
	return f, nil
}

// openRelFDWalk walks rel beneath rootFd, restarting from the root whenever
// a symlink component resolves to a new in-root relative path.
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

	flags := flag | syscall.O_CLOEXEC
	if noFollowFinal {
		flags |= syscall.O_NOFOLLOW
	}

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
				// Read of a final symlink: follow only into the root,
				// by resolving and re-walking — never by letting the
				// kernel follow it from this fd unchecked.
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
		if errors.Is(err, syscall.ELOOP) {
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
