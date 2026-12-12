//go:build unix && !linux

package tool

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openFileRooted on non-linux unix (darwin/BSD have no openat2): with a
// sandbox root, the open is anchored at an fd for the root directory and the
// canonical relative path (relBeneathRoot / relBeneathRootFinal, the same
// canonicalisation the linux openat2 layer consumes) is walked one component
// at a time with openat(O_NOFOLLOW) from the root fd (openRelFDWalk in
// files_fdwalk_unix.go, shared with the linux pre-openat2 ENOSYS fallback).
// A component that arrives as a symlink — swapped in after canonicalisation
// — fails O_NOFOLLOW, is read with readlinkat, and is only followed when its
// target resolves beneath the root's real path; the walk then restarts from
// the root fd with the resolved relative path, so every component of the
// successful walk was itself opened O_NOFOLLOW relative to a pinned parent
// directory fd. A swap landing after a directory fd is opened cannot redirect
// it (the fd pins the inode), and a swap landing before the walk reaches that
// component is seen and judged by the same check. Writes keep O_NOFOLLOW on
// the final component (a planted final symlink is refused, never resolved);
// reads resolve a final symlink only while it stays beneath the root,
// matching the linux semantics.
//
// Platforms without an openat/readlinkat helper degrade to the plain
// path-based open below (documented residual there); windows has its own
// rooted walk (files_nofollow_windows.go).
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
