//go:build linux

package tool

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// openHow mirrors the kernel's struct open_how for openat2(2).
type openHow struct {
	flags   uint64
	mode    uint64
	resolve uint64
}

// O_TMPFILE (incl. O_DIRECTORY), uniform across linux arches; the stdlib
// syscall package does not define it on every arch (missing on amd64/386).
const oTmpfile = 0x410000

// RESOLVE_BENEATH: every component of the resolution (including symlink
// targets that are relative) must stay beneath the dirfd subtree; an escape
// fails with EXDEV instead of being followed. Absolute symlink targets fail
// EXDEV even when they point back inside — which is why openFileRooted
// passes the canonicalised relative path (see relBeneathRoot), so legitimate
// in-root absolute symlinks resolve to plain component names first.
const resolveBeneath = 0x0001

// openFileRooted is the linux rooted open. With root == "" it is the plain
// path-based openFileNoFollow behaviour. With a root, the final open is
// openat2(RESOLVE_BENEATH) anchored at an fd for the root directory, so a
// parent component swapped for a symlink after resolvePathE's check cannot
// redirect the open outside the root — the kernel refuses the escape in the
// same syscall that performs the open, closing the check-to-open window.
//
// Fallback: a kernel without openat2 (< 5.6, ENOSYS — including seccomp
// policies that answer ENOSYS for it) falls back to the shared fd-walk
// (openRelFDWalk in files_fdwalk_unix.go, the darwin/BSD rooted open):
// per-component openat(O_NOFOLLOW) from the root fd with symlink components
// resolved+confined via readlinkat and capped restarts, so the parent-swap
// residual does not reopen there. EPERM (e.g. a seccomp policy denying the
// syscall) stays fail-closed, as do all other errors (including EXDEV
// escapes). Only a platform with no openat helper at all (never on linux —
// files_openat_nr_linux.go always provides one) would degrade further, to
// the plain O_NOFOLLOW open. x/sys/unix is not a dependency of this module,
// so the syscall is issued raw with the per-arch number in sysOpenat2 (437
// on amd64/arm64 and the generic table).
func openFileRooted(path string, flag int, perm os.FileMode, root string, noFollowFinal bool) (*os.File, error) {
	if root == "" {
		return openFilePlain(path, flag, perm, noFollowFinal)
	}
	// Canonical relative path: resolves the existing prefix so in-root
	// symlinks (relative or absolute) become plain names the kernel can
	// walk beneath the root fd, while escapes are refused lexically here.
	// For noFollowFinal the final component stays lexical so O_NOFOLLOW
	// still refuses a planted final symlink instead of opening its target.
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
	// The root fd anchors confinement to the root inode: os.Open resolves
	// a symlinked root once, and every later resolution is judged against
	// that directory no matter how its parents are spelled or swapped.
	rootFile, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	defer rootFile.Close()

	flags := uint64(flag) | syscall.O_CLOEXEC
	if noFollowFinal {
		flags |= syscall.O_NOFOLLOW
	}
	how := openHow{flags: flags, resolve: resolveBeneath}
	// openat2 rejects a nonzero mode unless O_CREAT/O_TMPFILE is set
	// (EINVAL, verified on linux/arm64); perm only applies at creation.
	if flag&(os.O_CREATE|oTmpfile) != 0 {
		how.mode = uint64(perm.Perm())
	}
	relPtr, err := syscall.BytePtrFromString(rel)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	fd, _, errno := syscall.Syscall6(sysOpenat2,
		rootFile.Fd(),
		uintptr(unsafe.Pointer(relPtr)),
		uintptr(unsafe.Pointer(&how)),
		unsafe.Sizeof(how), 0, 0)
	if errno == syscall.ENOSYS {
		// No openat2 on this kernel: walk rel from the pinned root fd
		// component-by-component (the darwin/BSD fd-walk), re-judging any
		// symlink swapped in after canonicalisation. rootFile stays open
		// for the walk (deferred close above); the returned file owns its
		// own fd. errFDWalkUnsupported cannot occur with the linux
		// openatFD provider, but degrade to the historical plain open if
		// it ever did rather than failing every rooted open.
		f, werr := openRelFDWalk(int(rootFile.Fd()), realPathLite(root), rel, flag, perm, noFollowFinal, path, root)
		if errors.Is(werr, errFDWalkUnsupported) {
			return openFilePlain(path, flag, perm, noFollowFinal)
		}
		return f, werr
	}
	if errno != 0 {
		if noFollowFinal && errors.Is(errno, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing to follow symlink: %s: %w", path, errno)
		}
		if errors.Is(errno, syscall.EXDEV) {
			return nil, fmt.Errorf("refusing to open %s: escapes sandbox root %s: %w", path, root, errno)
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: errno}
	}
	return os.NewFile(fd, path), nil
}

// openFilePlain is the historical path-based open: O_NOFOLLOW when
// noFollowFinal is set, following the already-resolved path otherwise.
func openFilePlain(path string, flag int, perm os.FileMode, noFollowFinal bool) (*os.File, error) {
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
