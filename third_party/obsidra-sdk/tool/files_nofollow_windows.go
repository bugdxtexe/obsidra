//go:build windows

package tool

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// errSymlinkEscapesRoot and maxRootedSymlinkRestarts mirror the unix
// fd-walk definitions (files_fdwalk_unix.go); they are duplicated here
// because the unix files do not build on windows.
var errSymlinkEscapesRoot = errors.New("symlink target escapes sandbox root")

// maxRootedSymlinkRestarts bounds rooted-walk reparse resolution restarts,
// the walk-side analogue of the kernel's MAXSYMLINKS: a symlink loop (or an
// attacker flipping a component back and forth) fails closed instead of
// spinning.
const maxRootedSymlinkRestarts = 40

// openFileRooted is the windows rooted open (GD-15 pass-6). With root == ""
// it keeps the historical plain behaviour (Lstat final-component check for
// writes, then os.OpenFile). With a root, the canonical relative path
// (relBeneathRoot / relBeneathRootFinal, the same canonicalisation the
// unix layers consume) is walked component-by-component from the root:
// every component is opened with
// CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS), so
// the kernel hands back a handle to a reparse point itself instead of
// following it. A reparse component (symlink/junction) is resolved with
// GetFinalPathNameByHandleW and followed only when its final path stays
// beneath the root's final path; the walk then restarts with the resolved
// relative path (capped), re-judging every component. The final component
// follows the unix rules: writes (noFollowFinal) refuse any reparse point,
// reads resolve it only while it stays inside. The returned handle is the
// very handle that was checked, so the file used is the file judged.
//
// Honest residual vs the unix fd-walk: windows has no dirfd-relative open
// in the classic API, so components are addressed by joined path and the
// guarantee is reparse confinement (a component swapped for an escaping
// symlink/junction is refused, a swapped-in real in-root directory is
// indistinguishable from the original by design of the path namespace) —
// not inode pinning of intermediate directories. A swap landing between
// the last component's check and the use of its handle cannot redirect
// the already-open handle.
func openFileRooted(path string, flag int, perm os.FileMode, root string, noFollowFinal bool) (*os.File, error) {
	if root == "" {
		return openFilePlainWindows(path, flag, perm, noFollowFinal)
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
	rootFinal, err := winRootFinalPath(root)
	if err != nil {
		return nil, err
	}
	return openRelWinWalk(root, rootFinal, rel, flag, perm, noFollowFinal, path)
}

// openFilePlainWindows is the historical unrooted windows open: an Lstat
// check refuses a pre-planted final-component symlink for writes, then the
// plain path-based open. The check-to-open window remains here (unrooted
// calls have no anchor to pin); rooted calls use the walk above.
func openFilePlainWindows(path string, flag int, perm os.FileMode, noFollowFinal bool) (*os.File, error) {
	if noFollowFinal {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to follow symlink: %s", path)
		}
	}
	return os.OpenFile(path, flag, perm)
}

// openRelWinWalk walks rel beneath root (spelled form), confining every
// resolved reparse target to rootFinal, restarting from the root whenever
// a reparse component resolves to a new in-root relative path.
func openRelWinWalk(root, rootFinal, rel string, flag int, perm os.FileMode, noFollowFinal bool, path string) (*os.File, error) {
	for restart := 0; ; restart++ {
		f, newRel, err := winWalkOnce(root, rootFinal, rel, flag, noFollowFinal, path)
		if err != nil {
			return nil, err
		}
		if newRel == "" {
			return f, nil
		}
		if restart >= maxRootedSymlinkRestarts {
			return nil, fmt.Errorf("refusing to open %s: too many symlinks", path)
		}
		rel = newRel
	}
}

// winWalkOnce performs one component walk of rel. It returns a non-empty
// restartRel (and no file) when a reparse component resolved to a different
// in-root path that must be re-walked from the root. perm is accepted for
// signature parity with the unix walk; windows creation ACLs are not
// expressed through CreateFileW here (the os.OpenFile plain path applies
// its own mode handling for unrooted calls).
func winWalkOnce(root, rootFinal, rel string, flag int, noFollowFinal bool, path string) (*os.File, string, error) {
	comps := winSplitRel(rel)
	cur := root
	for i, comp := range comps {
		final := i == len(comps)-1
		cand := filepath.Join(cur, comp)
		var access, disp uint32
		if final {
			access, disp = winAccessDisposition(flag)
		} else {
			access, disp = windows.GENERIC_READ, windows.OPEN_EXISTING
		}
		h, err := windows.CreateFile(windows.StringToUTF16Ptr(cand), access,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, disp,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return nil, "", &os.PathError{Op: "open", Path: path, Err: err}
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			windows.CloseHandle(h)
			return nil, "", &os.PathError{Op: "open", Path: path, Err: err}
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			windows.CloseHandle(h)
			if final && noFollowFinal {
				return nil, "", fmt.Errorf("refusing to follow symlink: %s", path)
			}
			// GetFinalPathNameByHandle on an OPEN_REPARSE_POINT handle returns
			// the link's OWN path, not its target — resolving through the
			// reparse handle would restart the walk with the same component
			// forever (observed on the CI windows runner). Open the candidate
			// FOLLOWING the link so the kernel hands back the target, then
			// ask where that handle ultimately resolves.
			fh, ferr := windows.CreateFile(windows.StringToUTF16Ptr(cand), windows.GENERIC_READ,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
				windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
			if ferr != nil {
				// A reparse loop (a→b→a) is refused by the kernel ("name
				// cannot be resolved") instead of ever reaching the restart
				// cap — surface the same capped refusal the unix walker
				// returns for loops. Dangling links fail with
				// ERROR_FILE_NOT_FOUND and keep the raw PathError. The loop
				// error's exact code varies by path; distinguish by the
				// dangling case, which is the only other expected failure
				// on a known-reparse component.
				var errno windows.Errno
				if !(errors.As(ferr, &errno) && errno == windows.ERROR_FILE_NOT_FOUND) {
					return nil, "", fmt.Errorf("refusing to open %s: too many symlinks (reparse loop)", path)
				}
				return nil, "", &os.PathError{Op: "open", Path: path, Err: ferr}
			}
			finalPath, ferr := winFinalPathByHandle(fh)
			windows.CloseHandle(fh)
			if ferr != nil {
				return nil, "", &os.PathError{Op: "open", Path: path, Err: ferr}
			}
			targetRel, ok := winRelBeneathFinal(rootFinal, finalPath)
			if !ok {
				return nil, "", fmt.Errorf("refusing to open %s: %w", path, errSymlinkEscapesRoot)
			}
			all := append(winSplitRel(targetRel), comps[i+1:]...)
			if len(all) == 0 {
				return nil, ".", nil
			}
			return nil, filepath.Join(all...), nil
		}
		if !final {
			if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
				windows.CloseHandle(h)
				return nil, "", &os.PathError{Op: "open", Path: path, Err: syscall.ENOTDIR}
			}
			windows.CloseHandle(h)
			cur = cand
			continue
		}
		// Final component, verified non-reparse on this handle. Truncate
		// through the pinned handle (OPEN_ALWAYS above never truncates a
		// reparse point — those were refused/resolved before this point).
		if flag&os.O_TRUNC != 0 {
			if _, err := windows.SetFilePointer(h, 0, nil, windows.FILE_BEGIN); err == nil {
				err = windows.SetEndOfFile(h)
			}
			if err != nil {
				windows.CloseHandle(h)
				return nil, "", &os.PathError{Op: "open", Path: path, Err: err}
			}
		}
		return os.NewFile(uintptr(h), path), "", nil
	}

	// rel == "." — the target is the root directory itself.
	access, disp := winAccessDisposition(flag)
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(root), access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, disp,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, "", &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), "", nil
}

// winAccessDisposition maps os flag bits to CreateFileW access/disposition.
// O_CREATE|O_EXCL → CREATE_NEW, O_CREATE → OPEN_ALWAYS (truncation, when
// requested, is applied afterwards through the verified handle), else
// OPEN_EXISTING. O_APPEND adds FILE_APPEND_DATA (already part of
// GENERIC_WRITE) so append-mode writes go to the end of file.
func winAccessDisposition(flag int) (access, disp uint32) {
	// os.O_WRONLY|os.O_RDWR is the access-mode mask (windows' syscall
	// package has no O_ACCMODE/O_CREATE constants; they live in os).
	switch flag & (os.O_WRONLY | os.O_RDWR) {
	case os.O_WRONLY:
		access = windows.GENERIC_WRITE
	case os.O_RDWR:
		access = windows.GENERIC_READ | windows.GENERIC_WRITE
	default:
		access = windows.GENERIC_READ
	}
	if flag&os.O_APPEND != 0 && access&windows.GENERIC_WRITE != 0 {
		access |= windows.FILE_APPEND_DATA
	}
	switch {
	case flag&os.O_CREATE != 0 && flag&os.O_EXCL != 0:
		disp = windows.CREATE_NEW
	case flag&os.O_CREATE != 0:
		disp = windows.OPEN_ALWAYS
	default:
		disp = windows.OPEN_EXISTING
	}
	return access, disp
}

// winRootFinalPath returns the final (symlink-resolved) path of the root
// directory: open the root once, then ask the kernel where that handle
// ultimately resolves (VOLUME_NAME_DOS form, normalised).
func winRootFinalPath(root string) (string, error) {
	f, err := os.Open(root)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return winFinalPathByHandle(windows.Handle(f.Fd()))
}

// winFinalPathByHandle returns GetFinalPathNameByHandleW's result for h,
// normalised (\\?\ prefix stripped, cleaned).
func winFinalPathByHandle(h windows.Handle) (string, error) {
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return winNormalizeFinal(windows.UTF16ToString(buf[:n])), nil
		}
		if len(buf) >= 1<<20 {
			return "", syscall.ENAMETOOLONG
		}
		buf = make([]uint16, int(n)+1)
	}
}

func winNormalizeFinal(p string) string {
	if strings.HasPrefix(p, `\\?\UNC\`) {
		p = `\\` + p[len(`\\?\UNC\`):]
	} else if strings.HasPrefix(p, `\\?\`) {
		p = p[len(`\\?\`):]
	}
	return filepath.Clean(p)
}

// winRelBeneathFinal returns targetFinal relative to rootFinal when the
// (case-insensitive, separator-boundary) prefix holds, else ok=false.
// Both inputs are final paths from GetFinalPathNameByHandleW.
func winRelBeneathFinal(rootFinal, targetFinal string) (string, bool) {
	root := filepath.Clean(rootFinal)
	target := filepath.Clean(targetFinal)
	if strings.EqualFold(root, target) {
		return ".", true
	}
	base := root
	if !strings.HasSuffix(base, `\`) {
		base += `\`
	}
	if len(target) > len(base) && strings.EqualFold(target[:len(base)], base) {
		return target[len(base):], true
	}
	return "", false
}

// winSplitRel splits a canonical relative path into components, dropping
// empty and "." pieces (relBeneathRoot never emits ".." pieces).
func winSplitRel(rel string) []string {
	if rel == "" || rel == "." {
		return nil
	}
	var out []string
	for _, c := range strings.Split(rel, `\`) {
		if c == "" || c == "." {
			continue
		}
		out = append(out, c)
	}
	return out
}
