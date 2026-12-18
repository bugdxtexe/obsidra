//go:build unix

package server

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// workspaceCleanSafeRel normalizes a relative path for the fd-based helpers and
// rejects every spelling that could escape the root or be absolute.
func workspaceCleanSafeRel(rel string) (string, error) {
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return "", &os.PathError{Op: "workspace", Path: rel, Err: unix.EINVAL}
	}
	clean := path.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", &os.PathError{Op: "workspace", Path: rel, Err: unix.EINVAL}
	}
	return clean, nil
}

func workspaceOpenRootFD(root string) (int, error) {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open workspace root", Path: root, Err: err}
	}
	return fd, nil
}

// workspaceOpenParentFD traverses root to the parent directory of rel using
// openat(O_NOFOLLOW|O_DIRECTORY) for every component. Each directory is pinned
// by its fd, so swapping a path component to a symlink after any check cannot
// redirect the final operation.
func workspaceOpenParentFD(root, rel string) (parentFD int, base string, err error) {
	clean, err := workspaceCleanSafeRel(rel)
	if err != nil {
		return -1, "", err
	}
	if clean == "." {
		fd, err := workspaceOpenRootFD(root)
		if err != nil {
			return -1, "", err
		}
		return fd, ".", nil
	}
	parts := strings.Split(clean, "/")
	fd, err := workspaceOpenRootFD(root)
	if err != nil {
		return -1, "", err
	}
	for _, part := range parts[:len(parts)-1] {
		child, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			_ = unix.Close(fd)
			return -1, "", &os.PathError{Op: "open workspace directory", Path: clean, Err: openErr}
		}
		_ = unix.Close(fd)
		fd = child
	}
	return fd, parts[len(parts)-1], nil
}

// workspaceSafeOpen opens rel read-only without following a symlink in any
// component. The returned file's descriptor pins the object for the caller.
func workspaceSafeOpen(root, rel string) (*os.File, error) {
	parent, base, err := workspaceOpenParentFD(root, rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(parent) }()
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	if base == "." {
		flags |= unix.O_DIRECTORY
	}
	fd, openErr := unix.Openat(parent, base, flags, 0)
	if openErr != nil {
		return nil, &os.PathError{Op: "open workspace file", Path: rel, Err: openErr}
	}
	// os.NewFile's name is used by File.ReadDir's DirEntry.Info (which stats
	// relative to that name). Keep it absolute so metadata lookup works on the
	// fd-pinned directory; content reads use the fd itself.
	return os.NewFile(uintptr(fd), filepath.Join(root, filepath.FromSlash(rel))), nil
}

// workspaceSafeMkdirAll creates missing directories under pinned parent fds;
// any existing component that is a symlink or not a directory is refused.
func workspaceSafeMkdirAll(root, rel string) error {
	clean, err := workspaceCleanSafeRel(rel)
	if err != nil {
		return err
	}
	if clean == "." {
		return nil
	}
	fd, err := workspaceOpenRootFD(root)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	for _, part := range strings.Split(clean, "/") {
		child, openErr := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(openErr, unix.ENOENT) {
			if mkErr := unix.Mkdirat(fd, part, 0o755); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				return &os.PathError{Op: "mkdir workspace directory", Path: clean, Err: mkErr}
			}
			child, openErr = unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if openErr != nil {
			return &os.PathError{Op: "open workspace directory", Path: clean, Err: openErr}
		}
		_ = unix.Close(fd)
		fd = child
	}
	return nil
}

// workspaceSafeCreate creates/truncates rel with O_NOFOLLOW at the final
// component and pins its parent directory for the whole file lifetime.
func workspaceSafeCreate(root, rel string) (*os.File, error) {
	clean, err := workspaceCleanSafeRel(rel)
	if err != nil {
		return nil, err
	}
	if clean == "." {
		return nil, &os.PathError{Op: "create workspace file", Path: rel, Err: unix.EISDIR}
	}
	if parentRel := path.Dir(clean); parentRel != "." {
		if err := workspaceSafeMkdirAll(root, parentRel); err != nil {
			return nil, err
		}
	}
	parent, base, err := workspaceOpenParentFD(root, clean)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(parent) }()
	fd, openErr := unix.Openat(parent, base, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
	if openErr != nil {
		return nil, &os.PathError{Op: "create workspace file", Path: rel, Err: openErr}
	}
	return os.NewFile(uintptr(fd), rel), nil
}

func workspaceSafeWriteFile(root, rel string, data []byte) error {
	f, err := workspaceSafeCreate(root, rel)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func unixRemoveAllAt(parentFD int, name string) error {
	unlinkErr := unix.Unlinkat(parentFD, name, 0)
	if unlinkErr == nil {
		return nil
	}
	if !errors.Is(unlinkErr, unix.EISDIR) && !errors.Is(unlinkErr, unix.EPERM) {
		return unlinkErr
	}
	dirFD, openErr := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if openErr != nil {
		return openErr
	}
	dir := os.NewFile(uintptr(dirFD), name)
	entries, readErr := dir.ReadDir(-1)
	if readErr != nil {
		_ = dir.Close()
		return readErr
	}
	for _, entry := range entries {
		if err := unixRemoveAllAt(dirFD, entry.Name()); err != nil {
			_ = dir.Close()
			return err
		}
	}
	if err := dir.Close(); err != nil {
		return err
	}
	return unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
}

func workspaceSafeRemoveAll(root, rel string) error {
	parent, base, err := workspaceOpenParentFD(root, rel)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(parent) }()
	if base == "." {
		return &os.PathError{Op: "remove workspace root", Path: rel, Err: unix.EINVAL}
	}
	if err := unixRemoveAllAt(parent, base); err != nil {
		return &os.PathError{Op: "remove workspace path", Path: rel, Err: err}
	}
	return nil
}
