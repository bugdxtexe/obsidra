//go:build !unix

package server

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Non-Unix fallback: Go's os.Root confines operations to the workspace tree.
func workspaceCleanSafeRel(rel string) (string, error) {
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	if rel == "" || strings.HasPrefix(rel, "/") || strings.Contains(rel, "\\") {
		return "", &os.PathError{Op: "workspace", Path: rel, Err: os.ErrInvalid}
	}
	clean := path.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", &os.PathError{Op: "workspace", Path: rel, Err: os.ErrInvalid}
	}
	return clean, nil
}

func workspaceSafeOpen(root, rel string) (*os.File, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return r.Open(rel)
}

func workspaceSafeMkdirAll(root, rel string) error {
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	return r.MkdirAll(rel, 0o755)
}

func workspaceSafeCreate(root, rel string) (*os.File, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	f, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	_ = r.Close()
	return f, err
}

func workspaceSafeWriteFile(root, rel string, data []byte) error {
	clean, err := workspaceCleanSafeRel(rel)
	if err != nil {
		return err
	}
	if parent := path.Dir(clean); parent != "." {
		if err := workspaceSafeMkdirAll(root, parent); err != nil {
			return err
		}
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	return r.WriteFile(clean, data, 0o644)
}

func workspaceSafeRemoveAll(root, rel string) error {
	r, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer r.Close()
	return r.RemoveAll(rel)
}
