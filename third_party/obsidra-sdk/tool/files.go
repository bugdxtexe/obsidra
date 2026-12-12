package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// verifyOpenedMatchesPath is one layer of the GD-15 TOCTOU guard for reads:
// resolvePathE (inside the sandbox root) runs before the open, and an
// attacker who controls the work dir can swap a path component for a symlink
// in between. Opening first and then comparing the opened file's identity
// (os.SameFile) against a fresh Stat of the path detects a swap that lands
// between the open and this check — the fd we read is not the file the path
// now names — so the read fails instead of following the plant.
//
// Honest limit: a parent swap that lands BEFORE the open and persists
// through this check passes SameFile, because Stat follows the same swapped
// path the open did. The rooted open closes that pre-open window on linux
// (openat2 RESOLVE_BENEATH, in-kernel; fd-walk fallback on pre-openat2
// kernels) and on darwin/BSD (fd-walk from the root fd, per-component
// O_NOFOLLOW + containment-checked symlink resolution); on windows the
// rooted walk confines reparse components to the root (path-based
// traversal — a swap to a real in-root directory is not distinguishable)
// and unrooted calls keep the documented residual.
func verifyOpenedMatchesPath(f *os.File, path string) error {
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	current, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(opened, current) {
		return fmt.Errorf("path changed during read (possible symlink swap): %s", path)
	}
	return nil
}

// openRead opens path, verifies the opened inode still matches the path, and
// returns its contents. Unrooted: callers without a sandbox root keep the
// path-based open (final-component follows are already confined by
// resolvePathE's check where a root exists).
func openRead(path string) ([]byte, error) {
	return openReadRooted(path, "")
}

// openReadRooted is openRead anchored at the sandbox root when one is known:
// on linux the open is openat2(RESOLVE_BENEATH) relative to the root fd
// (fd-walk fallback pre-openat2), on darwin/BSD an fd-walk from the root
// fd, and on windows a reparse-confining component walk from the root, so
// a parent symlink swapped in after resolvePathE cannot redirect the read
// outside the root. A final-component symlink is followed only while it
// resolves beneath the root (reads keep their historical semantics there).
func openReadRooted(path, root string) ([]byte, error) {
	f, err := openFileRooted(path, os.O_RDONLY, 0o644, root, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := verifyOpenedMatchesPath(f, path); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// openFileNoFollow opens path refusing a final-component symlink (see
// openFileRooted). Kept for unrooted callers; rooted callers use
// openFileNoFollowRooted.
func openFileNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return openFileRooted(path, flag, perm, "", true)
}

// openFileNoFollowRooted is openFileNoFollow anchored at the sandbox root
// when one is known: on linux the open is openat2(RESOLVE_BENEATH) relative
// to the root fd with O_NOFOLLOW (fd-walk fallback pre-openat2), on
// darwin/BSD an fd-walk from the root fd with O_NOFOLLOW per component, and
// on windows a component walk that refuses a reparse final component and
// confines reparse parents to the root's final path — so neither a
// final-component symlink nor a parent-directory symlink swapped in after
// resolvePathE can redirect the open outside the root.
func openFileNoFollowRooted(path string, flag int, perm os.FileMode, root string) (*os.File, error) {
	return openFileRooted(path, flag, perm, root, true)
}

// writeFileNoFollow is the GD-15 write-side guard (files.go's counterpart to
// openRead): it writes through an O_NOFOLLOW fd (see openFileNoFollow), so a
// final-component symlink swapped in after resolvePathE cannot redirect the
// write outside the checked path. Overwrite of a regular file and creation
// of a new file keep os.WriteFile semantics; only the symlink follow is
// removed.
func writeFileNoFollow(path string, data []byte, perm os.FileMode) error {
	return writeFileNoFollowRooted(path, data, perm, "")
}

// writeFileNoFollowRooted is writeFileNoFollow anchored at the sandbox root
// when one is known (linux: openat2 RESOLVE_BENEATH + O_NOFOLLOW — parent
// swaps escaping the root are refused in the same syscall as the open, with
// the shared fd-walk as the pre-openat2 fallback; darwin/BSD: fd-walk from
// the root fd, escaping symlink components refused; windows: reparse
// components confined to the root's final path, reparse final refused).
// Residual on windows only: the walk is path-based (no dirfd inode pinning),
// so a parent swapped for a real in-root directory after resolvePathE is
// not distinguishable; a pre-planted escaping parent symlink is still
// refused earlier by resolvePathE.
func writeFileNoFollowRooted(path string, data []byte, perm os.FileMode, root string) error {
	f, err := openFileNoFollowRooted(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm, root)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// NewRead builds the Read tool: reads a file with cat -n style line numbers and
// optional offset/limit.
func NewRead() CoreTool {
	return Build(Spec{
		Name:        "Read",
		Description: "Reads a file from the local filesystem and returns its contents with line numbers. Use offset/limit for large files. Always read a file before editing it.",
		Prompt:      "file_path may be absolute or relative to the working directory. Output lines are prefixed with their 1-based line number.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path": map[string]any{"type": "string", "description": "Path to the file to read."},
				"offset":    map[string]any{"type": "integer", "description": "1-based line to start from."},
				"limit":     map[string]any{"type": "integer", "description": "Max lines to read (default 2000)."},
			},
			"required": []any{"file_path"},
		},
		ReadOnly:    always,
		Concurrent:  always,
		Permissions: allowReadOnly,
		Run:         runRead,
	})
}

const maxLineLen = 2000

func runRead(_ context.Context, input json.RawMessage, tc *ToolContext) (Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Offset   int    `json:"offset"`
		Limit    int    `json:"limit"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return Result{}, err
	}
	path, err := resolvePathE(tc, in.FilePath)
	if err != nil {
		return Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	if info.IsDir() {
		return Errorf(fmt.Sprintf("Error: %s is a directory, not a file. Use LS or Glob to list its contents.", in.FilePath)), nil
	}
	data, err := openReadRooted(path, sandboxRoot(tc)) // GD-15: rooted open-then-verify, no check-then-open gap
	if err != nil {
		return Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	if isBinary(data) {
		return Text(fmt.Sprintf("[binary file %s not shown — %d bytes]", in.FilePath, len(data))), nil
	}
	lines := strings.Split(string(data), "\n")
	start := 0
	if in.Offset > 0 {
		start = in.Offset - 1
	}
	if start > len(lines) {
		start = len(lines)
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 2000
	}
	end := start + limit
	if end > len(lines) {
		end = len(lines)
	}
	var b strings.Builder
	for i := start; i < end; i++ {
		line := lines[i]
		if len(line) > maxLineLen {
			line = line[:maxLineLen] + "… [line truncated]"
		}
		fmt.Fprintf(&b, "%6d\t%s\n", i+1, line)
	}
	if b.Len() == 0 {
		if len(data) == 0 {
			return Text("(file is empty)"), nil
		}
		return Text("(no lines in the requested range)"), nil
	}
	return Text(readCapture(tc, b.String(), start)), nil
}

// readOutputBonus lifts the Read tool's output budget above the shared default
// (ToolContext.MaxOutputChars): Read gets a little more room before truncating.
const readOutputBonus = 1000

// readCapture bounds Read's line-numbered output. When it exceeds the Read budget
// (MaxToolOutputChars + readOutputBonus) it cuts at a line boundary and tells the
// model the exact offset to continue from — the source file is already on disk, so
// there is no need to spill a copy: the model just pages on with Read(offset=…).
// start is the 0-based line the output began at.
func readCapture(tc *ToolContext, s string, start int) string {
	max := maxOut(tc) + readOutputBonus
	if len(s) <= max {
		return s
	}
	head, headLines := headWithinBudget(s, max)
	nextOffset := start + headLines + 1 // 1-based file line to continue from
	return head + fmt.Sprintf(
		"\n... [Read truncated to fit the output limit. Continue reading the file with Read offset=%d (and an optional limit), or narrow with Grep/`sed -n`.] ...",
		nextOffset)
}

// headWithinBudget returns the largest whole-line prefix of s within max bytes and
// the number of lines it contains. Falls back to a hard cut if a single line
// already exceeds the budget (no newline within reach).
func headWithinBudget(s string, max int) (string, int) {
	if len(s) <= max {
		return s, strings.Count(s, "\n")
	}
	cut := strings.LastIndexByte(s[:max], '\n')
	if cut < 0 {
		return s[:max], 0
	}
	head := s[:cut+1]
	return head, strings.Count(head, "\n")
}

// isBinary reports whether data looks like a binary (non-text) file, using the
// common heuristic of a NUL byte in the first chunk.
func isBinary(data []byte) bool {
	n := len(data)
	if n > 8000 {
		n = 8000
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

// NewWrite builds the Write tool: creates or overwrites a file.
func NewWrite() CoreTool {
	return Build(Spec{
		Name:        "Write",
		Description: "Writes a file to the local filesystem, creating parent directories and overwriting any existing file. Prefer Edit for modifying existing files.",
		Prompt:      "Provide the complete file contents — Write replaces the whole file.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path": map[string]any{"type": "string", "description": "Path of the file to write."},
				"content":   map[string]any{"type": "string", "description": "Full contents to write."},
			},
			"required": []any{"file_path", "content"},
		},
		Run: runWrite,
	})
}

func runWrite(_ context.Context, input json.RawMessage, tc *ToolContext) (Result, error) {
	var in struct {
		FilePath string `json:"file_path"`
		Content  string `json:"content"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return Result{}, err
	}
	path, err := resolvePathE(tc, in.FilePath)
	if err != nil {
		return Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	existed := false
	// Lstat, not Stat: a symlink final component is refused here for a clear
	// message (dangling links included — Stat would miss those entirely).
	// The race-proof half is writeFileNoFollowRooted's anchored open below;
	// this check alone would still leave a check-to-open window.
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return Errorf(fmt.Sprintf("Error writing %s: refusing to write through a symlink: %s", in.FilePath, path)), nil
		}
		if info.IsDir() {
			return Errorf(fmt.Sprintf("Error: %s is an existing directory, not a file.", in.FilePath)), nil
		}
		existed = true
	}
	if dir := filepath.Dir(path); dir != "" {
		// Residual: MkdirAll is path-based — a parent swapped to an escaping
		// symlink between resolvePathE and here could create directories
		// outside the root. The file open below is root-anchored on
		// linux/darwin/windows and refuses the escape, so no file content lands outside; only
		// empty 0700 directories could be created (pre-planted escaping
		// parents are refused by resolvePathE before this point).
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return Errorf(fmt.Sprintf("Error creating directory: %v", err)), nil
		}
	}
	if err := writeFileNoFollowRooted(path, []byte(in.Content), 0o600, sandboxRoot(tc)); err != nil {
		return Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	OwnSandboxTree(path, tc.Env)
	verb := "Created"
	if existed {
		verb = "Overwrote"
	}
	return Text(fmt.Sprintf("%s %s (%d bytes)", verb, in.FilePath, len(in.Content))), nil
}

// NewEdit builds the Edit tool: exact string replacement with uniqueness check.
func NewEdit() CoreTool {
	return Build(Spec{
		Name:        "Edit",
		Description: "Performs an exact string replacement in a file. old_string must match exactly once unless replace_all is set. Read the file first so old_string matches precisely.",
		Prompt:      "old_string must match the file exactly (whitespace included) and be unique unless replace_all is true. new_string must differ from old_string.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path":   map[string]any{"type": "string", "description": "Path of the file to edit."},
				"old_string":  map[string]any{"type": "string", "description": "Exact text to replace."},
				"new_string":  map[string]any{"type": "string", "description": "Replacement text."},
				"replace_all": map[string]any{"type": "boolean", "description": "Replace all occurrences."},
			},
			"required": []any{"file_path", "old_string", "new_string"},
		},
		Run: runEdit,
	})
}

func runEdit(_ context.Context, input json.RawMessage, tc *ToolContext) (Result, error) {
	var in struct {
		FilePath   string `json:"file_path"`
		OldString  string `json:"old_string"`
		NewString  string `json:"new_string"`
		ReplaceAll bool   `json:"replace_all"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return Result{}, err
	}
	if in.OldString == in.NewString {
		return Errorf("Error: old_string and new_string are identical"), nil
	}
	path, err := resolvePathE(tc, in.FilePath)
	if err != nil {
		return Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	// GD-15 write side: read AND write through one O_RDWR|O_NOFOLLOW fd.
	// The old flow (openRead, then a path-based WriteFile) followed a
	// symlink swapped in between the read and the write; writing through
	// the verified fd makes that swap harmless — we write the inode we
	// read, never whatever the path names later.
	f, err := openFileNoFollowRooted(path, os.O_RDWR, 0o644, sandboxRoot(tc))
	if err != nil {
		return Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	defer f.Close()
	if err := verifyOpenedMatchesPath(f, path); err != nil {
		return Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return Errorf(fmt.Sprintf("Error reading %s: %v", in.FilePath, err)), nil
	}
	content := string(data)
	count := strings.Count(content, in.OldString)
	if count == 0 {
		return Errorf(fmt.Sprintf("Error: old_string not found in %s", in.FilePath)), nil
	}
	if count > 1 && !in.ReplaceAll {
		return Errorf(fmt.Sprintf("Error: old_string is not unique in %s (%d matches); add context or set replace_all", in.FilePath, count)), nil
	}
	var updated string
	if in.ReplaceAll {
		updated = strings.ReplaceAll(content, in.OldString, in.NewString)
	} else {
		updated = strings.Replace(content, in.OldString, in.NewString, 1)
	}
	// Truncate+write via the same fd (perm was only ever a create-time
	// default; Edit requires an existing file, so mode is unchanged).
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	if err := f.Truncate(0); err != nil {
		return Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	if _, err := f.Write([]byte(updated)); err != nil {
		return Errorf(fmt.Sprintf("Error writing %s: %v", in.FilePath, err)), nil
	}
	OwnSandboxTree(path, tc.Env)
	return Text(fmt.Sprintf("Edited %s (%d replacement(s))", in.FilePath, count)), nil
}
