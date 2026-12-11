package main

import (
	"os"
	"path/filepath"
	"testing"
)

// IN-26: sqlitestress deletes (-db path) before it opens anything, so a
// non-/tmp path must be refused unless --force is given explicitly.
func TestValidateDBPathRefusesNonTmpPaths(t *testing.T) {
	ok := []string{
		"/tmp/sqlitestress.sqlite",
		"/tmp/sub/dir/x.db",
		filepath.Join(os.TempDir(), "x.db"),
	}
	for _, p := range ok {
		if err := validateDBPath(p, false); err != nil {
			t.Errorf("%s should be allowed: %v", p, err)
		}
	}
	bad := []string{
		"/etc/passwd",
		"/tmp/../etc/x.db",
		"relative.db",
		"./x.db",
		"/var/lib/obsidra/data.db",
		"",
	}
	for _, p := range bad {
		if err := validateDBPath(p, false); err == nil {
			t.Errorf("%q should be refused without --force", p)
		}
		if err := validateDBPath(p, true); err != nil && p != "" {
			t.Errorf("%q with --force should be allowed: %v", p, err)
		}
	}
}
