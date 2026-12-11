package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// IN-26: the API key comes from file/env/stdin — never only from argv, where
// it is visible in ps and shell history. Precedence: file > env > stdin >
// deprecated -key flag.
func TestResolveAPIKeyPrecedence(t *testing.T) {
	t.Setenv("IN26_TEST_KEY", "env-key")
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key.txt")
	if err := os.WriteFile(keyFile, []byte("file-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	key, source, err := resolveAPIKey("flag-key", "IN26_TEST_KEY", keyFile, strings.NewReader("stdin-key\n"))
	if err != nil || key != "file-key" || source != "file" {
		t.Fatalf("file precedence: key=%q source=%q err=%v", key, source, err)
	}

	key, source, err = resolveAPIKey("flag-key", "IN26_TEST_KEY", "", strings.NewReader("stdin-key\n"))
	if err != nil || key != "env-key" || source != "env" {
		t.Fatalf("env precedence: key=%q source=%q err=%v", key, source, err)
	}

	t.Setenv("IN26_TEST_KEY", "")
	key, source, err = resolveAPIKey("flag-key", "IN26_TEST_KEY", "", strings.NewReader(" stdin-key \n"))
	if err != nil || key != "stdin-key" || source != "stdin" {
		t.Fatalf("stdin precedence: key=%q source=%q err=%v", key, source, err)
	}

	key, source, err = resolveAPIKey("flag-key", "IN26_TEST_KEY", "", strings.NewReader(""))
	if err != nil || key != "flag-key" || source != "flag" {
		t.Fatalf("flag fallback: key=%q source=%q err=%v", key, source, err)
	}

	key, _, err = resolveAPIKey("", "IN26_TEST_KEY", "", strings.NewReader(""))
	if err == nil || key != "" {
		t.Fatalf("no key anywhere: key=%q err=%v, want error", key, err)
	}

	if _, _, err := resolveAPIKey("", "IN26_TEST_KEY", filepath.Join(dir, "missing"), strings.NewReader("x")); err == nil {
		t.Fatal("missing key file must be an error, not a silent fallthrough")
	}
}
