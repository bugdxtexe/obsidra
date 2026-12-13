package tool

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSandboxEnvRoundTripAndChildScrubbing(t *testing.T) {
	env := SandboxEnv(20123, 20123, "/tmp/task/.home", "/tmp/task/.tmp", "/tmp/task/i1")
	sb := SandboxFromEnv(env)
	if sb == nil || sb.UID != 20123 || sb.GID != 20123 || sb.HomeDir != "/tmp/task/.home" || sb.RootDir != "/tmp/task/i1" {
		t.Fatalf("SandboxFromEnv = %+v", sb)
	}
	child := withEnv(env)
	for _, kv := range child {
		if strings.HasPrefix(kv, "__OBSIDRA_SBX_") {
			t.Fatalf("sandbox marker leaked to child: %q", kv)
		}
	}
	joined := strings.Join(child, "\n")
	for _, want := range []string{
		"HOME=/tmp/task/.home", "TMPDIR=/tmp/task/.tmp", "PYTHONNOUSERSITE=1",
		"PYTHONSAFEPATH=1", "PYTHONDONTWRITEBYTECODE=1",
		"PYTHONPYCACHEPREFIX=/tmp/task/.tmp/pycache",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_COUNT=5",
		"GIT_CONFIG_KEY_0=core.hooksPath", "GIT_CONFIG_VALUE_0=/dev/null",
		"GIT_CONFIG_KEY_1=core.fsmonitor", "GIT_CONFIG_VALUE_1=false",
		"GIT_CONFIG_KEY_2=credential.helper", "GIT_CONFIG_VALUE_2=/bin/true",
		"GIT_CONFIG_KEY_3=core.pager", "GIT_CONFIG_VALUE_3=cat",
		"GIT_CONFIG_KEY_4=protocol.ext.allow", "GIT_CONFIG_VALUE_4=never",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("child env missing %q:\n%s", want, joined)
		}
	}
}

func TestSandboxEnvPycachePrefixDerivation(t *testing.T) {
	cases := []struct {
		name string
		sb   *ExecSandbox
		want string
	}{
		{"tempdir", &ExecSandbox{UID: 1, GID: 1, HomeDir: "/tmp/h", TempDir: "/tmp/t"}, "PYTHONPYCACHEPREFIX=" + filepath.Join("/tmp/t", "pycache")},
		{"homeonly", &ExecSandbox{UID: 1, GID: 1, HomeDir: "/tmp/h"}, "PYTHONPYCACHEPREFIX=" + filepath.Join("/tmp/h", ".cache", "pycache")},
		{"uidonly", &ExecSandbox{UID: 1, GID: 1}, "PYTHONPYCACHEPREFIX=" + filepath.Join(os.TempDir(), "obsidra-pycache")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if joined := strings.Join(tc.sb.Env(nil), "\n"); !strings.Contains(joined, tc.want) {
				t.Fatalf("child env missing %q:\n%s", tc.want, joined)
			}
		})
	}
}

func TestSandboxRootedPathBlocksEscapes(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "i1", "file.txt")
	if err := os.MkdirAll(filepath.Dir(inside), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	sb := &ExecSandbox{UID: 20001, GID: 20001, RootDir: root}

	if err := sb.RootedPath(inside); err != nil {
		t.Fatalf("inside path rejected: %v", err)
	}
	for _, p := range []string{outside, filepath.Join(root, "..", "etc", "passwd")} {
		if err := sb.RootedPath(p); err == nil {
			t.Fatalf("outside path %q was allowed", p)
		}
	}
	// A symlink inside the root that points out must not be followed.
	link := filepath.Join(root, "escape")
	if err := os.Symlink(filepath.Dir(outside), link); err == nil {
		if err := sb.RootedPath(filepath.Join(link, filepath.Base(outside))); err == nil {
			t.Fatal("symlink escape was allowed")
		}
	}
}

func TestFileToolsRefusePathsOutsideSandboxRoot(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(secret, []byte("top secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	tc := &ToolContext{WorkingDir: root, Env: SandboxEnv(20001, 20001, root, root, root)}
	res, err := runRead(nil, []byte(`{"file_path":`+strconvQuote(secret)+`}`), tc)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("Read outside sandbox root succeeded: %+v", res)
	}
}

func strconvQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"`
}

func TestSandboxOwnedPathsWalksUpToRootOnly(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "sub", "deep", "script.py")
	got := sandboxOwnedPaths(nested, root)
	want := []string{
		nested,
		filepath.Join(root, "sub", "deep"),
		filepath.Join(root, "sub"),
	}
	if len(got) != len(want) {
		t.Fatalf("sandboxOwnedPaths = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sandboxOwnedPaths[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}
