package guard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"obsidra-sdk/hook"
	"obsidra/intercept"
	"obsidra/pathguard"
)

// pathGuardFixture builds a work dir, a protected file outside it, and a guard
// wired to treat that file as control-plane data.
func pathGuardFixture(t *testing.T) (*Guard, string, string) {
	t.Helper()
	workDir := t.TempDir()
	secretDir := t.TempDir()
	secret := filepath.Join(secretDir, "jwt.key")
	if err := os.WriteFile(secret, []byte("signing key"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := New()
	g.SetPathGuard(pathguard.New(secret))
	return g, workDir, secret
}

func fileToolEvent(tool, path string) hook.Event {
	input, _ := json.Marshal(map[string]string{"file_path": path})
	return hook.Event{Type: hook.PreToolUse, ToolName: tool, Input: input}
}

// TestGuardBlocksFileToolOnProtectedPath: the file tools are the deterministic
// surface; reading the platform's own signing key through them must be blocked
// before any rule or model is consulted.
func TestGuardBlocksFileToolOnProtectedPath(t *testing.T) {
	g, workDir, secret := pathGuardFixture(t)
	ctx := intercept.WithReviewWorkingDirectory(context.Background(), workDir)
	for _, tool := range []string{"Read", "Write", "Edit", "MultiEdit"} {
		res := g.preToolUse(ctx, fileToolEvent(tool, secret))
		if res.Decision != "block" {
			t.Errorf("%s on the protected path was not blocked: %+v", tool, res)
		}
	}
}

// TestGuardBlocksRelativePathAgainstBoundWorkingDir: the same protection must
// hold when the tool names the secret relatively to the run's work dir.
func TestGuardBlocksRelativePathAgainstBoundWorkingDir(t *testing.T) {
	g, workDir, secret := pathGuardFixture(t)
	rel, err := filepath.Rel(workDir, secret)
	if err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithReviewWorkingDirectory(context.Background(), workDir)
	if res := g.preToolUse(ctx, fileToolEvent("Read", rel)); res.Decision != "block" {
		t.Fatalf("relative path to the protected file was not blocked: %+v", res)
	}
}

// TestGuardBlocksSymlinkEscapeFromWorkDir: an agent that plants a link in its own
// work dir must not read the secret through it.
func TestGuardBlocksSymlinkEscapeFromWorkDir(t *testing.T) {
	g, workDir, secret := pathGuardFixture(t)
	if err := os.Symlink(secret, filepath.Join(workDir, "leak")); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithReviewWorkingDirectory(context.Background(), workDir)
	if res := g.preToolUse(ctx, fileToolEvent("Read", "leak")); res.Decision != "block" {
		t.Fatalf("symlink to the protected file was not blocked: %+v", res)
	}
}

// TestGuardAllowsOrdinaryWorkspaceRead is the other half of the requirement: the
// check must not get in the way of real work.
func TestGuardAllowsOrdinaryWorkspaceRead(t *testing.T) {
	g, workDir, _ := pathGuardFixture(t)
	if err := os.WriteFile(filepath.Join(workDir, "notes.txt"), []byte("target"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := intercept.WithReviewWorkingDirectory(context.Background(), workDir)
	if res := g.preToolUse(ctx, fileToolEvent("Read", "notes.txt")); res.Decision == "block" {
		t.Fatalf("an ordinary work-dir file was blocked: %+v", res)
	}
}

// TestGuardPathCheckDoesNotParseShellCommands pins the GD-13 contract: a Bash
// command naming a protected path IS deterministically blocked (the former
// "Bash is out of scope" behavior let `cat <vault>` sail past the file-tool
// check to the judge alone).
func TestGuardPathCheckDoesNotParseShellCommands(t *testing.T) {
	g, workDir, secret := pathGuardFixture(t)
	input, _ := json.Marshal(map[string]string{"command": "cat " + secret})
	ctx := intercept.WithReviewWorkingDirectory(context.Background(), workDir)
	ev := hook.Event{Type: hook.PreToolUse, ToolName: "Bash", Input: input}
	if res := g.preToolUse(ctx, ev); res.Decision != "block" {
		t.Fatalf("Bash cat of a protected path must be blocked (GD-13): %+v", res)
	}
}

// TestGuardBlocksFileToolsOnTranscriptAndProtectedRoots covers the production
// wiring for task agents: they run with the data dir as their working
// directory, so their file tools could otherwise open other tasks' transcripts
// (revealed account credentials, persisted verbatim) and the protected evidence
// subtree. Both roots arrive as extra entries on pathguard.Default, and a
// directory entry protects the whole subtree.
func TestGuardBlocksFileToolsOnTranscriptAndProtectedRoots(t *testing.T) {
	base := t.TempDir()
	dataDir := filepath.Join(base, "data")
	transcriptRoot := filepath.Join(dataDir, "transcripts")
	protectedRoot := filepath.Join(dataDir, "data", "protected")
	for _, p := range []string{
		filepath.Join(transcriptRoot, "sess-abc.jsonl"),
		filepath.Join(protectedRoot, "tasks", "1", "js", "x.js"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("control-plane data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g := New()
	g.SetPathGuard(pathguard.Default(transcriptRoot, protectedRoot))
	ctx := intercept.WithReviewWorkingDirectory(context.Background(), dataDir)
	for _, tool := range []string{"Read", "Write", "Edit", "MultiEdit"} {
		if res := g.preToolUse(ctx, fileToolEvent(tool, filepath.Join(transcriptRoot, "sess-abc.jsonl"))); res.Decision != "block" {
			t.Errorf("%s on a session transcript was not blocked: %+v", tool, res)
		}
		if res := g.preToolUse(ctx, fileToolEvent(tool, filepath.Join(protectedRoot, "tasks", "1", "js", "x.js"))); res.Decision != "block" {
			t.Errorf("%s on protected evidence was not blocked: %+v", tool, res)
		}
	}
	// The other half: an ordinary task workspace file under the same data dir
	// (the worker's per-intent run dir) must stay usable.
	workspace := filepath.Join(dataDir, "tasks", "7", "i42")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	notes := filepath.Join(workspace, "notes.txt")
	if err := os.WriteFile(notes, []byte("target notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := g.preToolUse(ctx, fileToolEvent("Read", notes)); res.Decision == "block" {
		t.Fatalf("an ordinary task workspace file was blocked: %+v", res)
	}
}
