package server

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestTestMainFailsWhenConfiguredDatabaseIsUnreachable verifies that a
// configured-but-unreachable PostgreSQL database cannot produce a green test
// exit. TestMain runs in a child process with an unreachable DSN; before the
// fix it skipped the suite and exited 0.
func TestTestMainFailsWhenConfiguredDatabaseIsUnreachable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-run", "^$", "-count=1", ".")
	cmd.Dir = "."
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "OBSIDRA_PG_DSN=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "OBSIDRA_PG_DSN=postgres://bugdotexe@127.0.0.1:1/obsidra_nodb?sslmode=disable&connect_timeout=1")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("child go test timed out waiting for unreachable-PostgreSQL failure: %s", out)
	}
	if err == nil {
		t.Fatalf("configured-but-unreachable PostgreSQL test run exited 0; want non-zero failure. Output:\n%s", out)
	}
	if !strings.Contains(string(out), "postgres is not reachable") {
		t.Fatalf("child failure did not report unreachable PostgreSQL: %v\nOutput:\n%s", err, out)
	}
}
