package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"strings"
	"testing"
)

// XC-12 pass-6 helper: a validated tool-input decode that fails must LOG the
// decode error (previously `_ = json.Unmarshal(...)` discarded it, and the
// zero value failed closed on the following validation check with no trace
// distinguishing "malformed input" from "field missing"). The helper keeps
// the fail-closed-on-zero-value behavior — it only adds the log line.
func TestDecodeToolInputLoggedLogsBadInputAndKeepsZero(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })

	var a struct {
		Name string `json:"name"`
		N    int    `json:"n"`
	}
	decodeToolInputLogged("test_tool", json.RawMessage("{not json"), &a)
	if a.Name != "" || a.N != 0 {
		t.Fatalf("args = %+v, want zero value kept (fail-closed arm)", a)
	}
	if !strings.Contains(buf.String(), "test_tool") {
		t.Fatalf("decode failure not logged; log = %q, want site %q mentioned", buf.String(), "test_tool")
	}

	// Wrong-typed field also logs and leaves that field zero.
	buf.Reset()
	decodeToolInputLogged("test_tool", json.RawMessage(`{"n":"str"}`), &a)
	if a.N != 0 {
		t.Fatalf("N = %d, want 0 after failed decode", a.N)
	}
	if !strings.Contains(buf.String(), "test_tool") {
		t.Fatalf("type-mismatch decode failure not logged; log = %q", buf.String())
	}

	// Valid input decodes and logs nothing.
	buf.Reset()
	decodeToolInputLogged("test_tool", json.RawMessage(`{"name":"x","n":3}`), &a)
	if a.Name != "x" || a.N != 3 {
		t.Fatalf("args = %+v, want {x 3}", a)
	}
	if buf.Len() != 0 {
		t.Fatalf("valid decode logged %q, want silence", buf.String())
	}
}

// XC-12 pass-6 at the tool sites: malformed input to a validated platform /
// orchestration tool still returns the SAME validation error as the old
// discard-to-zero path (behavior unchanged), but the decode failure is now
// logged with the tool name.
func TestValidatedToolsMalformedInputFailsClosedAndLogs(t *testing.T) {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })

	s := &Server{skillDir: t.TempDir()}

	// create_skill: malformed JSON -> zero name -> same validation error.
	buf.Reset()
	res, err := s.toolCreateSkill().Call(context.Background(), json.RawMessage("{bad"), nil)
	if err != nil || !res.IsError {
		t.Fatalf("create_skill malformed: err=%v res=%+v, want tool error (fail-closed)", err, res)
	}
	if !strings.Contains(res.Flatten(), "invalid skill name") {
		t.Fatalf("create_skill malformed message = %q, want invalid-skill-name validation (unchanged)", res.Flatten())
	}
	if !strings.Contains(buf.String(), "create_skill") {
		t.Fatalf("create_skill decode failure not logged; log = %q", buf.String())
	}

	// spawn_task (orchestration): malformed JSON -> zero goal -> same error.
	buf.Reset()
	res, err = s.toolSpawnTask().Call(context.Background(), json.RawMessage("{bad"), nil)
	if err != nil || !res.IsError {
		t.Fatalf("spawn_task malformed: err=%v res=%+v, want tool error (fail-closed)", err, res)
	}
	if !strings.Contains(res.Flatten(), "goal is required") {
		t.Fatalf("spawn_task malformed message = %q, want goal-required (unchanged)", res.Flatten())
	}
	if !strings.Contains(buf.String(), "spawn_task") {
		t.Fatalf("spawn_task decode failure not logged; log = %q", buf.String())
	}

	// update_mcp (platform): malformed JSON -> zero id -> same error.
	buf.Reset()
	res, err = s.toolUpdateMCP().Call(context.Background(), json.RawMessage("{bad"), nil)
	if err != nil || !res.IsError {
		t.Fatalf("update_mcp malformed: err=%v res=%+v, want tool error (fail-closed)", err, res)
	}
	if !strings.Contains(res.Flatten(), "id is required") {
		t.Fatalf("update_mcp malformed message = %q, want id-required (unchanged)", res.Flatten())
	}
	if !strings.Contains(buf.String(), "update_mcp") {
		t.Fatalf("update_mcp decode failure not logged; log = %q", buf.String())
	}
}
