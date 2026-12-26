package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
)

// echoTestIntent is an intent with a goal, a ToolSet that runs it, and helpers
// to record tool calls and facts on it.
type echoTestIntent struct {
	t      *testing.T
	s      *db.ExplorationStore
	tsx    *ToolSet
	intent int64
	n      int
}

func newEchoTestIntent(t *testing.T) *echoTestIntent {
	t.Helper()
	ts, d, _ := rsiMemoryTools(t)
	ts.as = d.Assets()
	intent, err := ts.ts.AddNode(db.KindIntent, map[string]any{"text": "explain HTTP caching headers"}, 0, "running", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return &echoTestIntent{t: t, s: ts.ts, tsx: ts, intent: intent}
}

// call records a tool_use with input and its tool_result with output, and
// returns the tool_result activity id.
func (e *echoTestIntent) call(tool string, input map[string]string, output string) int64 {
	e.t.Helper()
	e.n++
	useID := "toolu_echo_" + strconv.Itoa(e.n)
	in, _ := json.Marshal(input)
	if _, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "work#1", Kind: "tool_use", Tool: tool, ToolUseID: useID, Summary: tool, Detail: string(in)}); err != nil {
		e.t.Fatal(err)
	}
	id, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "work#1", Kind: "tool_result", Tool: tool, ToolUseID: useID, Detail: output})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// fact records an observed tool_output fact quoting evidence and returns its
// payload, then tries to prove a fresh goal with it.
func (e *echoTestIntent) fact(evidence string) (payload map[string]any, proved bool, refusal string) {
	e.t.Helper()
	in, _ := json.Marshal(map[string]any{
		"summary": "caching headers explained " + strconv.Itoa(e.n), "evidence": evidence,
		"confidence": "observed", "source": "tool_output", "intent_id": e.intent,
	})
	res, err := e.tsx.recordFact().Call(context.Background(), in, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	out := res.Flatten()
	if res.IsError || !strings.HasPrefix(out, "fact recorded: ") {
		e.t.Fatalf("record_fact: %q", out)
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(out, "fact recorded: "), 10, 64)
	if err != nil {
		e.t.Fatal(err)
	}
	n, err := e.s.GetNode(id)
	if err != nil || n == nil {
		e.t.Fatalf("node %d: %v", id, err)
	}
	_ = json.Unmarshal(n.Payload, &payload)
	goal, err := e.s.AddNode(db.KindGoal, map[string]any{"text": "explain caching"}, 0, "open", "worker", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	pin, _ := json.Marshal(map[string]any{"goal_id": goal, "evidence_id": id, "reason": "x"})
	pres, err := e.tsx.proveGoal().Call(context.Background(), pin, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	g, _ := e.s.GetNode(goal)
	met := g != nil && g.State == "met"
	return payload, !pres.IsError && met, pres.Flatten()
}

// A tool result that only repeats what the agent wrote into a tool's input,
// in the same call or in an earlier one, is not an observation: the fact is
// stored unverified and cannot prove a goal.
func TestFactProvenanceRefusesEchoedToolInput(t *testing.T) {
	const heredoc = "Cache-Control tells clients how long they may reuse a response."
	const printf = `The "Vary" header <names> the request headers a cache must match.`
	const written = "ETag lets a client revalidate a cached copy cheaply."
	const mixed = "Expires is the older, absolute form of a freshness lifetime."
	cases := []struct {
		name     string
		calls    func(e *echoTestIntent)
		evidence string
	}{
		{"heredoc then cat in one call", func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": "cat > notes.txt <<'EOF'\n" + heredoc + "\nEOF\ncat notes.txt"}, heredoc+"\n")
		}, heredoc},
		{"printf with JSON-escaped characters", func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": `printf '%s\n' '` + printf + `'`}, printf+"\n")
		}, printf},
		{"file written by one call and read by another", func(e *echoTestIntent) {
			e.call("Write", map[string]string{"file_path": "/work/s.txt", "content": written + "\n"}, "File created successfully at: /work/s.txt")
			e.call("Bash", map[string]string{"command": "ls -la /work"}, "total 4\n-rw-r--r-- 1 kali kali 52 Dec  3 12:00 s.txt")
			e.call("Bash", map[string]string{"command": "cat /work/s.txt"}, written+"\n")
		}, written},
		{"echo next to a real output line", func(e *echoTestIntent) {
			e.call("Bash", map[string]string{"command": "echo '" + mixed + "'; uname -a"}, mixed+"\nLinux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux\n")
		}, mixed + "\nLinux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEchoTestIntent(t)
			tc.calls(e)
			p, proved, refusal := e.fact(tc.evidence)
			note, _ := p["provenance_note"].(string)
			if p["provenance"] != factProvenanceUnverified || !strings.Contains(note, "input of an earlier tool call") {
				t.Errorf("provenance=%v note=%q, want unverified with the input-echo note", p["provenance"], note)
			}
			if proved {
				t.Errorf("echoed fact proved a goal: %q", refusal)
			}
			if p["confidence"] == db.FactConfidenceObserved {
				t.Errorf("unverified fact kept observed confidence: %v", p["confidence"])
			}
		})
	}
}

// Output the agent did not write is still an observation: a grep result whose
// quoted line is not in the command, and an older real result whose line a
// later command repeats.
func TestFactProvenanceAcceptsToolOutputNotInInput(t *testing.T) {
	e := newEchoTestIntent(t)
	grep := e.call("Bash", map[string]string{"command": "grep -i 'server:' /work/headers.txt"}, "Server: nginx/1.25.3 (Ubuntu)\n")
	p, proved, refusal := e.fact("Server: nginx/1.25.3 (Ubuntu)")
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != factProvenanceRecorded || int64(got) != grep || !proved {
		t.Fatalf("grep output: provenance=%v activity=%v proved=%v (%s), want recorded on %d and proved", p["provenance"], p["provenance_activity_id"], proved, refusal, grep)
	}

	scan := e.call("Bash", map[string]string{"command": "redis-cli -h 10.0.0.5 INFO server | head -3"}, "# Server\nredis_version:7.2.4\nredis_mode:standalone_cluster_off")
	e.call("Bash", map[string]string{"command": "echo 'redis_mode:standalone_cluster_off' >> notes.txt"}, "")
	e.call("Bash", map[string]string{"command": "cat notes.txt"}, "redis_mode:standalone_cluster_off\n")
	p, proved, refusal = e.fact("redis_mode:standalone_cluster_off")
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != factProvenanceRecorded || int64(got) != scan || !proved {
		t.Fatalf("older real output: provenance=%v activity=%v proved=%v (%s), want recorded on %d and proved", p["provenance"], p["provenance_activity_id"], proved, refusal, scan)
	}
}

// Evidence quoted from another intent's tool_result does not corroborate a
// fact of this intent, and the fact is still stored (unverified, not dropped).
func TestFactProvenanceIsScopedToSameIntent(t *testing.T) {
	e := newEchoTestIntent(t)
	other, err := e.s.AddNode(db.KindIntent, map[string]any{"text": "other intent"}, 0, "running", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	line := "Server: nginx/1.25.3 (Ubuntu)"
	if _, err := e.s.AppendActivity(db.Activity{NodeID: &other, Worker: "work#1", Kind: "tool_result", Tool: "Bash", Detail: line}); err != nil {
		t.Fatal(err)
	}
	p, proved, refusal := e.fact(line)
	note, _ := p["provenance_note"].(string)
	if p["provenance"] != factProvenanceUnverified || !strings.Contains(note, "this intent's recorded tool_result") {
		t.Fatalf("other intent's output: provenance=%v note=%q, want unverified", p["provenance"], note)
	}
	if proved {
		t.Fatalf("other intent's output proved a goal: %q", refusal)
	}
	if _, ok := p["summary"]; !ok {
		t.Fatal("unverified fact was dropped instead of stored")
	}
}

// A worker's ToolSet knows its claimed intent (SetOwnerNode); record_fact uses
// it when the model omits intent_id, so the evidence still ties to that
// intent's recorded tool_result.
func TestRecordFactFallsBackToRunningIntent(t *testing.T) {
	e := newEchoTestIntent(t)
	e.tsx.SetOwnerNode(e.intent)
	step := e.call("Bash", map[string]string{"command": "grep -i 'server:' /work/headers.txt"}, "Server: nginx/1.25.3 (Ubuntu)\n")
	raw, _ := json.Marshal(map[string]any{
		"summary": "nginx version observed", "evidence": "Server: nginx/1.25.3 (Ubuntu)",
		"confidence": "observed", "source": "tool_output",
	})
	res, err := e.tsx.recordFact().Call(context.Background(), raw, nil)
	if err != nil || res.IsError || !strings.HasPrefix(res.Flatten(), "fact recorded: ") {
		t.Fatalf("record_fact without intent_id: err=%v res=%s", err, res.Flatten())
	}
	id, _ := strconv.ParseInt(strings.TrimPrefix(res.Flatten(), "fact recorded: "), 10, 64)
	n, err := e.s.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d: %v", id, err)
	}
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	if got, _ := p["provenance_activity_id"].(float64); p["provenance"] != factProvenanceRecorded || int64(got) != step {
		t.Fatalf("payload provenance=%v activity=%v, want recorded on %d", p["provenance"], p["provenance_activity_id"], step)
	}
}
