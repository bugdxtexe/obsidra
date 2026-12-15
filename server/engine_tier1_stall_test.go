package server

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSteerHooksAutoStallNudgeFiresOnceAfterProbeThresholdWithoutWrites(t *testing.T) {
	gate := newWriteGate(defaultProbedNoWriteNudges, 3, 10*time.Minute)
	h := steerHooks{
		drain: func() (string, bool) { return "", false },
		gate:  gate,
	}

	// First 3 probes proceed normally.
	for i := 0; i < 3; i++ {
		blocked, _, _ := h.PreToolUse(context.Background(), "Bash", nil)
		if blocked {
			t.Fatalf("probe #%d unexpectedly blocked before threshold", i+1)
		}
		h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	}

	// 4th probe hits the auto-stall nudge once.
	blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !blocked || !strings.Contains(msg, "[auto stall check]") {
		t.Fatalf("4th probe without write = (%v, %q), want auto stall check nudge", blocked, msg)
	}

	// Write tools are NEVER blocked by the stall nudge.
	blockedWrite, _, _ := h.PreToolUse(context.Background(), "record_fact", nil)
	if blockedWrite {
		t.Fatal("write tool record_fact must never be blocked by stall nudge")
	}

	// Nudge fires at most once per run.
	blockedAgain, _, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if blockedAgain {
		t.Fatal("auto stall nudge must fire at most once per run")
	}
}

func TestSteerHooksAutoStallNudgeDisarmedOnceWorkerWrites(t *testing.T) {
	gate := newWriteGate(defaultProbedNoWriteNudges, 2, 10*time.Minute)
	h := steerHooks{
		drain: func() (string, bool) { return "", false },
		gate:  gate,
	}
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	h.PostToolUse(context.Background(), "record_fact", nil, nil, false)
	h.PostToolUse(context.Background(), "Bash", nil, nil, false)

	if blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil); blocked {
		t.Fatalf("worker that already wrote must not be stall-nudged: %q", msg)
	}
	if !gate.wrote.Load() {
		t.Fatal("expected wrote flag to be set")
	}
	// Legacy nil-probeCount gate must not block.
	legacy := steerHooks{
		drain: func() (string, bool) { return "", false },
		gate:  &writeGate{probed: new(atomic.Bool), wrote: new(atomic.Bool), nudges: new(atomic.Int64), limit: 2},
	}
	if blocked, _, _ := legacy.PreToolUse(context.Background(), "Bash", nil); blocked {
		t.Fatal("legacy nil-probeCount gate must not block")
	}
}

func TestSteerHooksExemptsReadOnlyInspectionToolsFromAutoStallCheck(t *testing.T) {
	gate := newWriteGate(defaultProbedNoWriteNudges, 2, 10*time.Minute)
	h := steerHooks{
		drain: func() (string, bool) { return "", false },
		gate:  gate,
	}

	// Read-only inspection tools must NOT increment probeCount or trip [auto stall check].
	readTools := []string{"analyze_image", "list_assets", "get_worker_trace", "search_all_worker_traces", "traffic_search", "js_search", "list_facts"}
	for _, rt := range readTools {
		if blocked, msg, _ := h.PreToolUse(context.Background(), rt, nil); blocked {
			t.Fatalf("read-only tool %s blocked before probes: %q", rt, msg)
		}
		h.PostToolUse(context.Background(), rt, nil, nil, false)
	}
	if got := gate.probeCount.Load(); got != 0 {
		t.Fatalf("read-only inspection tools incremented probeCount = %d, want 0", got)
	}

	// Hit active probe threshold (2 Bash probes), then verify read-only inspection
	// tools STILL proceed unblocked so the worker can inspect evidence to call record_fact.
	for i := 0; i < 2; i++ {
		h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	}
	for _, rt := range readTools {
		if blocked, msg, _ := h.PreToolUse(context.Background(), rt, nil); blocked {
			t.Fatalf("read-only tool %s must never be blocked by [auto stall check]: %q", rt, msg)
		}
	}
	// Next active probe still gets nudged cleanly.
	if blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", nil); !blocked || !strings.Contains(msg, "[auto stall check]") {
		t.Fatalf("active probe after threshold = (%v, %q), want [auto stall check]", blocked, msg)
	}
}

// Task 84: 48 [auto stall check] errors included reading background output
// (TaskOutput), waits (sleep), diagnostics (mobile_doctor), js_read, and 21
// pure local-shell reads (cat/grep/sed/ls on extracted APK/HTML files). None
// of those are target probes and must neither count toward the probe streak nor
// be blocked once the threshold is reached.
func TestSteerHooksAutoStallExemptsReadWaitToolsAndLocalBashReads(t *testing.T) {
	gate := newWriteGate(defaultProbedNoWriteNudges, 2, 10*time.Minute)
	h := steerHooks{drain: func() (string, bool) { return "", false }, gate: gate}
	exempt := []struct{ name, input string }{
		{"TaskOutput", `{"task_id":"task_18"}`},
		{"sleep", `{"seconds":30}`},
		{"mobile_doctor", `{}`},
		{"js_read", `{"file_id":13708,"limit":40,"start_line":150}`},
		{"node_detail", `{"id":1}`},
		{"graph_overview", `{}`},
		{"get_worker_output", `{"intent_id":1}`},
		{"get_task_graph", `{}`},
		{"Bash", `{"command":"cd /app/data/tasks/84/i24981/apk_extract && ls smali4/b3c.smali smali4/eod.smali 2>/dev/null; grep -n \"method.*g()I\" smali4/b3c.smali | head"}`},
		{"Bash", `{"command":"cat /app/data/tasks/84/i25273/smali4/TPayInvoiceAttribute.smali | sed -n '1,120p'"}`},
		{"Bash", `{"command":"date -u"}`},
	}
	for _, tc := range exempt {
		if blocked, msg, _ := h.PreToolUse(context.Background(), tc.name, []byte(tc.input)); blocked {
			t.Fatalf("exempt %s blocked pre-threshold: %q", tc.name, msg)
		}
		h.PostToolUse(context.Background(), tc.name, []byte(tc.input), nil, false)
	}
	if got := gate.probeCount.Load(); got != 0 {
		t.Fatalf("read/wait/local-read calls incremented probeCount = %d, want 0", got)
	}

	active := []byte(`{"command":"curl -sS https://store-staging.atom.com.mm/mytmapi/v1/en/account"}`)
	for i := 0; i < 2; i++ {
		h.PostToolUse(context.Background(), "Bash", active, nil, false)
	}
	if got := gate.probeCount.Load(); got != 2 {
		t.Fatalf("active Bash probe count = %d, want 2", got)
	}
	// At the threshold, local reads still run; an active probe gets the nudge.
	local := []byte(`{"command":"grep -rn \"remove\" /app/data/tasks/84/i24983/jadxout/sources/mm/cws/telenor/app/mvp/model/multi_account/remove/"}`)
	if blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", local); blocked {
		t.Fatalf("local read blocked at threshold: %q", msg)
	}
	if blocked, msg, _ := h.PreToolUse(context.Background(), "Bash", active); !blocked || !strings.Contains(msg, "[auto stall check]") {
		t.Fatalf("active probe at threshold = (%v, %q), want auto stall nudge", blocked, msg)
	}
}

func TestIsLocalReadOnlyBashClassification(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
		want bool
	}{
		{"local grep with alternation", `cd /app/data/tasks/84/i24983/jadxout/sources && grep -E "eqb|private final" mm/cws/telenor/app/mvp/model/multi_account/remove/RemoveMultiAcPostBody.java 2>/dev/null`, true},
		{"local sed pipeline", `cat /app/data/tasks/84/i25273/smali4/mm/cws/telenor/app/tpay/data/TPayInvoiceAttribute.smali | sed -n '1,120p'`, true},
		{"date", `date -u`, true},
		{"sleep", `sleep 30`, true},
		{"curl target", `curl -sS https://store-staging.atom.com.mm/mytmapi/v1/en/account`, false},
		{"python target helper", `cd /app/data/tasks/84/i25272 && python3 probe.py post 633 v2/en/flexi/buy '{}'`, false},
		{"python heredoc local parse", `cd /app/data/tasks/84/i25084 && python3 - <<'EOF'`, false},
		{"script creation with write redirect", `cd /app/data/tasks/84/i25141 && cat > sdkcb.py <<'EOF'`, false},
		{"adb", `export ADB_SERVER_SOCKET=tcp:host.docker.internal:5037; timeout 15 adb devices`, false},
		{"complex loop", `for c in ESimVerifyOtpAttribute ESimQrCodeDetail; do grep -q "$c" file; done`, false},
	}
	for _, tc := range cases {
		raw, _ := json.Marshal(map[string]string{"command": tc.cmd})
		if got := isLocalReadOnlyBash(raw); got != tc.want {
			t.Errorf("%s: isLocalReadOnlyBash(%q) = %v, want %v", tc.name, tc.cmd, got, tc.want)
		}
	}
}
