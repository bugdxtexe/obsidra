package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra/traffic"
)

// probeFakeRuntime is a scripted ProbeRuntime. It records every replay plan and
// returns the scripted answer: no socket, no DNS, no external side effect.
type probeFakeCall struct {
	TaskID int64
	Plan   traffic.ReplayPlan
}

type probeFakeRuntime struct {
	mu        sync.Mutex
	exchanges map[string]traffic.AccessExchange
	calls     []probeFakeCall
	next      int
	answer    func(probeFakeCall) (traffic.ReplayAnswer, error)
}

func newProbeFakeRuntime(answer func(probeFakeCall) (traffic.ReplayAnswer, error)) *probeFakeRuntime {
	return &probeFakeRuntime{exchanges: map[string]traffic.AccessExchange{}, answer: answer}
}

func (r *probeFakeRuntime) add(x traffic.AccessExchange) *probeFakeRuntime {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.exchanges[x.ID] = x
	return r
}

func (r *probeFakeRuntime) AccessExchange(_ context.Context, _ int64, id string) (traffic.AccessExchange, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	x, ok := r.exchanges[strings.TrimSpace(id)]
	if !ok {
		return traffic.AccessExchange{}, errors.New("no such exchange")
	}
	return x, nil
}

func (r *probeFakeRuntime) Replay(_ context.Context, taskID int64, plan traffic.ReplayPlan, _ time.Duration) (traffic.ReplayAnswer, error) {
	r.mu.Lock()
	r.next++
	n := r.next
	call := probeFakeCall{TaskID: taskID, Plan: plan}
	r.calls = append(r.calls, call)
	fn := r.answer
	r.mu.Unlock()
	var ans traffic.ReplayAnswer
	var err error
	if fn != nil {
		ans, err = fn(call)
	}
	if err != nil {
		return ans, err
	}
	if ans.ExchangeID == "" {
		ans.ExchangeID = fmt.Sprintf("fake-%d", n)
	}
	return ans, nil
}

func (r *probeFakeRuntime) callCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *probeFakeRuntime) snapshotCalls() []probeFakeCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]probeFakeCall, len(r.calls))
	copy(out, r.calls)
	return out
}

func probeTestAnswer(status int, body string, headers ...traffic.AccessHeader) traffic.AccessAnswer {
	return traffic.NewAccessAnswer(status, headers, []byte(body), true)
}

func probeTestReplay(status int, body string, ms int64, headers ...traffic.AccessHeader) traffic.ReplayAnswer {
	return traffic.ReplayAnswer{AccessAnswer: probeTestAnswer(status, body, headers...), DurationMS: ms}
}

func probePlanParam(plan traffic.ReplayPlan, name string) string {
	u, err := url.Parse(plan.URL)
	if err != nil {
		return ""
	}
	return u.Query().Get(name)
}

func probePlanHeader(plan traffic.ReplayPlan, name string) string {
	for _, h := range plan.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func probeTestContext() context.Context {
	return WithRunInfo(context.Background(), RunInfo{TaskID: 7, IntentID: 99})
}

func probeTestExchange(id, rawURL string) traffic.AccessExchange {
	return traffic.AccessExchange{
		ID: id, Method: "GET", URL: rawURL,
		Headers: []traffic.AccessHeader{{Name: "Cookie", Value: "sid=alice-session-9f8e"}},
		Answer:  probeTestAnswer(200, "ok item 1"),
	}
}

// --- verify_sqli ---

func TestProbeVerifySQLiConfirmedErrorBased(t *testing.T) {
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		switch probePlanParam(c.Plan, "v") {
		case "1":
			return probeTestReplay(200, "ok item 1", 40), nil
		case "1'":
			return probeTestReplay(500, "SQLSTATE[42000]: Syntax error or access violation", 45), nil
		case "1''":
			return probeTestReplay(200, "ok item 1", 42), nil
		}
		return probeTestReplay(200, "unexpected", 40), nil
	})
	rt.add(probeTestExchange("ex-1", "https://app.test/item?v=1"))
	out, err := runVerifySQLi(probeTestContext(), rt, 7, probeRequest{ExchangeID: "ex-1", Param: "v"})
	if err != nil {
		t.Fatal(err)
	}
	v := out.(probeVerdict)
	if v.Verdict != "confirmed" || v.Technique != "error_based" || v.Param != "v" || v.In != "query" {
		t.Fatalf("verdict = %+v", v)
	}
	if v.RequestsSent != 5 || len(v.Steps) != 5 || rt.callCount() != 5 {
		t.Fatalf("requests=%d steps=%d calls=%d", v.RequestsSent, len(v.Steps), rt.callCount())
	}
	for _, step := range v.Steps {
		if step.ExchangeID == "" {
			t.Errorf("step %s has no exchange id", step.Step)
		}
	}
	if v.Steps[0].Step != "baseline" || v.Steps[1].Step != "single_quote_unbalanced" || v.Steps[2].Step != "single_quote_balanced" {
		t.Errorf("steps = %+v", v.Steps)
	}
	// The recorded session is reused and never shown in the verdict.
	for _, c := range rt.snapshotCalls() {
		if probePlanHeader(c.Plan, "Cookie") != "sid=alice-session-9f8e" {
			t.Errorf("cookie not reused: %+v", c.Plan.Headers)
		}
	}
	raw, _ := json.Marshal(v)
	if strings.Contains(string(raw), "alice-session-9f8e") {
		t.Errorf("verdict leaked the session: %s", raw)
	}
}

func TestProbeVerifySQLiLikelyEvaluatedExpression(t *testing.T) {
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		switch probePlanParam(c.Plan, "v") {
		case "1":
			return probeTestReplay(200, "ok item", 30), nil
		case "1'":
			return probeTestReplay(200, "ok item", 30), nil // unchanged page: no quote break
		case "1-":
			return probeTestReplay(200, "invalid number", 30), nil
		case "1-0":
			return probeTestReplay(200, "ok item", 30), nil
		}
		return probeTestReplay(200, "other", 30), nil
	})
	rt.add(probeTestExchange("ex-1", "https://app.test/item?v=1"))
	out, err := runVerifySQLi(probeTestContext(), rt, 7, probeRequest{ExchangeID: "ex-1", Param: "v"})
	if err != nil {
		t.Fatal(err)
	}
	v := out.(probeVerdict)
	if v.Verdict != "likely" || v.Technique != "evaluated_expression" {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestProbeVerifySQLiFilteredAndNotDetected(t *testing.T) {
	filtered := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		v := probePlanParam(c.Plan, "v")
		if strings.ContainsAny(v, `'"-`) {
			return probeTestReplay(403, "Forbidden", 20), nil
		}
		return probeTestReplay(200, "ok item", 20), nil
	})
	filtered.add(probeTestExchange("ex-1", "https://app.test/item?v=1"))
	out, err := runVerifySQLi(probeTestContext(), filtered, 7, probeRequest{ExchangeID: "ex-1", Param: "v"})
	if err != nil {
		t.Fatal(err)
	}
	if v := out.(probeVerdict); v.Verdict != "filtered" {
		t.Fatalf("filtered verdict = %+v", v)
	}

	clean := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		return probeTestReplay(200, "ok item", 20), nil
	})
	clean.add(probeTestExchange("ex-1", "https://app.test/item?v=1"))
	out, err = runVerifySQLi(probeTestContext(), clean, 7, probeRequest{ExchangeID: "ex-1", Param: "v"})
	if err != nil {
		t.Fatal(err)
	}
	if v := out.(probeVerdict); v.Verdict != "not_detected" || v.Technique != "" {
		t.Fatalf("clean verdict = %+v", v)
	}
}

func TestProbeVerifySQLiRedactsSensitiveParam(t *testing.T) {
	const secret = "SECRET-TOKEN-1234"
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		v := probePlanParam(c.Plan, "token")
		if strings.HasSuffix(v, "'") && !strings.HasSuffix(v, "''") {
			return probeTestReplay(500, "SQLSTATE[42000]: syntax error", 20), nil
		}
		return probeTestReplay(200, "ok", 20), nil
	})
	rt.add(traffic.AccessExchange{
		ID: "ex-tok", Method: "GET", URL: "https://app.test/login?token=" + secret,
		Answer: probeTestAnswer(200, "ok"),
	})
	out, err := runVerifySQLi(probeTestContext(), rt, 7, probeRequest{ExchangeID: "ex-tok", Param: "token"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), secret) {
		t.Fatalf("verdict leaked the recorded credential: %s", raw)
	}
	if !strings.Contains(string(raw), "redacted") {
		t.Errorf("sensitive value was not marked redacted: %s", raw)
	}
	// The actual request still carried the real value (probe works).
	if got := probePlanParam(rt.snapshotCalls()[1].Plan, "token"); !strings.HasPrefix(got, secret) {
		t.Errorf("probe did not send the original prefix: %q", got)
	}
}

func TestProbeToolsRefuseBeforeSending(t *testing.T) {
	ctx := probeTestContext()
	empty := newProbeFakeRuntime(nil)
	empty.add(probeTestExchange("ex-1", "https://app.test/text?v=1"))

	cases := []struct {
		name string
		run  func() (any, error)
		want string
	}{
		{"verify_sqli: neither input", func() (any, error) {
			return runVerifySQLi(ctx, empty, 7, probeRequest{Param: "v"})
		}, "either exchange_id or request"},
		{"verify_sqli: both inputs", func() (any, error) {
			return runVerifySQLi(ctx, empty, 7, probeRequest{ExchangeID: "ex-1", Param: "v", Request: &probeRequestSpec{URL: "https://app.test/text?v=1"}})
		}, "either exchange_id or request"},
		{"verify_sqli: missing exchange", func() (any, error) {
			return runVerifySQLi(ctx, empty, 7, probeRequest{ExchangeID: "nope", Param: "v"})
		}, "complete exchange of this task"},
		{"verify_sqli: relative URL", func() (any, error) {
			in := probeRequest{Param: "v"}
			in.Request = &probeRequestSpec{URL: "/relative"}
			return runVerifySQLi(ctx, empty, 7, in)
		}, "absolute"},
		{"verify_sqli: mutation without consent", func() (any, error) {
			in := probeRequest{Param: "v"}
			in.Request = &probeRequestSpec{Method: "POST", URL: "https://app.test/text?v=1", Body: "v=1"}
			return runVerifySQLi(ctx, empty, 7, in)
		}, "allow_mutations"},
		{"verify_sqli: missing param", func() (any, error) {
			return runVerifySQLi(ctx, empty, 7, probeRequest{ExchangeID: "ex-1", Param: "w"})
		}, "no parameter"},
		{"verify_timing: missing placeholder", func() (any, error) {
			return runVerifyTiming(ctx, empty, 7, verifyTimingInput{probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}, Payload: "SLEEP(5)"})
		}, "{delay}"},
		{"verify_timing: delay too large", func() (any, error) {
			return runVerifyTiming(ctx, empty, 7, verifyTimingInput{probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}, Payload: "SLEEP({delay})", DelayS: 6})
		}, "1 to 5"},
		{"batch_probe: empty", func() (any, error) {
			return runBatchProbe(ctx, empty, 7, batchProbeInput{probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}})
		}, "1 to 25"},
		{"batch_probe: too many", func() (any, error) {
			in := batchProbeInput{probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}}
			for i := range batchProbeMaxProbes + 1 {
				in.Probes = append(in.Probes, batchProbeSpec{Value: fmt.Sprintf("x%d", i)})
			}
			return runBatchProbe(ctx, empty, 7, in)
		}, "1 to 25"},
		{"batch_probe: fixed header", func() (any, error) {
			in := batchProbeInput{probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}}
			in.Probes = append(in.Probes, batchProbeSpec{Value: "x", Param: "Host", In: "header"})
			return runBatchProbe(ctx, empty, 7, in)
		}, "probe 0"},
		{"nil runtime", func() (any, error) {
			return runVerifySQLi(ctx, nil, 7, probeRequest{ExchangeID: "ex-1", Param: "v"})
		}, "runtime"},
	}
	for _, c := range cases {
		_, err := c.run()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", c.name, err, c.want)
		}
	}
	if empty.callCount() != 0 {
		t.Fatalf("refused probes still sent %d requests", empty.callCount())
	}

	// A POST needs allow_mutations, a logout route is never sent, and a Host
	// override is refused, all before any request goes out.
	post := newProbeFakeRuntime(func(probeFakeCall) (traffic.ReplayAnswer, error) {
		return probeTestReplay(200, "ok", 10), nil
	})
	post.add(probeTestExchange("ex-1", "https://app.test/text?v=1"))
	in := probeRequest{Param: "v", AllowMutations: true}
	in.Request = &probeRequestSpec{Method: "POST", URL: "https://app.test/text?v=1", Body: "v=1"}
	if _, err := runVerifySQLi(ctx, post, 7, in); err != nil {
		t.Errorf("allowed POST refused: %v", err)
	}
	logout := probeRequest{Param: "v"}
	logout.Request = &probeRequestSpec{URL: "https://app.test/logout?v=1"}
	if _, err := runVerifySQLi(ctx, post, 7, logout); err == nil || !strings.Contains(err.Error(), "logout_route") {
		t.Errorf("logout route: %v", err)
	}
	otherHost := probeRequest{Param: "v"}
	otherHost.Request = &probeRequestSpec{URL: "https://app.test/text?v=1", Headers: []traffic.AccessHeader{{Name: "Host", Value: "other.test"}}}
	if _, err := runVerifySQLi(ctx, post, 7, otherHost); err == nil || !strings.Contains(err.Error(), "other_host_header") {
		t.Errorf("other host: %v", err)
	}
	// Tool wrappers refuse without a task and without a runtime.
	tool := verifySQLiToolFor(post)
	if res, err := tool.Call(context.Background(), json.RawMessage(`{"exchange_id":"ex-1","param":"v"}`), nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "needs a task") {
		t.Errorf("tool without task: %+v %v", res.Flatten(), err)
	}
	if res, err := verifySQLiToolFor(nil).Call(ctx, json.RawMessage(`{"exchange_id":"ex-1","param":"v"}`), nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "runtime is not configured") {
		t.Errorf("tool without runtime: %+v %v", res.Flatten(), err)
	}
}

// --- verify_timing (pure algorithm) ---

func TestProbeVerifyTimingAlgorithm(t *testing.T) {
	const delay = 2000
	// Steady target with a real delay: every delayed answer is late and twice the
	// delay takes twice as long.
	n := 0
	res := verifyTiming(delay, func(_ string, d int64) (int64, string) { n++; return 100 + d, "" })
	if res.verdict != "confirmed" || n < 12 || n > timingMaxRequests || res.detectable >= delay*8/10 {
		t.Fatalf("steady: %+v after %d requests", res, n)
	}
	// The delay does not run.
	n = 0
	res = verifyTiming(delay, func(_ string, d int64) (int64, string) { n++; return 100, "" })
	if res.verdict != "not_delayed" || n != 5 {
		t.Fatalf("fast: %+v after %d requests", res, n)
	}
	// Always slow, no growth with the delay.
	n = 0
	res = verifyTiming(delay, func(_ string, d int64) (int64, string) { n++; return 5000, "" })
	if res.verdict != "not_delayed" || n != 6 {
		t.Fatalf("always slow: %+v after %d requests", res, n)
	}
	// A slow first answer is retried as a control and does not become noise.
	n = 0
	res = verifyTiming(delay, func(_ string, d int64) (int64, string) {
		n++
		if n == 1 {
			return 9000, ""
		}
		return 100 + d, ""
	})
	if res.verdict != "confirmed" {
		t.Fatalf("one slow warm-up: %+v", res)
	}
	// A lost answer is inconclusive at exactly that request.
	for fail := 1; fail <= 12; fail++ {
		n = 0
		res = verifyTiming(delay, func(_ string, d int64) (int64, string) {
			n++
			if n == fail {
				return 30_000, "transport_error"
			}
			return 40 + d, ""
		})
		if res.verdict != "inconclusive" || !strings.Contains(res.reason, "transport_error") || n != fail {
			t.Errorf("lost answer %d: %+v after %d", fail, res, n)
		}
	}
}

func TestProbeTimingUnevenControls(t *testing.T) {
	for _, c := range []struct {
		name    string
		answers []int64
		verdict string
	}{
		{"late, but so are controls", []int64{4000, 4000, 4500, 1000, 3500, 2400}, "noisy"},
		{"one too soon, one not late", []int64{4000, 4000, 2000, 1000, 6000, 2400, 3500, 2400}, "noisy"},
		{"two too soon", []int64{4000, 4000, 9000, 1000, 2000, 2400, 2000}, "not_delayed"},
		{"even controls", []int64{100, 100, 2450, 100, 2450, 100}, "not_delayed"},
	} {
		n := 0
		res := verifyTiming(3000, func(string, int64) (int64, string) { n++; return c.answers[n-1], "" })
		if res.verdict != c.verdict || n != len(c.answers) {
			t.Errorf("%s: %+v after %d answers", c.name, res, n)
		}
	}
}

func TestProbeTimingGainAndDetectable(t *testing.T) {
	controls := []int64{100, 200, 3000, 400, 500}
	for i, want := range []int64{850, 700, 550, 550} {
		if got := timingGain(controls, []int64{1000, 1000, 1000, 1000}, i); got != want {
			t.Errorf("gain %d: +%d ms, want +%d", i, got, want)
		}
	}
	for _, c := range []struct {
		controls []int64
		want     int64
	}{
		{nil, 0}, {[]int64{40, 900}, 0},
		{[]int64{40, 40, 40, 40}, timingMinDetectable},
		{[]int64{100, 500, 900, 1300}, timingMinDetectable},
		{[]int64{1300, 900, 500, 100}, timingMinDetectable},
		{[]int64{100, 400, 100}, 600}, {[]int64{400, 100, 400}, 600},
	} {
		if got := timingDetectable(c.controls); got != c.want {
			t.Errorf("%v: %d, want %d", c.controls, got, c.want)
		}
	}
}

func TestProbeVerifyTimingEndToEnd(t *testing.T) {
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		v := probePlanParam(c.Plan, "v")
		ms := int64(50)
		switch {
		case strings.Contains(v, "SLEEP(2)"):
			ms += 2000
		case strings.Contains(v, "SLEEP(1)"):
			ms += 1000
		}
		return probeTestReplay(200, "ok", ms), nil
	})
	rt.add(probeTestExchange("ex-1", "https://app.test/sleep?v=1"))
	out, err := runVerifyTiming(probeTestContext(), rt, 7, verifyTimingInput{
		probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}, Payload: "1 SLEEP({delay})", DelayS: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	v := out.(probeVerdict)
	if v.Verdict != "confirmed" || v.DetectableDelayMS < timingMinDetectable || v.DetectableDelayMS >= 800 || v.RequestsSent < 12 {
		t.Fatalf("timing verdict = %+v", v)
	}
	if len(v.Steps) < 3 || v.Steps[2].Value != "1 SLEEP(1)" || v.Steps[2].MS < 1000 {
		t.Errorf("delay step = %+v", v.Steps[:min(3, len(v.Steps))])
	}

	// A payload with {delay_ms} that never delays is not_delayed.
	noWait := newProbeFakeRuntime(func(probeFakeCall) (traffic.ReplayAnswer, error) {
		return probeTestReplay(200, "ok", 50), nil
	})
	noWait.add(probeTestExchange("ex-1", "https://app.test/sleep?v=1"))
	out, err = runVerifyTiming(probeTestContext(), noWait, 7, verifyTimingInput{
		probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}, Payload: "1 WAIT({delay_ms})", DelayS: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	v = out.(probeVerdict)
	if v.Verdict != "not_delayed" || v.RequestsSent != 5 || len(v.Steps) != 5 || v.Steps[2].Value != "1 WAIT(1000)" {
		t.Fatalf("not_delayed verdict = %+v", v)
	}
}

// --- batch_probe ---

func TestProbeBatchProbeDistinctAnswers(t *testing.T) {
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		v := probePlanParam(c.Plan, "v")
		switch v {
		case "bob":
			return probeTestReplay(200, "Results for bob", 100), nil
		case "eve":
			return probeTestReplay(200, "Results for eve", 100), nil
		case "{{7*7}}", "{{8*8}}":
			return probeTestReplay(200, "Results for 49", 100), nil
		case "<b>x</b>":
			return probeTestReplay(200, "Results for <b>x</b>", 100), nil
		case "Gifts'":
			return probeTestReplay(500, "SQLSTATE[42000]: syntax error", 100), nil
		case "slow":
			return probeTestReplay(200, "Results for bob", 5000), nil
		}
		return probeTestReplay(200, "Results for "+v, 100), nil
	})
	rt.add(probeTestExchange("ex-1", "https://app.test/search?v=bob"))
	in := batchProbeInput{probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}}
	for _, v := range []string{"eve", "{{7*7}}", "{{8*8}}", "<b>x</b>", "Gifts'", "slow"} {
		in.Probes = append(in.Probes, batchProbeSpec{Value: v})
	}
	out, err := runBatchProbe(probeTestContext(), rt, 7, in)
	if err != nil {
		t.Fatal(err)
	}
	b := out.(*batchProbeOutput)
	if len(b.Same) != 1 || b.Same[0] != 0 {
		t.Errorf("same = %v, want [0]", b.Same)
	}
	if b.RequestsSent != 8 || len(b.Baseline) != 2 || rt.callCount() != 8 {
		t.Errorf("sent=%d baseline=%d calls=%d", b.RequestsSent, len(b.Baseline), rt.callCount())
	}
	if len(b.Different) != 4 {
		t.Fatalf("different rows = %d: %+v", len(b.Different), b.Different)
	}
	first := b.Different[0]
	if first.Probe != 1 || first.NewText != "49" || len(first.Also) != 1 || first.Also[0] != 2 || first.ExchangeID == "" {
		t.Errorf("first different row = %+v", first)
	}
	refl := b.Different[1]
	if refl.Probe != 3 || refl.Reflected != "raw" {
		t.Errorf("reflection row = %+v", refl)
	}
	sql := b.Different[2]
	if sql.Probe != 4 || sql.SQLError != "sql_error" || sql.Status != 500 {
		t.Errorf("sql row = %+v", sql)
	}
	slow := b.Different[3]
	if slow.Probe != 5 || !slow.Slow {
		t.Errorf("slow row = %+v", slow)
	}
	// The session is reused and never echoed.
	raw, _ := json.Marshal(b)
	if strings.Contains(string(raw), "alice-session-9f8e") {
		t.Errorf("batch output leaked the session: %s", raw)
	}
	for _, c := range rt.snapshotCalls() {
		if probePlanHeader(c.Plan, "Cookie") != "sid=alice-session-9f8e" {
			t.Errorf("cookie not reused in %+v", c.Plan.Headers)
		}
	}
}

func TestProbeBatchProbeStopsOnRateLimitAndUnstableBaseline(t *testing.T) {
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		if probePlanParam(c.Plan, "v") == "rate" {
			return probeTestReplay(429, "Too Many Requests", 100, traffic.AccessHeader{Name: "Retry-After", Value: "30"}), nil
		}
		return probeTestReplay(200, "Results for bob", 100), nil
	})
	rt.add(probeTestExchange("ex-1", "https://app.test/search?v=bob"))
	in := batchProbeInput{probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}}
	for _, v := range []string{"rate", "next", "another"} {
		in.Probes = append(in.Probes, batchProbeSpec{Value: v})
	}
	out, err := runBatchProbe(probeTestContext(), rt, 7, in)
	if err != nil {
		t.Fatal(err)
	}
	b := out.(*batchProbeOutput)
	if b.Stopped != "rate_limit_or_bot_check" || len(b.NotSent) != 2 || b.NotSent[0] != 1 || b.NotSent[1] != 2 || b.RequestsSent != 3 {
		t.Fatalf("rate limited batch = %+v", b)
	}

	unstable := newProbeFakeRuntime(nil)
	unstable.answer = func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		return probeTestReplay(200, fmt.Sprintf("alpha beta gamma %d", len(unstable.snapshotCalls())), 100), nil
	}
	unstable.add(probeTestExchange("ex-1", "https://app.test/search?v=bob"))
	in2 := batchProbeInput{probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}}
	in2.Probes = append(in2.Probes, batchProbeSpec{Value: "x"})
	out, err = runBatchProbe(probeTestContext(), unstable, 7, in2)
	if err != nil {
		t.Fatal(err)
	}
	if b := out.(*batchProbeOutput); !b.Unstable {
		t.Fatalf("a changing baseline was called stable: %+v", b)
	}

	incomplete := newProbeFakeRuntime(func(probeFakeCall) (traffic.ReplayAnswer, error) {
		return traffic.ReplayAnswer{AccessAnswer: traffic.AccessAnswer{Status: 200, Body: []byte("ok"), Whole: false}, DurationMS: 10}, nil
	})
	incomplete.add(probeTestExchange("ex-1", "https://app.test/search?v=bob"))
	if _, err := runBatchProbe(probeTestContext(), incomplete, 7, batchProbeInput{probeRequest: probeRequest{ExchangeID: "ex-1", Param: "v"}, Probes: []batchProbeSpec{{Value: "x"}}}); err == nil || !strings.Contains(err.Error(), "no complete answer") {
		t.Errorf("incomplete baseline: %v", err)
	}
}

func TestProbeToolEnvelopeAndSchema(t *testing.T) {
	rt := newProbeFakeRuntime(func(probeFakeCall) (traffic.ReplayAnswer, error) {
		return probeTestReplay(200, "ok", 10), nil
	})
	rt.add(probeTestExchange("ex-1", "https://app.test/item?v=1"))
	tools := ProbeTools(rt)
	if len(tools) != 5 {
		t.Fatalf("ProbeTools() = %d tools", len(tools))
	}
	wantNames := []string{"verify_sqli", "verify_timing", "batch_probe", "probe_body_contract", "AuthMatrix"}
	for i, tool := range tools {
		if tool.Name() != wantNames[i] {
			t.Errorf("tool %d = %q, want %q", i, tool.Name(), wantNames[i])
		}
	}
	tool := verifySQLiToolFor(rt)
	input := json.RawMessage(`{"exchange_id":"ex-1","param":"v"}`)
	res, err := tool.Call(probeTestContext(), input, nil)
	if err != nil || res.IsError {
		t.Fatalf("verify_sqli call: %v %s", err, res.Flatten())
	}
	text := res.Flatten()
	if !strings.Contains(text, "[[OBSIDRA_DATA nonce=") || !strings.Contains(text, "verify_sqli") {
		t.Errorf("result is not wrapped in the data envelope: %s", text)
	}
	// The schema of the probe tools has no null values.
	for _, tool := range tools {
		if tool.Name() == "AuthMatrix" {
			continue
		}
		raw, err := json.Marshal(tool.InputSchema())
		if err != nil || strings.Contains(string(raw), "null") {
			t.Errorf("%s schema: %v %s", tool.Name(), err, raw)
		}
	}
}

func TestProbeToolsDefaultRuntimeHook(t *testing.T) {
	rt := newProbeFakeRuntime(func(probeFakeCall) (traffic.ReplayAnswer, error) {
		return probeTestReplay(200, "ok", 10), nil
	})
	rt.add(probeTestExchange("ex-1", "https://app.test/item?v=1"))
	prev := defaultProbeRuntime
	SetDefaultProbeRuntime(rt)
	defer SetDefaultProbeRuntime(prev)

	tools := NewToolSet(nil, "worker").ProbeTools()
	if len(tools) != 5 || tools[0].Name() != "verify_sqli" || tools[4].Name() != "AuthMatrix" {
		t.Fatalf("ToolSet.ProbeTools() = %d tools", len(tools))
	}
	res, err := tools[0].Call(probeTestContext(), json.RawMessage(`{"exchange_id":"ex-1","param":"v"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"verdict":"not_detected"`) {
		t.Fatalf("default-runtime verify_sqli: %v %s", err, res.Flatten())
	}
	SetDefaultProbeRuntime(nil)
	if res, err := NewToolSet(nil, "worker").ProbeTools()[0].Call(probeTestContext(), json.RawMessage(`{"exchange_id":"ex-1","param":"v"}`), nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "runtime is not configured") {
		t.Fatalf("nil default runtime: %v %s", err, res.Flatten())
	}
	if ProbeTools(NewTrafficProbeRuntime(nil))[0] == nil {
		t.Fatal("NewTrafficProbeRuntime(nil) must still build tools")
	}
}
