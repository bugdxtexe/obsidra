package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"obsidra/traffic"
)

func contractPlanBody(plan traffic.ReplayPlan) map[string]any {
	var body map[string]any
	_ = json.Unmarshal(plan.Body, &body)
	return body
}

func contractExchange() traffic.AccessExchange {
	return traffic.AccessExchange{
		ID: "ex-json", Method: "POST", URL: "https://app.test/api/users",
		Headers: []traffic.AccessHeader{
			{Name: "Content-Type", Value: "application/json"},
			{Name: "Cookie", Value: "sid=alice-session-9f8e"},
		},
		Body:   []byte(`{"name":"alice","age":30,"tags":["x"],"meta":{"k":1}}`),
		Answer: probeTestAnswer(200, `{"ok":true}`),
	}
}

func TestProbeBodyContractLabels(t *testing.T) {
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		body := contractPlanBody(c.Plan)
		for k := range body {
			switch k {
			case "name", "age", "tags", "meta":
			default:
				if k == "role" {
					return probeTestReplay(400, `{"error":"role must be one of admin,user"}`, 10), nil
				}
				// Random controls and unknown candidates are refused as unknown fields.
				return probeTestReplay(400, `{"error":"unknown field"}`, 10), nil
			}
		}
		if _, ok := body["name"]; !ok {
			return probeTestReplay(400, `{"error":"name is required"}`, 10), nil
		}
		if v, ok := body["name"]; ok {
			if _, isString := v.(string); !isString {
				return probeTestReplay(422, `{"error":"name must be a string"}`, 10), nil
			}
		}
		if v, ok := body["age"]; ok {
			if _, isNumber := v.(float64); !isNumber {
				return probeTestReplay(422, `{"error":"age must be a number"}`, 10), nil
			}
		}
		return probeTestReplay(200, `{"ok":true}`, 10), nil
	})
	rt.add(contractExchange())
	in := probeBodyContractInput{
		probeRequest: probeRequest{ExchangeID: "ex-json", AllowMutations: true},
		Fields:       []string{"name", "age"},
		Candidates:   []string{"role", "nickname"},
	}
	out, err := runProbeBodyContract(probeTestContext(), rt, 7, in)
	if err != nil {
		t.Fatal(err)
	}
	c := out.(*contractOutput)
	if c.RequestsSent != 16 || rt.callCount() != 16 {
		t.Errorf("requests_sent=%d calls=%d, want 16", c.RequestsSent, rt.callCount())
	}
	if len(c.Fields) != 2 || len(c.Candidates) != 2 {
		t.Fatalf("fields=%d candidates=%d: %+v", len(c.Fields), len(c.Candidates), c)
	}
	labels := map[string]string{}
	for _, row := range c.Fields {
		labels[row.Field] = strings.Join(row.Labels, ",")
	}
	if got := labels["name"]; got != "REQUIRED,TYPE_VALIDATED" {
		t.Errorf("name labels = %s", got)
	}
	if got := labels["age"]; got != "NOT_REQUIRED,TYPE_VALIDATED" {
		t.Errorf("age labels = %s", got)
	}
	if got := strings.Join(c.Candidates[0].Labels, ","); got != "RECOGNIZED" {
		t.Errorf("role labels = %s: %+v", got, c.Candidates[0])
	}
	if got := strings.Join(c.Candidates[1].Labels, ","); got != "REJECTED" {
		t.Errorf("nickname labels = %s: %+v", got, c.Candidates[1])
	}
	if len(c.Candidates[0].Answers) != 2 {
		t.Errorf("recognized candidate was not repeated: %+v", c.Candidates[0].Answers)
	}
	if c.BaseChanged {
		t.Errorf("baseline was reported changed: %+v", c.Baseline)
	}
	if len(c.Baseline) != 3 || len(c.Controls) != 4 || len(c.NotChecked) != 0 {
		t.Errorf("baseline=%d controls=%d not_checked=%v", len(c.Baseline), len(c.Controls), c.NotChecked)
	}
	for _, row := range c.Fields {
		for _, a := range row.Answers {
			if a.Error == "" && a.ExchangeID == "" {
				t.Errorf("%s/%s has no exchange id", row.Field, a.Sent)
			}
		}
	}
	// Every request reused the recorded session and none of the output leaks it.
	for _, call := range rt.snapshotCalls() {
		if probePlanHeader(call.Plan, "Cookie") != "sid=alice-session-9f8e" {
			t.Errorf("cookie not reused: %+v", call.Plan.Headers)
		}
	}
	raw, _ := json.Marshal(c)
	if strings.Contains(string(raw), "alice-session-9f8e") {
		t.Errorf("contract output leaked the session: %s", raw)
	}
}

func TestProbeBodyContractIgnoredCandidate(t *testing.T) {
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		return probeTestReplay(200, `{"ok":true}`, 10), nil
	})
	rt.add(contractExchange())
	in := probeBodyContractInput{
		probeRequest: probeRequest{ExchangeID: "ex-json", AllowMutations: true},
		Fields:       []string{"age"},
		Candidates:   []string{"bio"},
	}
	out, err := runProbeBodyContract(probeTestContext(), rt, 7, in)
	if err != nil {
		t.Fatal(err)
	}
	c := out.(*contractOutput)
	if len(c.Candidates) != 1 || strings.Join(c.Candidates[0].Labels, ",") != "IGNORED" {
		t.Fatalf("candidate labels = %+v", c.Candidates)
	}
	if len(c.Candidates[0].Answers) != 2 {
		t.Errorf("an ignored candidate should be tried as string and object: %+v", c.Candidates[0].Answers)
	}
	if len(c.Fields) != 1 || strings.Join(c.Fields[0].Labels, ",") != "NOT_REQUIRED" {
		t.Errorf("age labels = %+v", c.Fields)
	}
}

func TestProbeBodyContractRedactsBodySecrets(t *testing.T) {
	const secret = "hunter2-secret"
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		body := contractPlanBody(c.Plan)
		v, ok := body["password"]
		if !ok {
			return probeTestReplay(400, `{"error":"password `+secret+` is invalid"}`, 10), nil
		}
		if _, isString := v.(string); !isString {
			return probeTestReplay(422, `{"error":"password `+secret+` must be a string"}`, 10), nil
		}
		return probeTestReplay(200, `{"ok":true}`, 10), nil
	})
	rt.add(traffic.AccessExchange{
		ID: "ex-secret", Method: "POST", URL: "https://app.test/api/users",
		Headers: []traffic.AccessHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"name":"alice","password":"` + secret + `"}`),
		Answer:  probeTestAnswer(200, `{"ok":true}`),
	})
	out, err := runProbeBodyContract(probeTestContext(), rt, 7, probeBodyContractInput{
		probeRequest: probeRequest{ExchangeID: "ex-secret", AllowMutations: true},
		Fields:       []string{"password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), secret) {
		t.Fatalf("contract output leaked a body secret: %s", raw)
	}
	if !strings.Contains(string(raw), "redacted") {
		t.Errorf("expected the said text to show a redaction: %s", raw)
	}
}

func TestProbeBodyContractRefusals(t *testing.T) {
	ctx := probeTestContext()
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		if strings.HasSuffix(c.Plan.URL, "/api/fail") {
			return probeTestReplay(500, `{"error":"down"}`, 10), nil
		}
		return probeTestReplay(200, `{"ok":true}`, 10), nil
	})
	rt.add(contractExchange())
	rt.add(traffic.AccessExchange{
		ID: "ex-delete", Method: "DELETE", URL: "https://app.test/api/users/1",
		Headers: []traffic.AccessHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"name":"alice"}`), Answer: probeTestAnswer(200, `{"ok":true}`),
	})
	rt.add(traffic.AccessExchange{
		ID: "ex-fail", Method: "POST", URL: "https://app.test/api/fail",
		Headers: []traffic.AccessHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"name":"alice"}`), Answer: probeTestAnswer(500, `{"error":"down"}`),
	})
	rt.add(traffic.AccessExchange{
		ID: "ex-empty", Method: "POST", URL: "https://app.test/api/users",
		Headers: []traffic.AccessHeader{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{}`), Answer: probeTestAnswer(200, `{"ok":true}`),
	})
	for _, c := range []struct {
		name string
		in   probeBodyContractInput
		want string
	}{
		{"delete", probeBodyContractInput{probeRequest: probeRequest{ExchangeID: "ex-delete", AllowMutations: true}}, "DELETE"},
		{"candidate is a field", probeBodyContractInput{probeRequest: probeRequest{ExchangeID: "ex-json", AllowMutations: true}, Fields: []string{"name"}, Candidates: []string{"name"}}, "already"},
		{"duplicate candidate", probeBodyContractInput{probeRequest: probeRequest{ExchangeID: "ex-json", AllowMutations: true}, Fields: []string{"name"}, Candidates: []string{"role", "role"}}, "given twice"},
		{"unknown field filter", probeBodyContractInput{probeRequest: probeRequest{ExchangeID: "ex-json", AllowMutations: true}, Fields: []string{"nope"}}, "has no field"},
		{"empty candidate", probeBodyContractInput{probeRequest: probeRequest{ExchangeID: "ex-json", AllowMutations: true}, Fields: []string{"name"}, Candidates: []string{"  "}}, "1 to 100 bytes"},
		{"nothing to check", probeBodyContractInput{probeRequest: probeRequest{ExchangeID: "ex-empty", AllowMutations: true}}, "no field"},
		{"baseline fails", probeBodyContractInput{probeRequest: probeRequest{ExchangeID: "ex-fail", AllowMutations: true}, Fields: []string{"name"}}, "already fails with status 500"},
	} {
		if _, err := runProbeBodyContract(ctx, rt, 7, c.in); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", c.name, err, c.want)
		}
	}
	// Only the failing-baseline case sent its unchanged request (once); every
	// other refusal happened before the first request went out.
	if rt.callCount() != 1 {
		t.Fatalf("refused body-contract calls sent %d requests, want 1", rt.callCount())
	}

	// The tool wrapper needs a task and a runtime and wraps output in the envelope.
	tool := probeBodyContractToolFor(rt)
	if res, err := tool.Call(probeTestContext(), json.RawMessage(`{"exchange_id":"ex-json","fields":["name"],"allow_mutations":true}`), nil); err != nil || res.IsError || !strings.Contains(res.Flatten(), "[[OBSIDRA_DATA nonce=") {
		t.Errorf("tool call: %v %s", err, res.Flatten())
	}
	raw, _ := json.Marshal(tool.InputSchema())
	if strings.Contains(string(raw), `"param"`) || strings.Contains(string(raw), `"in"`) || strings.Contains(string(raw), "null") {
		t.Errorf("body contract schema leaks probe-only fields: %s", raw)
	}
}
