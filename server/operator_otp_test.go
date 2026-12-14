package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	pgdb "obsidra/db"
	"obsidra/intercept"
)

func TestMobileSMSParseContentQuery(t *testing.T) {
	out := "Row: 0 address=+85212345678, body=Your code is 482 913, do not share, date=1700000000000, type=1\n" +
		"Row: 1 address=Google, body=G-482913 is your verification code, date=1700000001000, type=1\n"
	msgs := parseContentQuerySMS(out, 20)
	if len(msgs) != 2 {
		t.Fatalf("want 2 messages, got %d (%+v)", len(msgs), msgs)
	}
	if msgs[0].Address != "+85212345678" || msgs[0].Body != "Your code is 482 913, do not share" || msgs[0].Date != "1700000000000" || msgs[0].Type != "1" {
		t.Fatalf("row0 parsed wrong: %+v", msgs[0])
	}
	if msgs[1].Body != "G-482913 is your verification code" {
		t.Fatalf("row1 body parsed wrong: %+v", msgs[1])
	}
	if got := parseContentQuerySMS(out, 500); len(got) != 2 {
		t.Fatalf("limit cap broken: %d", len(got))
	}
	if got := parseContentQuerySMS("", 20); len(got) != 0 {
		t.Fatalf("empty output: %d", len(got))
	}
}

func TestOperatorOTPToolRejectsBadChannel(t *testing.T) {
	s := &Server{}
	tool := s.toolRequestOperatorOTP()
	for _, in := range []string{
		`{"channel":"pigeon","summary":"need a code"}`,
		`{"channel":"sms","summary":""}`,
	} {
		result, callErr := tool.Call(context.Background(), json.RawMessage(in), nil)
		if callErr != nil {
			t.Fatalf("tool call %s: %v", in, callErr)
		}
		if body := result.Flatten(); !strings.Contains(body, "channel") && !strings.Contains(body, "summary") {
			t.Fatalf("input %s: want channel/summary validation error, got: %s", in, body)
		}
	}
}

func operatorOTPTestServer(t *testing.T) (*Server, *Manager) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return &Server{m: m}, m
}

// waitLatestOperatorOTPPending polls for the newest operator_otp pending row
// created by a blocking tool call running in another goroutine. If the tool
// finished early (done non-nil and readable) its result is reported.
func waitLatestOperatorOTPPending(t *testing.T, pg *pgdb.DB, done ...chan string) int64 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(done) > 0 && done[0] != nil {
			select {
			case body := <-done[0]:
				t.Fatalf("tool returned before creating a pending row: %s", body)
			default:
			}
		}
		var id int64
		err := pg.QueryRow(`SELECT id FROM intercept_pending WHERE tool_name='operator_otp' AND status='pending' ORDER BY id DESC LIMIT 1`).Scan(&id)
		if err == nil && id > 0 {
			return id
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("operator_otp pending row never appeared")
	return 0
}

func deletePending(t *testing.T, pg *pgdb.DB, id int64) {
	t.Helper()
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
}

func TestOperatorOTPBlockingAllowedReturnsCode(t *testing.T) {
	s, m := operatorOTPTestServer(t)
	oldTimeout, oldPoll := operatorOTPTimeout, operatorOTPPollInterval
	operatorOTPTimeout, operatorOTPPollInterval = 30*time.Second, 20*time.Millisecond
	t.Cleanup(func() { operatorOTPTimeout, operatorOTPPollInterval = oldTimeout, oldPoll })

	tool := s.toolRequestOperatorOTP()
	done := make(chan string, 1)
	go func() {
		result, err := tool.Call(context.Background(), json.RawMessage(`{"channel":"sms","summary":"login code for the test app"}`), nil)
		if err != nil {
			done <- "ERR:" + err.Error()
			return
		}
		done <- result.Flatten()
	}()

	id := waitLatestOperatorOTPPending(t, m.pg, done)
	deletePending(t, m.pg, id)
	// The seeded audit must be present and the row must carry the channel.
	detail, err := m.pg.GetInterceptDetail(id)
	if err != nil || detail == nil || detail.Audit == nil {
		t.Fatalf("seeded detail: %+v err=%v", detail, err)
	}
	if detail.Audit.Correlation != "unavailable" || detail.Audit.InitialAction != "ask" || detail.Audit.ExecutionStatus != "not_started" {
		t.Fatalf("seeded audit: %+v", detail.Audit)
	}
	if err := m.interceptor.DecideWithReason(id, true, "482913"); err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-done:
		if !strings.Contains(body, "482913") || !strings.Contains(body, "channel=sms") {
			t.Fatalf("allowed result must return the code + channel, got: %s", body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("blocking tool never returned after allow")
	}
}

func TestOperatorOTPBlockingDenied(t *testing.T) {
	s, m := operatorOTPTestServer(t)
	oldTimeout, oldPoll := operatorOTPTimeout, operatorOTPPollInterval
	operatorOTPTimeout, operatorOTPPollInterval = 30*time.Second, 20*time.Millisecond
	t.Cleanup(func() { operatorOTPTimeout, operatorOTPPollInterval = oldTimeout, oldPoll })

	tool := s.toolRequestOperatorOTP()
	done := make(chan string, 1)
	go func() {
		result, err := tool.Call(context.Background(), json.RawMessage(`{"channel":"app","summary":"authenticator code for the test app"}`), nil)
		if err != nil {
			done <- "ERR:" + err.Error()
			return
		}
		done <- result.Flatten()
	}()

	id := waitLatestOperatorOTPPending(t, m.pg, done)
	deletePending(t, m.pg, id)
	if err := m.interceptor.DecideWithReason(id, false, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-done:
		if !strings.Contains(body, "operator declined") {
			t.Fatalf("denied result: %s", body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("blocking tool never returned after deny")
	}
}

func TestOperatorOTPBlockingTimeout(t *testing.T) {
	s, m := operatorOTPTestServer(t)
	oldTimeout, oldPoll := operatorOTPTimeout, operatorOTPPollInterval
	operatorOTPTimeout, operatorOTPPollInterval = 150*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { operatorOTPTimeout, operatorOTPPollInterval = oldTimeout, oldPoll })

	tool := s.toolRequestOperatorOTP()
	start := time.Now()
	result, err := tool.Call(context.Background(), json.RawMessage(`{"channel":"voice","summary":"voice code for the test app"}`), nil)
	if err != nil {
		t.Fatalf("tool call: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("timeout path took too long: %v", time.Since(start))
	}
	body := result.Flatten()
	if !strings.Contains(body, "did not supply a code") || !strings.Contains(body, "do not retry the login unprompted") {
		t.Fatalf("timeout result: %s", body)
	}
	// The pending row stays behind for a late decision; clean it up.
	var id int64
	if err := m.pg.QueryRow(`SELECT id FROM intercept_pending WHERE tool_name='operator_otp' AND status='pending' ORDER BY id DESC LIMIT 1`).Scan(&id); err == nil {
		deletePending(t, m.pg, id)
	}
}

// The HTTP decide endpoint accepts an optional note and stores it as the
// audit decision_reason (for operator_otp rows the note is the OTP code).
func TestInterceptDecideStoresNote(t *testing.T) {
	s, m := operatorOTPTestServer(t)
	if m.interceptor == nil {
		t.Skip("manager has no interceptor")
	}
	_ = intercept.ErrAlreadyDecided // compile-time reference: decide path errors stay typed

	inputJSON, _ := json.Marshal(map[string]any{"channel": "sms", "summary": "login code"})
	audit := &pgdb.InterceptAudit{
		Correlation: "unavailable", InputDigest: digestHex(inputJSON), CapturedAt: time.Now().UTC(),
		InitialAction: "ask", InitialReason: "login code", ExecutionStatus: "not_started",
	}
	id, err := m.pg.CreateInterceptPending(0, 0, "", "mobile_pentest", "operator_otp", inputJSON, "login code", audit)
	if err != nil {
		t.Fatal(err)
	}
	deletePending(t, m.pg, id)

	req := httptest.NewRequest(http.MethodPost, "/api/intercept/pending/"+strconv.FormatInt(id, 10)+"/decide",
		strings.NewReader(fmt.Sprintf(`{"decision":"allowed","note":"%s"}`, "999000")))
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	rec := httptest.NewRecorder()
	s.interceptDecide(rec, req)
	if rec.Code != 200 {
		t.Fatalf("decide: want 200 got %d (%s)", rec.Code, rec.Body.String())
	}
	detail, err := m.pg.GetInterceptDetail(id)
	if err != nil || detail == nil || detail.Audit == nil {
		t.Fatalf("detail after decide: %+v err=%v", detail, err)
	}
	if detail.Status != "allowed" || detail.Audit.DecisionReason != "999000" {
		t.Fatalf("decision_reason not stored: status=%s audit=%+v", detail.Status, detail.Audit)
	}
}
