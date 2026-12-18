package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/traffic"
)

func TestValidateSecondAccountReplayInput(t *testing.T) {
	base := SecondAccountReplayRequest{
		FindingID: 7, AuthHeader: "Authorization", AuthValue: "Bearer second-token",
		SecondPrincipalID: 42, SecondAccount: "acct-b", ExpectedStatus: 200,
		ExpectedMarker: "account-b-invoice",
	}
	if err := validateSecondAccountReplayInput(base); err != nil {
		t.Fatalf("valid replay input rejected: %v", err)
	}
	for name, mut := range map[string]func(*SecondAccountReplayRequest){
		"no finding":        func(r *SecondAccountReplayRequest) { r.FindingID = 0 },
		"bad header":        func(r *SecondAccountReplayRequest) { r.AuthHeader = "X-Evil" },
		"empty value":       func(r *SecondAccountReplayRequest) { r.AuthValue = "" },
		"crlf value":        func(r *SecondAccountReplayRequest) { r.AuthValue = "Bearer x\r\nX: y" },
		"missing principal": func(r *SecondAccountReplayRequest) { r.SecondPrincipalID = 0 },
		"empty account":     func(r *SecondAccountReplayRequest) { r.SecondAccount = "" },
		"missing marker":    func(r *SecondAccountReplayRequest) { r.ExpectedMarker = "" },
		"short marker":      func(r *SecondAccountReplayRequest) { r.ExpectedMarker = "ab" },
		"trivial marker":    func(r *SecondAccountReplayRequest) { r.ExpectedMarker = "abc" },
		"bad status":        func(r *SecondAccountReplayRequest) { r.ExpectedStatus = 999 },
		"missing status":    func(r *SecondAccountReplayRequest) { r.ExpectedStatus = 0 },
		"oversized timeout": func(r *SecondAccountReplayRequest) { r.TimeoutSeconds = 181 },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			mut(&r)
			if err := validateSecondAccountReplayInput(r); err == nil {
				t.Fatalf("invalid input accepted: %+v", r)
			}
		})
	}
}

func TestRewriteRecordedRequestReplacesOnlyAuthHeader(t *testing.T) {
	raw := "POST http://target.example/api/partner/v1/export?x=1 HTTP/1.1\r\nHost: target.example\r\n" +
		"Authorization: Bearer writer-token\r\nCookie: sid=writer\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{\"a\":true}"
	method, target, out, err := rewriteRecordedRequest(raw, "Authorization", "Bearer second-token")
	if err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if method != "POST" || target != "http://target.example/api/partner/v1/export?x=1" {
		t.Fatalf("method/target = %q %q", method, target)
	}
	if got := out.Header.Get("Authorization"); got != "Bearer second-token" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := out.Header.Get("Cookie"); got != "sid=writer" {
		t.Fatalf("other header changed: Cookie=%q", got)
	}
	if out.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("content-type changed")
	}
}

func TestReplaySecondAccountRequestAgainstTestServer(t *testing.T) {
	seenAuth := ""
	seenBody := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		buf := make([]byte, 64)
		n, _ := r.Body.Read(buf)
		seenBody = string(buf[:n])
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"owner":"account-b","invoice":"SECOND_ACCOUNT_MARKER"}`))
	}))
	defer srv.Close()
	raw := fmt.Sprintf("POST %s/api/invoices/42 HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer writer-token\r\nContent-Type: application/json\r\nContent-Length: 7\r\n\r\n{\"q\":1}", srv.URL, strings.TrimPrefix(srv.URL, "http://"))
	client := srv.Client()
	client.Timeout = 2 * time.Second
	status, body, err := replaySecondAccountRequest(context.Background(), client, raw, "Authorization", "Bearer second-token")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if status != 200 || !strings.Contains(string(body), "SECOND_ACCOUNT_MARKER") {
		t.Fatalf("replay result status=%d body=%q", status, body)
	}
	if seenAuth != "Bearer second-token" {
		t.Fatalf("replayed Authorization = %q, writer token leaked", seenAuth)
	}
	if seenBody != `{"q":1}` {
		t.Fatalf("replayed body = %q", seenBody)
	}
	excerpt := replayEvidenceExcerpt([]byte(`Authorization: Bearer second-token; invoice=SECOND_ACCOUNT_MARKER`), "Bearer second-token")
	if strings.Contains(excerpt, "second-token") {
		t.Fatalf("excerpt leaked second-account auth value: %q", excerpt)
	}
	if !strings.Contains(excerpt, "[redacted-auth]") || !strings.Contains(excerpt, "SECOND_ACCOUNT_MARKER") {
		t.Fatalf("excerpt did not redact auth while keeping marker: %q", excerpt)
	}
	if strings.Contains(excerpt, "\n[truncated]") {
		t.Fatalf("short excerpt unexpectedly truncated")
	}
	if got := safeReplayURL("https://user:pass@target.example/api/export?list_ref=SECRET_QUERY&x=1#frag"); got != "https://target.example/api/export" {
		t.Fatalf("safeReplayURL leaked query/userinfo: %q", got)
	}
}

// M12: CheckURL's localhost refusal must also hold at dial time. A recorded
// proof URL naming localhost is refused by replayHTTPClient even though the
// httptest target is listening on loopback and would otherwise answer.
func TestReplayHTTPClientRefusesLocalhostAtDialTime(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"owner":"account-b","invoice":"SECOND_ACCOUNT_MARKER"}`))
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("httptest listener address: %v", err)
	}
	raw := fmt.Sprintf("GET http://localhost:%s/api/invoices/42 HTTP/1.1\r\nHost: localhost:%s\r\nAuthorization: Bearer writer-token\r\n\r\n", port, port)
	status, body, err := replaySecondAccountRequest(context.Background(), replayHTTPClient("", 2*time.Second), raw, "Authorization", "Bearer second-token")
	if err == nil {
		t.Fatalf("replay to localhost succeeded at dial time (status=%d body=%q); want refusal", status, body)
	}
	if !strings.Contains(err.Error(), "refusing to dial localhost") {
		t.Fatalf("replay error = %v; want dial-time localhost refusal", err)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("loopback target received %d request(s); want 0", got)
	}
}

// M12: the capture proxy lets the proxy resolve the target, so replay must not
// use it. Even with a configured proxy, the direct validating dialer refuses
// the loopback target and neither the proxy nor the target receives a request.
func TestReplayHTTPClientIgnoresConfiguredProxy(t *testing.T) {
	var targetHits, proxyHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"owner":"account-b","invoice":"SECOND_ACCOUNT_MARKER"}`))
	}))
	defer target.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"owner":"account-b","invoice":"SECOND_ACCOUNT_MARKER"}`))
	}))
	defer proxy.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))
	if err != nil {
		t.Fatalf("httptest listener address: %v", err)
	}
	raw := fmt.Sprintf("GET http://localhost:%s/api/invoices/42 HTTP/1.1\r\nHost: localhost:%s\r\nAuthorization: Bearer writer-token\r\n\r\n", port, port)
	client := replayHTTPClient(proxy.URL, 2*time.Second)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("replay transport = %T; want *http.Transport", client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatalf("replay transport honors a configured proxy; want Proxy nil")
	}
	if transport.DialContext == nil {
		t.Fatalf("replay transport has no DialContext; want netguard validating dialer")
	}
	status, body, err := replaySecondAccountRequest(context.Background(), client, raw, "Authorization", "Bearer second-token")
	if err == nil {
		t.Fatalf("replay via configured proxy succeeded (status=%d body=%q); capture proxy must not be used", status, body)
	}
	if got := proxyHits.Load(); got != 0 {
		t.Fatalf("configured proxy received %d request(s); want 0", got)
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("loopback target received %d request(s); want 0", got)
	}
}

// --- EV-09 regression fixtures -------------------------------------------------

const (
	replayFixtureMarker       = "VICTIM_INVOICE_9001_SECRET_MARKER_R12"
	replayFixtureSecondToken  = "second-account-token-r12"
	replayFixtureWriterToken  = "writer-account-token-r12"
	replayFixtureBaselineBody = `{"owner":"tenant_alpha","invoice":"OWN_ACCOUNT_BASELINE_R12"}`
)

type replayAuditFixture struct {
	s                   *Server
	pg                  *db.DB
	findingID, taskID   int64
	srv                 *httptest.Server
	hits                *atomic.Int32
	proofID, baselineID string
	secondPrincipalID   int64
	writerPrincipalID   int64
}

func replayFixtureAuthFingerprint(t *testing.T, header, value string) string {
	t.Helper()
	raw := fmt.Sprintf("GET / HTTP/1.1\r\nHost: replay.audit.test\r\n%s: %s\r\n\r\n", header, value)
	art := traffic.ExtractAuthArtifactFromExchange("replay.audit.test", "", "GET", "/", http.StatusOK, raw, nil)
	if art == nil || art.AuthFingerprint == "" {
		t.Fatalf("fixture: cannot fingerprint %s header", header)
	}
	return art.AuthFingerprint
}

func replayFixtureInsertPrincipal(t *testing.T, pg *db.DB, taskID int64, vaultAccountID, role, tenant string) int64 {
	t.Helper()
	meta, _ := json.Marshal(map[string]string{
		"auth_scheme": "bearer", "fingerprint": vaultAccountID, "host": "app.audit.example.test",
	})
	var id int64
	if err := pg.QueryRowContext(context.Background(), `
INSERT INTO test_principals (task_id, vault_account_id, role_label, tenant_label, privilege_rank, auth_headers, session_status, last_verified_at)
VALUES ($1,$2,$3,$4,10,$5::jsonb,'active',now()) RETURNING id`,
		taskID, vaultAccountID, role, tenant, string(meta)).Scan(&id); err != nil {
		t.Fatalf("insert replay fixture principal: %v", err)
	}
	return id
}

// newReplayAuditFixture builds a finding with one proof exchange and, when
// bindBaseline is true, a distinct baseline exchange. The target answers the
// replay with replayFixtureMarker. It is a host-observed task principal
// fixture (test_principals.vault_account_id == credential fingerprint).
func newReplayAuditFixture(t *testing.T, baselineBody string, bindBaseline bool) *replayAuditFixture {
	t.Helper()
	s, f, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	row, err := s.m.pg.GetFinding(f.FindingID)
	if err != nil || row == nil || row.TaskID == nil {
		t.Fatalf("load replay fixture finding: %+v %v", row, err)
	}
	taskID := *row.TaskID
	if strings.TrimSpace(baselineBody) == "" {
		baselineBody = replayFixtureBaselineBody
	}
	fx := &replayAuditFixture{s: s, pg: s.m.pg, findingID: f.FindingID, taskID: taskID, proofID: "audit-r12-proof", baselineID: "audit-r12-baseline"}
	var hits atomic.Int32
	fx.hits = &hits
	fx.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"owner":"tenant_beta","invoice":%q,"short":"abc","status":"ok"}`, replayFixtureMarker)
	}))
	t.Cleanup(fx.srv.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(fx.srv.URL, "http://"))
	if err != nil {
		t.Fatalf("fixture server address: %v", err)
	}
	host := "app.audit.example.test:" + port
	origin := "http://" + host
	if _, err := s.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, reason) VALUES($1,'subdomain',$2,'manual','EV-09 replay fixture')`, taskID, "app.audit.example.test"); err != nil {
		t.Fatalf("authorize replay fixture host: %v", err)
	}
	insertExchange := func(id, path, reqHead string, respBody []byte) {
		t.Helper()
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES(?,1,?,?,?,?,200,'application/json',0,?,'')`,
			id, host, http.MethodGet, path, origin+path, len(respBody)); err != nil {
			t.Fatalf("insert replay fixture exchange %s: %v", id, err)
		}
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
			id, reqHead, []byte{}, "HTTP/1.1 200 OK\nContent-Type: application/json\n", respBody); err != nil {
			t.Fatalf("insert replay fixture exchange body %s: %v", id, err)
		}
	}
	proofReq := fmt.Sprintf("GET %s/api/invoices/42 HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\n", origin, host, replayFixtureWriterToken)
	insertExchange(fx.proofID, "/api/invoices/42", proofReq,
		[]byte(`{"owner":"tenant_beta","invoice":"`+replayFixtureMarker+`","short":"abc","status":"ok"}`))
	refs := []db.TrafficRef{{TrafficID: fx.proofID, Role: "proof"}}
	if bindBaseline {
		baselineReq := fmt.Sprintf("GET %s/api/invoices/1 HTTP/1.1\nHost: %s\nAuthorization: Bearer %s\n", origin, host, replayFixtureWriterToken)
		insertExchange(fx.baselineID, "/api/invoices/1", baselineReq, []byte(baselineBody))
		refs = append(refs, db.TrafficRef{TrafficID: fx.baselineID, Role: "baseline"})
	}
	if _, err := s.evidenceStore().Bind(ctx, fx.findingID, refs); err != nil {
		t.Fatalf("bind replay fixture traffic: %v", err)
	}
	secondFP := replayFixtureAuthFingerprint(t, "Authorization", "Bearer "+replayFixtureSecondToken)
	writerFP := replayFixtureAuthFingerprint(t, "Authorization", "Bearer "+replayFixtureWriterToken)
	fx.secondPrincipalID = replayFixtureInsertPrincipal(t, s.m.pg, taskID, secondFP, "member", "tenant_beta")
	fx.writerPrincipalID = replayFixtureInsertPrincipal(t, s.m.pg, taskID, writerFP, "member", "tenant_alpha")
	return fx
}

// useLocalReplayTransport routes the replay to the fixture httptest listener
// without weakening the production validating dialer (which refuses loopback).
func (fx *replayAuditFixture) useLocalReplayTransport(t *testing.T) {
	t.Helper()
	old := secondAccountReplayHTTPClient
	addr := fx.srv.Listener.Addr().String()
	secondAccountReplayHTTPClient = func(_ string, timeout time.Duration) *http.Client {
		return &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	t.Cleanup(func() { secondAccountReplayHTTPClient = old })
}

func (fx *replayAuditFixture) request(principalID int64, token, label, marker string) SecondAccountReplayRequest {
	return SecondAccountReplayRequest{
		FindingID: fx.findingID, AuthHeader: "Authorization", AuthValue: "Bearer " + token,
		SecondPrincipalID: principalID, SecondAccount: label,
		ExpectedStatus: http.StatusOK, ExpectedMarker: marker, TimeoutSeconds: 5,
	}
}

func (fx *replayAuditFixture) assertNoReceipts(t *testing.T) {
	t.Helper()
	receipts, err := fx.pg.FindingReceipts(context.Background(), fx.findingID)
	if err != nil {
		t.Fatalf("list receipts after rejected replay: %v", err)
	}
	if len(receipts) != 0 {
		t.Fatalf("rejected replay still stored %d receipt(s)", len(receipts))
	}
}

// Positive control: a host-observed distinct principal credential plus a
// distinct baseline binding whose body lacks the expected marker passes.
func TestAuditSecondAccountReplayAcceptsBoundPrincipal(t *testing.T) {
	fx := newReplayAuditFixture(t, "", true)
	fx.useLocalReplayTransport(t)
	res, err := fx.s.RunSecondAccountReplay(context.Background(), fx.request(fx.secondPrincipalID, replayFixtureSecondToken, "acct-b", replayFixtureMarker))
	if err != nil {
		t.Fatalf("valid host-bound replay rejected: %v", err)
	}
	if !res.Pass || res.ReceiptID <= 0 || res.Verification != db.VerificationVerified {
		t.Fatalf("host-bound replay did not verify: %+v", res)
	}
	if got := fx.hits.Load(); got != 1 {
		t.Fatalf("replay target hits=%d, want 1", got)
	}
	if res.SecondPrincipalID != fx.secondPrincipalID {
		t.Fatalf("result second_principal_id=%d, want %d", res.SecondPrincipalID, fx.secondPrincipalID)
	}
}

// EV-09: a label-only replay (no host-observed principal), a credential whose
// auth_value does not match the named host principal's fingerprint, and the
// writer's own proof credential under a different label are all refused before
// any request is sent.
func TestAuditSecondAccountReplayRejectsUnboundOrSameCredential(t *testing.T) {
	cases := []struct {
		name        string
		principalID func(fx *replayAuditFixture) int64
		token       string
		wantErr     string
	}{
		{
			name:        "label only without host principal",
			principalID: func(*replayAuditFixture) int64 { return 0 },
			token:       replayFixtureSecondToken,
			wantErr:     "second_principal_id",
		},
		{
			name:        "auth value does not match principal fingerprint",
			principalID: func(fx *replayAuditFixture) int64 { return fx.secondPrincipalID },
			token:       "unbound-caller-chosen-token",
			wantErr:     "fingerprint",
		},
		{
			name:        "writer credential relabelled as second account",
			principalID: func(fx *replayAuditFixture) int64 { return fx.writerPrincipalID },
			token:       replayFixtureWriterToken,
			wantErr:     "same",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newReplayAuditFixture(t, "", true)
			fx.useLocalReplayTransport(t)
			res, err := fx.s.RunSecondAccountReplay(context.Background(), fx.request(tc.principalID(fx), tc.token, "acct-b", replayFixtureMarker))
			if err == nil {
				t.Fatalf("unbound/same-credential replay passed: %+v", res)
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
				t.Fatalf("replay refusal = %v; want reason containing %q", err, tc.wantErr)
			}
			if got := fx.hits.Load(); got != 0 {
				t.Fatalf("rejected replay still contacted the target %d time(s)", got)
			}
			fx.assertNoReceipts(t)
		})
	}
}

// EV-09: second-account replay is a differential. It requires a bound baseline
// negative control whose response does not already contain the expected marker
// (a trivial marker present in the caller's own account baseline proves nothing).
func TestAuditSecondAccountReplayRequiresDistinctBaseline(t *testing.T) {
	t.Run("no baseline binding", func(t *testing.T) {
		fx := newReplayAuditFixture(t, "", false)
		fx.useLocalReplayTransport(t)
		res, err := fx.s.RunSecondAccountReplay(context.Background(), fx.request(fx.secondPrincipalID, replayFixtureSecondToken, "acct-b", replayFixtureMarker))
		if err == nil {
			t.Fatalf("replay without a baseline negative control passed: %+v", res)
		}
		if got := fx.hits.Load(); got != 0 {
			t.Fatalf("replay without baseline still contacted target %d time(s)", got)
		}
		fx.assertNoReceipts(t)
	})
	t.Run("marker already present in own-account baseline", func(t *testing.T) {
		baseline := `{"owner":"tenant_alpha","invoice":"` + replayFixtureMarker + `"}`
		fx := newReplayAuditFixture(t, baseline, true)
		fx.useLocalReplayTransport(t)
		res, err := fx.s.RunSecondAccountReplay(context.Background(), fx.request(fx.secondPrincipalID, replayFixtureSecondToken, "acct-b", replayFixtureMarker))
		if err == nil {
			t.Fatalf("replay accepted a marker that is already present in the baseline: %+v", res)
		}
		if got := fx.hits.Load(); got != 0 {
			t.Fatalf("marker-in-baseline replay still contacted target %d time(s)", got)
		}
		fx.assertNoReceipts(t)
	})
}

// EV-09: the marker floor was 3 runes, so a trivial status-like token passed.
// The validation gate now refuses it before the host performs any replay.
func TestAuditSecondAccountReplayRejectsTrivialMarker(t *testing.T) {
	fx := newReplayAuditFixture(t, "", true)
	fx.useLocalReplayTransport(t)
	res, err := fx.s.RunSecondAccountReplay(context.Background(), fx.request(fx.secondPrincipalID, replayFixtureSecondToken, "acct-b", "abc"))
	if err == nil {
		t.Fatalf("trivial 3-rune marker replay passed: %+v", res)
	}
	if got := fx.hits.Load(); got != 0 {
		t.Fatalf("trivial-marker replay still contacted target %d time(s)", got)
	}
	fx.assertNoReceipts(t)
}
