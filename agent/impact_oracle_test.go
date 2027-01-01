package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"obsidra/db"
	"obsidra/evidence"
	"obsidra/traffic"
)

func impactCite(role, rawURL string, status int, body string, headers ...string) citedExchange {
	x := ImpactExchange{ID: "x-1", Method: "GET", URL: rawURL, Status: status, Body: []byte(body), Whole: true}
	for i := 0; i+1 < len(headers); i += 2 {
		name, value := headers[i], headers[i+1]
		if h, ok := strings.CutPrefix(name, "req:"); ok {
			x.ReqHead += h + ": " + value + "\r\n"
		} else {
			x.RespHead += name + ": " + value + "\n"
		}
	}
	return citedExchange{role: role, ImpactExchange: x}
}

func TestImpactOracle(t *testing.T) {
	const at = "https://app.test/go?next=x"
	const ok, doubt, refuse = "ok", "doubt", "refuse"
	for _, tc := range []struct {
		name, class, want string
		cited             []citedExchange
	}{
		{"redirect to another host", "Open Redirect", ok, []citedExchange{impactCite("proof", at, 302, "", "location", "https://evil.test/")}},
		{"scheme-relative", "open_redirect", ok, []citedExchange{impactCite("proof", at, 302, "", "Location", "//evil.test")}},
		{"backslashes", "CWE-601", ok, []citedExchange{impactCite("proof", at, 302, "", "Location", `/\evil.test`)}},
		{"more slashes", "CWE-601", ok, []citedExchange{impactCite("proof", at, 302, "", "Location", "////evil.test")}},
		{"tab in the slashes", "CWE-601", ok, []citedExchange{impactCite("proof", at, 302, "", "Location", "/\t/evil.test")}},
		{"user info", "open-redirect", ok, []citedExchange{impactCite("proof", at, 302, "", "Location", "https://app.test@evil.test/")}},
		{"scheme without slashes", "open-redirect", ok, []citedExchange{impactCite("proof", at, 302, "", "Location", "https:evil.test")}},
		{"script scheme", "open-redirect", ok, []citedExchange{impactCite("proof", at, 302, "", "Location", "javascript:alert(1)")}},
		{"refresh header", "open redirect", ok, []citedExchange{impactCite("proof", at, 200, "", "Refresh", "0;url=https://evil.test")}},
		{"redirect in the page", "open redirect", ok, []citedExchange{impactCite("proof", at, 200, `<META http-equiv="Refresh" content="0;url=//evil.test">`)}},
		{"script on an error page", "open redirect", ok, []citedExchange{impactCite("proof", at, 404, `<script src=/r.js>`)}},
		{"second hop", "open redirect", ok, []citedExchange{impactCite("proof", at, 302, "", "Location", "/next"), impactCite("proof", at, 302, "", "Location", "https://evil.test")}},
		{"same host", "Open Redirect", refuse, []citedExchange{impactCite("proof", at, 302, "", "Location", "https://APP.test/evil.test")}},
		{"same host with a final dot", "Open Redirect", refuse, []citedExchange{impactCite("proof", at, 302, "", "Location", "https://app.test./x")}},
		{"relative", "Open Redirect", refuse, []citedExchange{impactCite("", at, 302, "", "Location", "/home?u=https://evil.test")}},
		{"tab in a path of the site", "Open Redirect", refuse, []citedExchange{impactCite("proof", at, 302, "", "Location", "/ho\tme")}},
		{"script behind a redirect", "Open Redirect", refuse, []citedExchange{impactCite("proof", at, 302, "<script>location='//evil.test'</script>", "Location", "/home")}},
		{"script of a redirect without a target", "Open Redirect", ok, []citedExchange{impactCite("proof", at, 302, "<script>location='//evil.test'</script>")}},
		{"no location", "Open Redirect", refuse, []citedExchange{impactCite("proof", at, 302, "moved")}},
		{"rejected", "Open Redirect", refuse, []citedExchange{impactCite("proof", at, 400, "bad next")}},
		{"empty page", "Open Redirect", refuse, []citedExchange{impactCite("proof", at, 200, " \n")}},
		{"proof outweighs supporting", "Open Redirect", refuse, []citedExchange{impactCite("proof", at, 302, "", "Location", "/"), impactCite("supporting", at, 302, "", "Location", "https://evil.test")}},
		{"plain page", "Open Redirect", doubt, []citedExchange{impactCite("proof", at, 200, "you are leaving")}},
		{"only a baseline", "Open Redirect", doubt, []citedExchange{impactCite("baseline", at, 302, "", "Location", "/")}},

		{"page with a payload", "Reflected XSS", ok, []citedExchange{impactCite("proof", at, 200, "<svg onload=alert(1)>")}},
		{"stored, then shown", "stored_xss", ok, []citedExchange{impactCite("proof", at, 302, "", "Location", "/list"), impactCite("verification", at, 200, "<svg>")}},
		{"error page", "xss", ok, []citedExchange{impactCite("proof", at, 500, "<svg>")}},
		{"redirect without a target", "xss", ok, []citedExchange{impactCite("proof", at, 302, "<svg>")}},
		{"empty redirect", "Cross-Site Scripting", refuse, []citedExchange{impactCite("proof", at, 302, "", "Location", "/?q=<svg>")}},
		{"no content", "CWE-79", refuse, []citedExchange{impactCite("proof", at, 204, "")}},
		{"reflected xss empty submission", "Reflected XSS", refuse, []citedExchange{impactCite("proof", at, 204, "")}},
		{"stored xss empty submission", "stored_xss", doubt, []citedExchange{impactCite("proof", at, 204, "")}},
		{"persistent xss empty submission", "Persistent Cross-Site Scripting", doubt, []citedExchange{impactCite("proof", at, 204, "")}},
		{"redirect with a body", "XSS", doubt, []citedExchange{impactCite("proof", at, 302, `<a href="<svg>">`, "Location", "/")}},
		{"xss, only a baseline", "XSS", doubt, []citedExchange{impactCite("baseline", at, 200, "page")}},

		{"two accounts", "IDOR", ok, []citedExchange{impactCite("baseline", at, 200, "a", "req:Cookie", "s=owner"), impactCite("proof", at, 200, "a", "req:Cookie", "s=other")}},
		{"no account", "BFLA", ok, []citedExchange{impactCite("baseline", at, 200, "a", "req:Cookie", "s=owner"), impactCite("proof", at, 200, "a")}},
		{"two objects", "BOLA", ok, []citedExchange{impactCite("proof", "https://app.test/o/1", 200, "a", "req:Cookie", "s=me"), impactCite("proof", "https://app.test/o/2", 200, "b", "req:Cookie", "s=me")}},
		{"one of two refused", "IDOR", ok, []citedExchange{impactCite("proof", at, 403, "", "req:Cookie", "s=a"), impactCite("proof", at, 200, "b", "req:Cookie", "s=b")}},
		{"the other of two refused", "IDOR", ok, []citedExchange{impactCite("proof", at, 200, "b", "req:Cookie", "s=b"), impactCite("proof", at, 403, "", "req:Cookie", "s=a")}},
		{"access, only a baseline", "IDOR", doubt, []citedExchange{impactCite("baseline", at, 403, "")}},
		{"access, two baselines only", "IDOR", doubt, []citedExchange{impactCite("baseline", at, 200, "a", "req:Cookie", "s=owner"), impactCite("baseline", at, 200, "a", "req:Cookie", "s=other")}},
		{"access, baseline pair plus unrelated proof", "IDOR", doubt, []citedExchange{impactCite("baseline", at, 200, "a", "req:Cookie", "s=owner"), impactCite("baseline", at, 200, "a", "req:Cookie", "s=other"), impactCite("proof", "https://app.test/other", 200, "ok")}},
		{"access, supporting fallback without proof", "IDOR", ok, []citedExchange{impactCite("baseline", at, 200, "a", "req:Cookie", "s=owner"), impactCite("supporting", at, 200, "a", "req:Cookie", "s=other")}},
		{"access, denied proof on baseline route plus unrelated proof", "IDOR", doubt, []citedExchange{impactCite("baseline", at, 200, "a", "req:Cookie", "s=owner"), impactCite("proof", at, 403, "no", "req:Cookie", "s=other"), impactCite("proof", "https://app.test/other", 200, "ok")}},
		{"all refused", "IDOR", refuse, []citedExchange{impactCite("baseline", at, 200, "a", "req:Cookie", "s=owner"), impactCite("proof", at, 403, "no", "req:Cookie", "s=other")}},
		{"403 with error json still refused", "IDOR", refuse, []citedExchange{impactCite("baseline", at, 200, `{"id":1001,"invoice":"INV-1","customer":"alice"}`, "req:Cookie", "s=owner"), impactCite("proof", at, 403, `{"error":"forbidden"}`, "req:Cookie", "s=other")}},
		{"403 disclosing owner json invoice", "IDOR", ok, []citedExchange{impactCite("baseline", at, 200, `{"id":1001,"invoice":"INV-1","customer":"alice","total":"88.10"}`, "req:Cookie", "s=owner"), impactCite("proof", at, 403, `{"error":"forbidden","id":1001,"invoice":"INV-1","customer":"alice","total":"88.10"}`, "req:Cookie", "s=other")}},
		{"401 disclosing owner text invoice", "IDOR", ok, []citedExchange{impactCite("baseline", at, 200, "Invoice #1001 for Alice ($88.10)", "req:Cookie", "s=owner"), impactCite("proof", at, 401, "401 Unauthorized: Invoice #1001 for Alice ($88.10)", "req:Cookie", "s=other")}},
		{"sent to the login", "Insecure Direct Object Reference", refuse, []citedExchange{impactCite("proof", at, 302, "", "Location", "/account/sign-in?next=/o")}},
		{"sent to login.php", "IDOR", refuse, []citedExchange{impactCite("proof", at, 302, "", "Location", "/auth/login.php")}},
		{"sent to sso", "IDOR", refuse, []citedExchange{impactCite("proof", at, 302, "", "Location", "/sso/start")}},
		{"substring log-in in path is not a login redirect", "IDOR", doubt, []citedExchange{impactCite("proof", at, 302, "", "Location", "/catalog-inventory/7")}},
		{"substring blog-index is not a login redirect", "IDOR", doubt, []citedExchange{impactCite("proof", at, 302, "", "Location", "/blog-index")}},
		{"elsewhere is no refusal", "IDOR", doubt, []citedExchange{impactCite("proof", at, 302, "", "Location", "/orders")}},
		{"login page itself", "IDOR", doubt, []citedExchange{impactCite("proof", "https://app.test/login/step1", 302, "", "Location", "/login/step2")}},
		{"one exchange", "Broken Object-Level Authorization", doubt, []citedExchange{impactCite("proof", at, 200, "a")}},
		{"same request twice", "IDOR", doubt, []citedExchange{impactCite("baseline", at, 200, "a", "req:Cookie", "a=1; b=2"), impactCite("proof", at, 200, "a", "req:Cookie", "b=2; a=1")}},
		{"two routes", "IDOR", doubt, []citedExchange{impactCite("baseline", at, 200, "a"), impactCite("proof", "https://app.test/other", 200, "a")}},
		{"two hosts", "IDOR", doubt, []citedExchange{impactCite("baseline", at, 200, "a"), impactCite("proof", "https://api.test/go?next=x", 200, "a")}},

		{"another class", "SQL injection", ok, []citedExchange{impactCite("proof", at, 403, "")}},
		{"two classes", "Open Redirect to XSS", ok, []citedExchange{impactCite("proof", at, 403, "")}},
	} {
		got := ok
		if judge := impactJudge(db.RecordFindingInput{VulnClass: tc.class, Name: "on /go"}); judge != nil {
			switch v := judge(tc.cited); {
			case v.refuse != "" && v.doubt != "":
				t.Errorf("%s: refused and doubted", tc.name)
			case v.refuse != "":
				got = refuse
			case v.doubt != "":
				got = doubt
			}
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	if impactJudge(db.RecordFindingInput{VulnClass: "web", Name: "Reflected XSS in search"}) == nil {
		t.Error("the class in the name was not read")
	}
	if v := impactJudge(db.RecordFindingInput{VulnClass: "CWE-79", Name: "Stored XSS in profile"})([]citedExchange{impactCite("proof", at, 204, "")}); v.refuse != "" || v.doubt == "" {
		t.Errorf("stored XSS in name with 204 proof: %+v, want doubt", v)
	}
}

type fakeImpactReader struct {
	x   ImpactExchange
	err error
}

func (r fakeImpactReader) FindingExchange(context.Context, int64, string) (ImpactExchange, error) {
	return r.x, r.err
}

// What cannot be read contradicts nothing.
func TestImpactOracleNeedsWholeExchanges(t *testing.T) {
	in := db.RecordFindingInput{VulnClass: "xss", Name: "x"}
	refs := []db.TrafficRef{{TrafficID: "x-1", Role: "proof"}}
	empty := impactCite("", "https://app.test/", 302, "").ImpactExchange
	ts := NewToolSet(nil, "worker")
	run := func(r FindingExchangeReader, refs []db.TrafficRef) string {
		ts.SetFindingExchangeReader(r)
		v := ts.checkFindingImpact(context.Background(), in, refs)
		return v.refuse + v.doubt
	}
	if run(fakeImpactReader{x: empty}, refs) == "" {
		t.Fatal("the empty answer was not refused")
	}
	cut, unanswered := empty, empty
	cut.Whole = false
	unanswered.Status = 0
	for name, got := range map[string]string{
		"no reference": run(fakeImpactReader{x: empty}, nil),
		"unreadable":   run(fakeImpactReader{x: empty, err: errors.New("gone")}, refs),
		"cut off":      run(fakeImpactReader{x: cut}, refs),
		"no answer":    run(fakeImpactReader{x: unanswered}, refs),
		"no reader":    run(nil, refs),
	} {
		if got != "" {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestImpactOracleReaderSelection(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	if ts.impactExchangeReader() != nil {
		t.Fatal("no recorder must yield no reader")
	}
	ts.SetFindingExchangeReader(fakeImpactReader{})
	if ts.impactExchangeReader() == nil {
		t.Fatal("explicit reader was not selected")
	}
}

// End to end: report_finding reads the cited exchanges through the evidence
// store's capture traffic, refuses a contradicted claim, and records the doubt
// (never dropping the finding) when the proof does not show the claim.
func TestReportFindingImpactOracleUsesCitedExchanges(t *testing.T) {
	old := CurrentFindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(old) })

	d := testDB(t)
	// Register close as a cleanup so the task-deletion cleanup below runs
	// first; a defer would close the pool before t.Cleanup and strand rows in
	// the shared test database.
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTask("impact oracle", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("cleanup impact oracle task %d: %v", task.ID, err)
		}
	})
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	insert := func(id, rawURL string, status int, respHead, body string) {
		t.Helper()
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id, 1, "app.test", "GET", rawURL, rawURL, status, "text/html", 0, len(body), "", task.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body) VALUES(?,?,?,?,?)`,
			id, "GET "+rawURL+" HTTP/1.1\r\nHost: app.test\r\n", nil, respHead, []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	insert("in-site", "https://app.test/go?next=x", 302, "HTTP/1.1 302 Found\r\nLocation: /home\r\n", "")
	insert("off-site", "https://app.test/out", 302, "HTTP/1.1 302 Found\r\nLocation: https://evil.test/\r\n", "")
	insert("order", "https://app.test/orders/7", 200, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n", `{"id":7}`)

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker-1")
	ts.SetTaskID(task.ID)
	ts.as = d.Assets()
	ts.SetFindingRecorder(evidence.New(d, tr, t.TempDir()))
	report := func(class, name, summary, refs string) string {
		t.Helper()
		raw := fmt.Sprintf(`{"vulnclass":%q,"name":%q,"severity":"high","summary":%q,"conditions":"c","controls":"b","observed":"o","inference":"i","unknowns":"u"%s}`,
			class, name, summary, refs)
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(raw), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			return "ERROR: " + res.Flatten()
		}
		return res.Flatten()
	}
	ref := func(id string) string {
		return `,"traffic_refs":[{"traffic_id":"` + id + `","role":"proof"}]`
	}

	// A redirect that stays on the site contradicts an Open Redirect claim.
	if got := report("Open Redirect", "Open redirect on /go", "GET https://app.test/go?next=x", ref("in-site")); !strings.HasPrefix(got, "ERROR: ") || !strings.Contains(got, "Impact check:") || !strings.Contains(got, "is a 302 with an empty body") || !strings.Contains(got, "NOT registered") {
		t.Fatalf("in-site redirect was not refused: %s", got)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("refused report registered %d findings", n)
	}

	// The same claim without references is left to the operator, as before.
	if got := report("Open Redirect", "Open redirect on /go", "GET https://app.test/go?next=x", ""); strings.HasPrefix(got, "ERROR: ") || strings.Contains(got, "impact_check") {
		t.Fatalf("report without traffic: %s", got)
	}

	// A claim the traffic does not show is kept, with the doubt on record.
	got := report("IDOR", "IDOR on /orders/7", "GET https://app.test/orders/7", ref("order"))
	if !strings.Contains(got, `"impact_check":"the cited exchanges hold no pair`) || !strings.Contains(got, `"evidence_status":"bound"`) {
		t.Fatalf("unproven claim: %s", got)
	}
	lines := strings.SplitN(got, "\n", 2)
	var out db.RecordedFinding
	if err := json.Unmarshal([]byte(lines[1]), &out); err != nil {
		t.Fatalf("parse report result: %v (%s)", err, got)
	}
	var unknowns string
	if err := d.QueryRow(`SELECT COALESCE(payload->'claim'->>'unknowns','') FROM exploration_nodes WHERE id=$1`, out.NodeID).Scan(&unknowns); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(unknowns, "Impact check: the cited exchanges hold no pair") {
		t.Fatalf("impact doubt not persisted on finding claim: %q", unknowns)
	}
	var events int
	if err := d.QueryRow(`SELECT count(*) FROM findings_events WHERE finding_id=$1 AND kind='counterevidence'`, out.FindingID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 1 {
		t.Fatalf("impact doubt wrote %d counterevidence events, want 1", events)
	}

	// A redirect to another host proves the claim and adds no doubt.
	if got := report("Open Redirect", "Open redirect on /out", "GET https://app.test/out", ref("off-site")); strings.HasPrefix(got, "ERROR: ") || strings.Contains(got, "impact_check") || !strings.Contains(got, `"evidence_status":"bound"`) {
		t.Fatalf("proven redirect: %s", got)
	}
}
