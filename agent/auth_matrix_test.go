package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"obsidra/traffic"
)

const (
	matrixAliceCookie = "sid=alice-session-9f8e7d6c5b4a"
	matrixBobCookie   = "sid=bob-session-1a2b3c4d5e6f"
	matrixAdminToken  = "admin-token-77aa88bb99cc"
)

func matrixWho(plan traffic.ReplayPlan) string {
	cookie := probePlanHeader(plan, "Cookie")
	switch {
	case strings.Contains(cookie, "alice-session"):
		return "alice"
	case strings.Contains(cookie, "bob-session"):
		return "bob"
	case probePlanHeader(plan, "Authorization") == "Bearer "+matrixAdminToken:
		return "admin"
	}
	return "anon"
}

func matrixPath(plan traffic.ReplayPlan) string {
	u, err := url.Parse(plan.URL)
	if err != nil {
		return ""
	}
	return u.Path
}

func matrixSession(cookie string) []traffic.AccessHeader {
	return []traffic.AccessHeader{{Name: "Cookie", Value: cookie}}
}

func matrixExchange(id, method, rawURL, body string, headers []traffic.AccessHeader, status int, answer string) traffic.AccessExchange {
	return traffic.AccessExchange{
		ID: id, Method: method, URL: rawURL, Body: []byte(body), Headers: headers,
		Answer: probeTestAnswer(status, answer),
	}
}

// matrixFixture builds a fake application with one missing access check:
// any logged-in account can read any order, while invoices are owner-only.
func matrixFixture() *probeFakeRuntime {
	const (
		order   = `{"id":1001,"customer":"alice","email":"alice@shop.test","street":"12 Mill Lane"}`
		invoice = `{"number":"INV-2002","amount":"88.10"}`
		catalog = `{"items":[{"sku":"A-100","title":"Blue lamp"}]}`
	)
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		who, path := matrixWho(c.Plan), matrixPath(c.Plan)
		switch path {
		case "/api/orders/1001":
			if who == "anon" {
				return probeTestReplay(403, `{"error":"forbidden"}`, 30), nil
			}
			return probeTestReplay(200, order, 30), nil
		case "/api/invoices/2002":
			if who != "alice" {
				return probeTestReplay(403, `{"error":"forbidden"}`, 30), nil
			}
			return probeTestReplay(200, invoice, 30), nil
		case "/api/products":
			return probeTestReplay(200, catalog, 30), nil
		case "/api/me":
			if who == "anon" {
				return probeTestReplay(403, `{"error":"forbidden"}`, 30), nil
			}
			return probeTestReplay(200, `{"login":"`+who+`-login","bio":"about `+who+`"}`, 30), nil
		}
		return probeTestReplay(404, `{"error":"not found"}`, 30), nil
	})
	accept := traffic.AccessHeader{Name: "Accept", Value: "application/json"}
	rt.add(matrixExchange("order", "GET", "https://app.test/api/orders/1001", "", append(matrixSession(matrixAliceCookie), accept), 200, order))
	rt.add(matrixExchange("invoice", "GET", "https://app.test/api/invoices/2002", "", matrixSession(matrixAliceCookie), 200, invoice))
	rt.add(matrixExchange("products", "GET", "https://app.test/api/products", "", matrixSession(matrixAliceCookie), 200, catalog))
	rt.add(matrixExchange("me", "GET", "https://app.test/api/me", "", matrixSession(matrixAliceCookie), 200, `{"login":"alice-login","bio":"about alice"}`))
	rt.add(matrixExchange("bob", "GET", "https://app.test/api/me", "", matrixSession(matrixBobCookie), 200, `{"login":"bob-login","bio":"about bob"}`))
	return rt
}

func matrixClasses(row *authMatrixRow) string {
	parts := make([]string, 0, len(row.Results))
	for _, c := range row.Results {
		parts = append(parts, c.Identity+"="+c.Class)
	}
	return strings.Join(parts, " ")
}

func TestAuthMatrixFindsTheMissingCheck(t *testing.T) {
	rt := matrixFixture()
	in := authMatrixInput{
		Endpoints: []string{"order", "invoice", "products", "me", "order"}, // duplicate order deduped
		Identities: []authMatrixPrincipal{
			{Label: "bob", ExchangeID: "bob"},
			{Label: "admin", Headers: []traffic.AccessHeader{{Name: "Authorization", Value: "Bearer " + matrixAdminToken}}},
		},
	}
	out, err := runAuthMatrix(probeTestContext(), rt, 7, in)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"anon=denied bob=access_gap admin=access_gap",
		"anon=denied bob=denied admin=denied",
		"anon=public_identical bob=public_identical admin=public_identical",
		"anon=denied bob=inconclusive admin=inconclusive",
	}
	if len(out.Endpoints) != len(want) {
		t.Fatalf("%d rows, want %d", len(out.Endpoints), len(want))
	}
	for i, row := range out.Endpoints {
		if got := matrixClasses(row); got != want[i] {
			t.Errorf("row %d (%s): %s, want %s", i, row.Endpoint, got, want[i])
		}
	}
	gap := out.Endpoints[0]
	if gap.Endpoint != "GET /api/orders/{id}" || gap.SourceExchangeID != "order" || gap.Owner == nil || gap.Owner.Status != 200 {
		t.Errorf("order row = %+v", gap)
	}
	if gap.Results[1].SamePercent != 100 || !slices.Contains(gap.Results[1].Reasons, "private_fields") || !slices.Contains(gap.Results[1].Reasons, "anonymous_is_denied") {
		t.Errorf("bob order cell = %+v", gap.Results[1])
	}
	if out.RequestsSent != 16 || rt.callCount() != 16 {
		t.Errorf("requests_sent=%d calls=%d, want 16", out.RequestsSent, rt.callCount())
	}
	if out.Classes["access_gap"] != 2 || out.Classes["denied"] != 5 || out.Classes["public_identical"] != 3 || out.Classes["inconclusive"] != 2 {
		t.Errorf("classes = %v", out.Classes)
	}
	if out.Stopped != "" || out.Origin != "https://app.test:443" {
		t.Errorf("stopped=%q origin=%q", out.Stopped, out.Origin)
	}
	// Principals are hashes: distinct accounts differ, no credential value leaks.
	if out.Identities["anon"] != "anon" {
		t.Errorf("anon label = %q", out.Identities["anon"])
	}
	for label, principal := range out.Identities {
		if label == "anon" {
			continue
		}
		if !strings.HasPrefix(principal, "auth:") || len(principal) != len("auth:")+12 {
			t.Errorf("%s is shown as %q", label, principal)
		}
	}
	if out.Identities["bob"] == out.Identities["admin"] || out.Identities["bob"] == gap.OwnerPrincipal || gap.OwnerPrincipal == "" {
		t.Errorf("identities = %v owner=%q", out.Identities, gap.OwnerPrincipal)
	}
	// Every request got an evidence id, and all are distinct for the 16 replays.
	ids := map[string]bool{}
	for _, row := range out.Endpoints {
		if row.Owner.ExchangeID == "" {
			t.Errorf("row %s has no owner exchange id", row.Endpoint)
		}
		ids[row.Owner.ExchangeID] = true
		for _, c := range row.Results {
			if c.Error == "" && c.ExchangeID == "" {
				t.Errorf("row %s cell %s has no exchange id", row.Endpoint, c.Identity)
			}
			ids[c.ExchangeID] = true
		}
	}
	if len(ids) != 16 {
		t.Errorf("%d distinct exchange ids, want 16", len(ids))
	}
	// Requests went owner -> anon -> bob -> admin for the first row, all on task 7.
	calls := rt.snapshotCalls()
	for i, c := range calls {
		if c.TaskID != 7 {
			t.Errorf("call %d recorded task %d", i, c.TaskID)
		}
	}
	if len(calls) < 4 {
		t.Fatalf("only %d calls", len(calls))
	}
	if probePlanHeader(calls[0].Plan, "Cookie") != matrixAliceCookie || probePlanHeader(calls[1].Plan, "Cookie") != "" || probePlanHeader(calls[1].Plan, "Authorization") != "" ||
		probePlanHeader(calls[2].Plan, "Cookie") != matrixBobCookie || probePlanHeader(calls[3].Plan, "Authorization") != "Bearer "+matrixAdminToken {
		t.Errorf("first row calls: owner=%v anon=%v bob=%v admin=%v", calls[0].Plan.Headers, calls[1].Plan.Headers, calls[2].Plan.Headers, calls[3].Plan.Headers)
	}
	if probePlanHeader(calls[1].Plan, "Accept") != "application/json" {
		t.Errorf("anon lost carried headers: %v", calls[1].Plan.Headers)
	}
	for i, c := range calls {
		if strings.Contains(probePlanHeader(c.Plan, "Cookie"), "alice-session") && i != 0 && i != 4 && i != 8 && i != 12 {
			t.Errorf("call %d carries the owner session to another identity: %v", i, c.Plan.Headers)
		}
	}
	raw, _ := json.Marshal(out)
	for _, secret := range []string{"alice-session-9f8e7d6c5b4a", "bob-session-1a2b3c4d5e6f", matrixAdminToken} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("matrix output leaked %q: %s", secret, raw)
		}
	}
}

func TestAuthMatrixRecordsCellAttribution(t *testing.T) {
	prev := currentAuthMatrixProbeRecorder()
	t.Cleanup(func() { SetAuthMatrixProbeRecorder(prev) })
	var records []AuthMatrixProbeRecord
	SetAuthMatrixProbeRecorder(func(_ context.Context, rec AuthMatrixProbeRecord) (bool, error) {
		records = append(records, rec)
		return true, nil
	})
	rt := matrixFixture()
	out, err := runAuthMatrix(probeTestContext(), rt, 7, authMatrixInput{
		Endpoints:  []string{"order"},
		Identities: []authMatrixPrincipal{{Label: "bob", ExchangeID: "bob"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.MatrixRecorded == 0 || out.MatrixRecorded != len(records) {
		t.Fatalf("matrix recorded = %d, records = %d", out.MatrixRecorded, len(records))
	}
	found := false
	for _, rec := range records {
		if rec.ActorLabel == "bob" && rec.Class == "access_gap" {
			found = true
			if rec.OwnerFingerprint == "" || rec.ActorFingerprint == "" || rec.ExchangeID == "" {
				t.Fatalf("incomplete matrix record: %+v", rec)
			}
			if rec.SourceURL == "" || rec.Method == "" {
				t.Fatalf("missing source attribution: %+v", rec)
			}
		}
	}
	if !found {
		t.Fatalf("no bob access_gap record in %+v", records)
	}
}

func TestAuthMatrixMutationsNeedConsentAndStopAfterAcceptance(t *testing.T) {
	rt := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		who := matrixWho(c.Plan)
		if who == "alice" {
			return probeTestReplay(200, `{"ok":true}`, 20), nil
		}
		if who == "anon" {
			return probeTestReplay(403, `{"error":"forbidden"}`, 20), nil
		}
		return probeTestReplay(200, `{"ok":true}`, 20), nil
	})
	rt.add(matrixExchange("order", "GET", "https://app.test/api/orders/1001", "", matrixSession(matrixAliceCookie), 200, `{"id":1001}`))
	rt.add(matrixExchange("change", "PATCH", "https://app.test/api/orders/1001", `{"note":"x"}`, append(matrixSession(matrixAliceCookie), traffic.AccessHeader{Name: "Content-Type", Value: "application/json"}), 200, `{"ok":true}`))
	rt.add(matrixExchange("cancel", "GET", "https://app.test/api/orders/1001/cancel", "", matrixSession(matrixAliceCookie), 200, `{"ok":true}`))
	rt.add(matrixExchange("logout", "GET", "https://app.test/logout", "", matrixSession(matrixAliceCookie), 200, `{"ok":true}`))
	identities := []authMatrixPrincipal{{Label: "bob", Headers: matrixSession(matrixBobCookie)}}

	out, err := runAuthMatrix(probeTestContext(), rt, 7, authMatrixInput{
		Endpoints:  []string{"order", "change", "cancel", "logout"},
		Identities: identities,
	})
	if err != nil {
		t.Fatal(err)
	}
	wantNotSent := []string{"", "needs_allow_mutations", "needs_allow_mutations", "logout_route"}
	for i, want := range wantNotSent {
		if got := out.Endpoints[i].NotSent; got != want {
			t.Errorf("endpoint %d not_sent = %q, want %q", i, got, want)
		}
	}
	if out.RequestsSent != 3 || rt.callCount() != 3 {
		t.Fatalf("without consent: requests_sent=%d calls=%d, want 3", out.RequestsSent, rt.callCount())
	}
	for _, c := range rt.snapshotCalls() {
		if c.Plan.Method != "GET" || matrixPath(c.Plan) != "/api/orders/1001" {
			t.Errorf("a non-read request was sent without consent: %s %s", c.Plan.Method, c.Plan.URL)
		}
	}

	// With consent, the owner's mutation is not repeated and the first accepted
	// identity ends the row; logout stays unsent.
	rt2 := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		who := matrixWho(c.Plan)
		if who == "alice" {
			return probeTestReplay(200, `{"ok":true}`, 20), nil
		}
		if who == "anon" {
			return probeTestReplay(403, `{"error":"forbidden"}`, 20), nil
		}
		return probeTestReplay(200, `{"ok":true}`, 20), nil
	})
	rt2.add(matrixExchange("change", "PATCH", "https://app.test/api/orders/1001", `{"note":"x"}`, append(matrixSession(matrixAliceCookie), traffic.AccessHeader{Name: "Content-Type", Value: "application/json"}), 200, `{"ok":true}`))
	rt2.add(matrixExchange("cancel", "GET", "https://app.test/api/orders/1001/cancel", "", matrixSession(matrixAliceCookie), 200, `{"ok":true}`))
	rt2.add(matrixExchange("logout", "GET", "https://app.test/logout", "", matrixSession(matrixAliceCookie), 200, `{"ok":true}`))
	out, err = runAuthMatrix(probeTestContext(), rt2, 7, authMatrixInput{
		Endpoints:      []string{"change", "cancel", "logout"},
		Identities:     identities,
		AllowMutations: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := rt2.snapshotCalls()
	if len(calls) != 4 {
		t.Fatalf("mutations: %d calls, want 4: %+v", len(calls), calls)
	}
	if calls[0].Plan.Method != "PATCH" || matrixWho(calls[0].Plan) != "anon" ||
		calls[1].Plan.Method != "PATCH" || matrixWho(calls[1].Plan) != "bob" ||
		calls[2].Plan.Method != "GET" || matrixPath(calls[2].Plan) != "/api/orders/1001/cancel" || matrixWho(calls[2].Plan) != "anon" ||
		calls[3].Plan.Method != "GET" || matrixPath(calls[3].Plan) != "/api/orders/1001/cancel" || matrixWho(calls[3].Plan) != "bob" {
		t.Errorf("mutation calls = %+v", calls)
	}
	if row := out.Endpoints[0]; !row.Mutation || row.Owner == nil || row.Owner.ExchangeID != "change" || matrixClasses(row) != "anon=denied bob=access_gap" {
		t.Errorf("change row = %+v", row)
	}
	if row := out.Endpoints[1]; !row.Mutation || matrixClasses(row) != "anon=denied bob=access_gap" {
		t.Errorf("cancel row = %+v", row)
	}
	if row := out.Endpoints[2]; row.NotSent != "logout_route" {
		t.Errorf("logout row = %+v", row)
	}

	// A recorded owner refusal is not replayed as a mutation.
	rt3 := newProbeFakeRuntime(nil)
	rt3.add(matrixExchange("refused", "POST", "https://app.test/api/orders/1001", "", matrixSession(matrixAliceCookie), 500, `{"error":"down"}`))
	out, err = runAuthMatrix(probeTestContext(), rt3, 7, authMatrixInput{
		Endpoints:      []string{"refused"},
		Identities:     identities,
		AllowMutations: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Endpoints[0].NotSent != "owner_was_refused" || rt3.callCount() != 0 {
		t.Errorf("owner_was_refused: %+v calls=%d", out.Endpoints[0], rt3.callCount())
	}
}

func TestAuthMatrixCapsAndBadCalls(t *testing.T) {
	rt := matrixFixture()
	ctx := probeTestContext()
	base := func() authMatrixInput {
		return authMatrixInput{Endpoints: []string{"order"}, Identities: []authMatrixPrincipal{{Label: "bob", ExchangeID: "bob"}}}
	}
	check := func(name string, in authMatrixInput, want string) {
		t.Helper()
		before := rt.callCount()
		_, err := runAuthMatrix(ctx, rt, 7, in)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err=%v, want %q", name, err, want)
		}
		if rt.callCount() != before {
			t.Errorf("%s: sent %d requests before refusing", name, rt.callCount()-before)
		}
	}
	check("no endpoints", authMatrixInput{}, "give 1 to 24 endpoints")
	manyEndpoints := make([]string, authMatrixMaxEndpoints+1)
	for i := range manyEndpoints {
		manyEndpoints[i] = fmt.Sprintf("ep-%d", i)
	}
	check("too many endpoints", authMatrixInput{Endpoints: manyEndpoints}, "give 1 to 24 endpoints")
	tooManyIds := base()
	for i := range authMatrixMaxIdentities + 1 {
		tooManyIds.Identities = append(tooManyIds.Identities, authMatrixPrincipal{Label: fmt.Sprintf("u%d", i), Headers: matrixSession("sid=x")})
	}
	check("too many identities", tooManyIds, "give at most 3 identities")
	anonLabel := base()
	anonLabel.Identities = []authMatrixPrincipal{{Label: "anon", Headers: matrixSession("sid=x")}}
	check("anon label", anonLabel, "other than anon")
	badLabel := base()
	badLabel.Identities = []authMatrixPrincipal{{Label: "bad label!", Headers: matrixSession("sid=x")}}
	check("bad label", badLabel, "label of 1 to 24")
	dup := base()
	dup.Identities = []authMatrixPrincipal{{Label: "bob", ExchangeID: "bob"}, {Label: "bob", Headers: matrixSession("sid=x")}}
	check("duplicate label", dup, "used twice")
	neither := base()
	neither.Identities = []authMatrixPrincipal{{Label: "bob"}}
	check("identity without credential source", neither, "either exchange_id or headers")
	both := base()
	both.Identities = []authMatrixPrincipal{{Label: "bob", ExchangeID: "bob", Headers: matrixSession("sid=x")}}
	check("identity with both", both, "either exchange_id or headers")
	nonCred := base()
	nonCred.Identities = []authMatrixPrincipal{{Label: "bob", Headers: []traffic.AccessHeader{{Name: "Accept", Value: "application/json"}}}}
	check("non-credential header", nonCred, "no credential")
	crlf := base()
	crlf.Identities = []authMatrixPrincipal{{Label: "bob", Headers: []traffic.AccessHeader{{Name: "Cookie", Value: "sid=x\r\nX: y"}}}}
	check("header injection", crlf, "cannot be sent")
	otherOrigin := base()
	otherOrigin.Identities = []authMatrixPrincipal{{Label: "bob", Headers: []traffic.AccessHeader{{Name: "Cookie", Value: "sid=x"}}, ExchangeID: ""}}
	otherOrigin.Endpoints = []string{"order"}
	// A bob exchange from another origin is refused.
	rt.add(matrixExchange("bob-other", "GET", "https://other.test/api/me", "", matrixSession(matrixBobCookie), 200, "{}"))
	otherOrigin.Identities = []authMatrixPrincipal{{Label: "bob", ExchangeID: "bob-other"}}
	check("identity on another origin", otherOrigin, "on another origin")
	mixed := base()
	rt.add(matrixExchange("other-endpoint", "GET", "https://other.test/x", "", matrixSession(matrixAliceCookie), 200, "{}"))
	mixed.Endpoints = []string{"order", "other-endpoint"}
	check("endpoints on two origins", mixed, "on another origin")
	missing := base()
	missing.Endpoints = []string{"does-not-exist"}
	check("missing endpoint", missing, "cannot be read")
	missingId := base()
	missingId.Identities = []authMatrixPrincipal{{Label: "bob", ExchangeID: "does-not-exist"}}
	check("missing identity exchange", missingId, "cannot be read")
	// Owner headers that are not credentials are refused too.
	badOwner := base()
	badOwner.Owner = &authMatrixPrincipal{Headers: []traffic.AccessHeader{{Name: "Accept", Value: "application/json"}}}
	check("bad owner header", badOwner, "no credential")

	// A call whose planned requests exceed 64 is refused before the first request.
	big := authMatrixInput{Identities: []authMatrixPrincipal{
		{Label: "u1", Headers: matrixSession("sid=u1")},
		{Label: "u2", Headers: matrixSession("sid=u2")},
		{Label: "u3", Headers: matrixSession("sid=u3")},
	}}
	for i := range 13 {
		id := fmt.Sprintf("bulk-%d", i)
		rt.add(matrixExchange(id, "GET", fmt.Sprintf("https://app.test/api/bulk/%d", i), "", matrixSession(matrixAliceCookie), 200, `{"id":`+fmt.Sprint(i+1000)+`}`))
		big.Endpoints = append(big.Endpoints, id)
	}
	check("over request cap", big, "at most 64 per call")

	// More than four mutating endpoints are refused before the first request.
	mut := authMatrixInput{AllowMutations: true}
	for i := range authMatrixMaxMutations + 1 {
		id := fmt.Sprintf("mut-%d", i)
		rt.add(matrixExchange(id, "POST", fmt.Sprintf("https://app.test/api/mut/%d", i), "{}", append(matrixSession(matrixAliceCookie), traffic.AccessHeader{Name: "Content-Type", Value: "application/json"}), 200, `{"ok":true}`))
		mut.Endpoints = append(mut.Endpoints, id)
	}
	check("over mutation cap", mut, "may change the target")
}

func TestAuthMatrixSameAccountAndStops(t *testing.T) {
	// An identity whose credentials are the owner's is not sent.
	rt := matrixFixture()
	rt.add(matrixExchange("alice", "GET", "https://app.test/api/me", "", matrixSession(matrixAliceCookie), 200, `{"login":"alice-login","bio":"about alice"}`))
	out, err := runAuthMatrix(probeTestContext(), rt, 7, authMatrixInput{
		Endpoints:  []string{"me"},
		Identities: []authMatrixPrincipal{{Label: "alice_again", ExchangeID: "alice"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	row := out.Endpoints[0]
	if row.Results[1].Class != "inconclusive" || !slices.Contains(row.Results[1].Reasons, "same_account_as_owner") {
		t.Errorf("same account cell = %+v", row.Results[1])
	}
	if rt.callCount() != 2 { // owner resend + anon; the same account was not sent
		t.Errorf("calls = %d, want 2", rt.callCount())
	}

	// A rate limit stops the whole matrix.
	limited := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		if matrixWho(c.Plan) == "alice" {
			return probeTestReplay(200, `{"id":1001,"email":"alice@shop.test"}`, 20), nil
		}
		return probeTestReplay(429, "Too Many Requests", 20, traffic.AccessHeader{Name: "Retry-After", Value: "30"}), nil
	})
	limited.add(matrixExchange("order", "GET", "https://app.test/api/orders/1001", "", matrixSession(matrixAliceCookie), 200, `{"id":1001,"email":"alice@shop.test"}`))
	out, err = runAuthMatrix(probeTestContext(), limited, 7, authMatrixInput{
		Endpoints:  []string{"order"},
		Identities: []authMatrixPrincipal{{Label: "bob", Headers: matrixSession(matrixBobCookie)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Stopped != "rate_limit_or_bot_check" || out.RequestsSent != 2 || len(out.Endpoints[0].Results) != 1 || out.Endpoints[0].Results[0].Error != "rate_limit_or_bot_check" {
		t.Errorf("rate limited matrix = %+v calls=%d", out, limited.callCount())
	}

	// Two transport failures in a row stop the matrix.
	failing := newProbeFakeRuntime(func(c probeFakeCall) (traffic.ReplayAnswer, error) {
		if matrixWho(c.Plan) == "alice" {
			return probeTestReplay(200, `{"id":1001,"email":"alice@shop.test"}`, 20), nil
		}
		return traffic.ReplayAnswer{}, errors.New("dial failed")
	})
	failing.add(matrixExchange("order", "GET", "https://app.test/api/orders/1001", "", matrixSession(matrixAliceCookie), 200, `{"id":1001,"email":"alice@shop.test"}`))
	out, err = runAuthMatrix(probeTestContext(), failing, 7, authMatrixInput{
		Endpoints:  []string{"order"},
		Identities: []authMatrixPrincipal{{Label: "bob", Headers: matrixSession(matrixBobCookie)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Stopped != "transport_failures" || failing.callCount() != 3 || len(out.Endpoints[0].Results) != 2 {
		t.Errorf("transport failures matrix = %+v calls=%d", out, failing.callCount())
	}
	for _, cell := range out.Endpoints[0].Results {
		if cell.Error != "transport_error" || cell.ExchangeID != "" {
			t.Errorf("failed cell = %+v", cell)
		}
	}
}

func TestAuthMatrixToolContract(t *testing.T) {
	rt := matrixFixture()
	tool := AuthMatrixTool(rt)
	if tool.Name() != "AuthMatrix" {
		t.Fatalf("name = %q", tool.Name())
	}
	rawSchema, err := json.Marshal(tool.InputSchema())
	if err != nil || strings.Contains(string(rawSchema), "null") || !strings.Contains(string(rawSchema), `"required":["label"]`) {
		t.Errorf("schema: %v %s", err, rawSchema)
	}
	if tool.IsReadOnly(nil) {
		t.Error("AuthMatrix sends requests and must not be declared read-only")
	}
	input, _ := json.Marshal(map[string]any{
		"endpoints":  []string{"order"},
		"identities": []any{map[string]any{"label": "bob", "exchange_id": "bob"}},
	})
	res, err := tool.Call(probeTestContext(), input, nil)
	if err != nil || res.IsError {
		t.Fatalf("tool call: %v %s", err, res.Flatten())
	}
	text := res.Flatten()
	if !strings.Contains(text, "[[OBSIDRA_DATA nonce=") || !strings.Contains(text, "field=auth_matrix") {
		t.Errorf("output is not in the data envelope: %s", text)
	}
	for _, secret := range []string{"alice-session-9f8e7d6c5b4a", "bob-session-1a2b3c4d5e6f", matrixAdminToken} {
		if strings.Contains(text, secret) {
			t.Errorf("tool output leaked %q", secret)
		}
	}
	// Without a task or without a runtime the call is refused, not panicked.
	if res, err := tool.Call(context.Background(), input, nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "needs a task") {
		t.Errorf("no task: %v %s", err, res.Flatten())
	}
	if res, err := AuthMatrixTool(nil).Call(probeTestContext(), input, nil); err != nil || !res.IsError || !strings.Contains(res.Flatten(), "runtime is not configured") {
		t.Errorf("no runtime: %v %s", err, res.Flatten())
	}
}
